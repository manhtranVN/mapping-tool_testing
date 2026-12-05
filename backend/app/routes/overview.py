from flask import Blueprint, jsonify, request
from psycopg2.extras import RealDictCursor
from ..db import get_conn
from ..parsers.mapping_catalog import (
    get_mapping_ccm_controls,
    get_mapping_cis_benchmarks,
    get_mapping_cis_controls,
    join_refs,
    resolve_mapping_row,
    split_multi,
)

bp = Blueprint("overview", __name__)


def parse_int(value, default, min_value=None, max_value=None):
    try:
        v = int(value)
    except (TypeError, ValueError):
        v = default
    if min_value is not None and v < min_value:
        v = min_value
    if max_value is not None and v > max_value:
        v = max_value
    return v


def parse_id_list(value):
    ids = []
    for raw in (value or "").split(","):
        try:
            v = int(raw)
        except (TypeError, ValueError):
            continue
        if v > 0:
            ids.append(v)
    return ids


SERVICE_SQL = """
COALESCE(
  NULLIF(REGEXP_REPLACE(f.compliance_refs->>'check_id', '[._-].*$', ''), ''),
  NULLIF(f.service, '')
)
"""

DISPLAY_SEVERITY_SQL = """
COALESCE(
  f.compliance_refs->>'severity_display',
  CASE
    WHEN sr.tool = 'scoutsuite' AND f.severity = 'critical' THEN 'Danger'
    WHEN sr.tool = 'scoutsuite' AND f.severity = 'high' THEN 'Warning'
    WHEN sr.tool = 'scoutsuite' AND f.severity = 'low' THEN 'Info'
    ELSE f.severity
  END
)
"""


def _filter_severity(tool, severity):
    raw = (severity or "").strip().lower()
    if (tool or "").strip().lower() == "scoutsuite":
        return {
            "warning": "high",
            "danger": "critical",
        }.get(raw, raw)
    return raw


def _merge_refs(*values):
    refs = []
    for value in values:
        if isinstance(value, list):
            refs.extend(value)
        else:
            refs.extend(split_multi(value))
    return join_refs(refs) or ""


def _catalog_refs(tool, check_id):
    mapping_row = resolve_mapping_row(tool or "", check_id or "")
    if not mapping_row:
        return {"ccm_controls": [], "cis_benchmark": [], "cis_control": []}

    return {
        "ccm_controls": get_mapping_ccm_controls(mapping_row),
        "cis_benchmark": get_mapping_cis_benchmarks(mapping_row),
        "cis_control": get_mapping_cis_controls(mapping_row),
    }


def _clean_description(description, title):
    desc = (description or "").strip()
    title_text = (title or "").strip()
    if not desc or not title_text:
        return desc

    lines = [line.rstrip() for line in desc.splitlines()]
    while lines and not lines[-1].strip():
        lines.pop()

    if lines and lines[-1].strip() == title_text:
        return "\n".join(lines[:-1]).strip() or desc

    return desc


def _enrich_finding_refs(row):
    refs = _catalog_refs(row.get("tool"), row.get("check_id"))
    row["ccm_controls"] = _merge_refs(row.get("ccm_controls"), refs["ccm_controls"])
    row["cis_benchmark"] = _merge_refs(row.get("cis_benchmark"), refs["cis_benchmark"])
    row["cis_control"] = _merge_refs(row.get("cis_control"), refs["cis_control"])
    return row


@bp.get("/overview")
def overview():
    profile_id = request.args.get("profile_id")
    scan_ids = request.args.get("scan_ids")
    tool = request.args.get("tool")
    severity = request.args.get("severity")
    service = request.args.get("service")
    page = parse_int(request.args.get("page"), 1, 1)
    page_size = parse_int(request.args.get("page_size"), 100, 1, 500)
    offset = (page - 1) * page_size

    where = " WHERE 1=1 "
    params = []
    if profile_id:
        where += " AND sr.profile_id = %s "
        params.append(profile_id)
    if scan_ids:
        ids = parse_id_list(scan_ids)
        if ids:
            where += " AND sr.id = ANY(%s) "
            params.append(ids)
    if tool:
        where += " AND sr.tool = %s "
        params.append(tool)
    if severity:
        where += " AND f.severity = %s "
        params.append(_filter_severity(tool, severity))
    if service:
        where += f" AND {SERVICE_SQL} = %s "
        params.append(service)

    base = f"""
    FROM threats t
    LEFT JOIN finding_threats_map ftm ON ftm.threat_id = t.id
    LEFT JOIN findings f ON f.id = ftm.finding_id
    LEFT JOIN scan_runs sr ON sr.id = f.scan_id
    LEFT JOIN finding_controls_map fcm ON fcm.finding_id = f.id
    LEFT JOIN controls c ON c.id = fcm.control_id AND c.framework = 'CCM'
    {where}
    """

    data_sql = f"""
    SELECT
      t.id AS threat_id,
      t.name AS threat_name,
      COUNT(DISTINCT f.id) AS total_violations,
      COALESCE(STRING_AGG(DISTINCT c.control_code, ', '), '0') AS ccm_controls,
      COALESCE(STRING_AGG(DISTINCT NULLIF(f.compliance_refs->>'cis_benchmark', ''), ', '), '0') AS cis_benchmarks,
      COALESCE(STRING_AGG(DISTINCT NULLIF(f.compliance_refs->>'cis_control', ''), ', '), '0') AS cis_controls
    {base}
    GROUP BY t.id, t.name
    ORDER BY t.id
    LIMIT %s OFFSET %s
    """
    count_sql = f"""
    SELECT COUNT(*) AS total_rows
    FROM (
      SELECT t.id
      {base}
      GROUP BY t.id, t.name
    ) x
    """

    conn = get_conn()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(count_sql, params)
            total_rows = cur.fetchone()["total_rows"]

            cur.execute(data_sql, params + [page_size, offset])
            rows = cur.fetchall()

            threat_ids = [row["threat_id"] for row in rows]
            if threat_ids:
                ref_sql = f"""
                SELECT
                  t.id AS threat_id,
                  f.id AS finding_id,
                  COALESCE(f.compliance_refs->>'check_id', '') AS check_id,
                  COALESCE(f.compliance_refs->>'cis_benchmark', '') AS cis_benchmark,
                  COALESCE(f.compliance_refs->>'cis_control', '') AS cis_control,
                  COALESCE(STRING_AGG(DISTINCT c.control_code, ', '), '') AS ccm_controls,
                  sr.tool
                FROM threats t
                LEFT JOIN finding_threats_map ftm ON ftm.threat_id = t.id
                LEFT JOIN findings f ON f.id = ftm.finding_id
                LEFT JOIN scan_runs sr ON sr.id = f.scan_id
                LEFT JOIN finding_controls_map fcm ON fcm.finding_id = f.id
                LEFT JOIN controls c ON c.id = fcm.control_id AND c.framework = 'CCM'
                {where}
                  AND t.id = ANY(%s)
                  AND f.id IS NOT NULL
                GROUP BY t.id, f.id, sr.tool
                """
                cur.execute(ref_sql, params + [threat_ids])
                refs_by_threat = {}
                for ref_row in cur.fetchall():
                    enriched = _enrich_finding_refs(ref_row)
                    bucket = refs_by_threat.setdefault(
                        ref_row["threat_id"],
                        {"ccm_controls": [], "cis_benchmarks": [], "cis_controls": []},
                    )
                    bucket["ccm_controls"].append(enriched.get("ccm_controls"))
                    bucket["cis_benchmarks"].append(enriched.get("cis_benchmark"))
                    bucket["cis_controls"].append(enriched.get("cis_control"))

                for row in rows:
                    bucket = refs_by_threat.get(row["threat_id"], {})
                    row["ccm_controls"] = _merge_refs(bucket.get("ccm_controls")) or "0"
                    row["cis_benchmarks"] = _merge_refs(bucket.get("cis_benchmarks")) or "0"
                    row["cis_controls"] = _merge_refs(bucket.get("cis_controls")) or "0"

        return jsonify({
            "filters": {
                "profile_id": profile_id,
                "scan_ids": scan_ids,
                "tool": tool,
                "severity": severity,
                "service": service
            },
            "pagination": {
                "page": page,
                "page_size": page_size,
                "total_rows": total_rows,
                "total_pages": (total_rows + page_size - 1) // page_size
            },
            "data": rows
        })
    finally:
        conn.close()


@bp.get("/threat/<int:threat_id>/findings")
def threat_findings(threat_id):
    profile_id = request.args.get("profile_id")
    scan_ids = request.args.get("scan_ids")
    tool = request.args.get("tool")
    severity = request.args.get("severity")
    service = request.args.get("service")
    page = parse_int(request.args.get("page"), 1, 1)
    page_size = parse_int(request.args.get("page_size"), 100, 1, 500)
    offset = (page - 1) * page_size

    where = " WHERE ftm.threat_id = %s "
    params = [threat_id]
    if profile_id:
        where += " AND sr.profile_id = %s "
        params.append(profile_id)
    if scan_ids:
        ids = parse_id_list(scan_ids)
        if ids:
            where += " AND sr.id = ANY(%s) "
            params.append(ids)
    if tool:
        where += " AND sr.tool = %s "
        params.append(tool)
    if severity:
        where += " AND f.severity = %s "
        params.append(_filter_severity(tool, severity))
    if service:
        where += f" AND {SERVICE_SQL} = %s "
        params.append(service)

    count_sql = f"""
    SELECT COUNT(DISTINCT f.id) AS total_rows
    FROM findings f
    JOIN finding_threats_map ftm ON ftm.finding_id = f.id
    JOIN scan_runs sr ON sr.id = f.scan_id
    {where}
    """

    data_sql = f"""
    SELECT
      f.id,
            COALESCE(f.compliance_refs->>'check_id', '') AS check_id,
            COALESCE(f.compliance_refs->>'title', f.description) AS title,
      f.description,
      {DISPLAY_SEVERITY_SQL} AS severity,
      COALESCE(f.compliance_refs->>'cis_benchmark', '') AS cis_benchmark,
      COALESCE(f.compliance_refs->>'cis_control', '') AS cis_control,
      COALESCE((
        SELECT STRING_AGG(DISTINCT c.control_code, ', ')
        FROM finding_controls_map fcm
        JOIN controls c ON c.id = fcm.control_id AND c.framework = 'CCM'
        WHERE fcm.finding_id = f.id
      ), '') AS ccm_controls,
      {SERVICE_SQL} AS service,
      f.region,
      sr.tool,
      sr.scan_name,
      f.details
    FROM findings f
    JOIN finding_threats_map ftm ON ftm.finding_id = f.id
    JOIN scan_runs sr ON sr.id = f.scan_id
    {where}
    ORDER BY f.id DESC
    LIMIT %s OFFSET %s
    """

    conn = get_conn()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(count_sql, params)
            total_rows = cur.fetchone()["total_rows"]

            cur.execute(data_sql, params + [page_size, offset])
            rows = cur.fetchall()
            rows = [_enrich_finding_refs(row) for row in rows]
            for row in rows:
                row["description"] = _clean_description(row.get("description"), row.get("title"))

        return jsonify({
            "threat_id": threat_id,
            "filters": {
                "profile_id": profile_id,
                "scan_ids": scan_ids,
                "tool": tool,
                "severity": severity,
                "service": service
            },
            "pagination": {
                "page": page,
                "page_size": page_size,
                "total_rows": total_rows,
                "total_pages": (total_rows + page_size - 1) // page_size
            },
            "data": rows
        })
    finally:
        conn.close()
