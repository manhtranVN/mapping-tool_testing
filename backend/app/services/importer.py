import os
import json
from datetime import datetime
from psycopg2.extras import RealDictCursor
from ..db import get_conn
from ..parsers.factory import parse_input_file

OTHERS_THREAT_ID = 12

SEVERITY_RANK = {
    "info": 1,
    "informational": 1,
    "low": 2,
    "medium": 3,
    "high": 4,
    "warning": 4,
    "critical": 5,
    "danger": 5,
}

STORED_SEVERITY = {
    "warning": "high",
    "danger": "critical",
}


def storage_severity(value):
    severity = (value or "").strip().lower()
    return STORED_SEVERITY.get(severity, severity)


def ensure_others_threat(cur):
    cur.execute(
        """
        INSERT INTO threats (id, name)
        VALUES (%s, %s)
        ON CONFLICT (id) DO NOTHING
        """,
        (OTHERS_THREAT_ID, "Others"),
    )


def get_or_create_control(cur, framework, control_code):
    cur.execute(
        "SELECT id FROM controls WHERE framework=%s AND control_code=%s LIMIT 1",
        (framework, control_code),
    )
    row = cur.fetchone()
    if row:
        return row["id"]

    cur.execute(
        """
        INSERT INTO controls (framework, control_code, title)
        VALUES (%s, %s, %s)
        RETURNING id
        """,
        (framework, control_code, None),
    )
    return cur.fetchone()["id"]


def create_scan_run(cur, profile_id, tool, source_file, scan_name=None):
    name = scan_name or f"{tool.upper()} import {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
    cur.execute(
        """
        INSERT INTO scan_runs (profile_id, tool, scan_name, source_files, status)
        VALUES (%s, %s, %s, %s, %s)
        RETURNING id
        """,
        (
            profile_id,
            tool,
            name,
            source_file,
            "done",
        ),
    )
    return cur.fetchone()["id"]


def should_keep_finding(item, minimum_severity=None):
    minimum = storage_severity(minimum_severity)
    if not minimum:
        return True

    severity = storage_severity(item.get("severity") or "informational")
    return SEVERITY_RANK.get(severity, 0) >= SEVERITY_RANK.get(minimum, 0)


def import_scan_file(
    tool,
    file_path,
    source_file=None,
    profile_id=None,
    scan_name=None,
    scan_completion_date=None,
    minimum_severity=None,
):
    source_file = source_file or os.path.basename(file_path)

    stats = {
        "rows_total": 0,
        "findings_inserted": 0,
        "threat_links_inserted": 0,
        "control_links_inserted": 0,
        "controls_created": 0,
        "parser": os.path.splitext(file_path.lower())[1],
    }

    if profile_id is None:
        return {"error": "profile_id is required"}

    conn = get_conn()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT id FROM scan_profiles WHERE id = %s", (profile_id,))
            if not cur.fetchone():
                return {"error": "scan profile not found"}

            scan_id = create_scan_run(cur, profile_id, tool, source_file, scan_name)
            ensure_others_threat(cur)
            items = parse_input_file(file_path, tool)
            stats["rows_total"] = len(items)
            items = [it for it in items if should_keep_finding(it, minimum_severity)]
            stats["rows_after_minimum_severity"] = len(items)

            for it in items:
                compliance_refs = {
                    "source": tool,
                    "check_id": it.get("check_id"),
                    "title": it.get("title"),
                    "severity_display": it.get("severity_display"),
                    "threat_mapping_source": it.get("threat_mapping_source") or "others",
                    "cis_benchmark": it.get("cis_benchmark"),
                    "cis_control": it.get("cis_control"),
                    "scan_completion_date": scan_completion_date,
                    "minimum_severity": minimum_severity,
                }
                cur.execute(
                    """
                    INSERT INTO findings (description, severity, service, region, compliance_refs, details, scan_id)
                    VALUES (%s, %s, %s, %s, %s::jsonb, %s::jsonb, %s)
                    RETURNING id
                    """,
                    (
                        it.get("description") or "No description",
                        it.get("severity"),
                        it.get("service"),
                        it.get("region"),
                        json.dumps(compliance_refs),
                        json.dumps(it.get("details") or {}),
                        scan_id,
                    ),
                )
                finding_id = cur.fetchone()["id"]
                stats["findings_inserted"] += 1

                for tid in it.get("threat_ids", []):
                    cur.execute(
                        """
                        INSERT INTO finding_threats_map (finding_id, threat_id)
                        VALUES (%s, %s)
                        ON CONFLICT (finding_id, threat_id) DO NOTHING
                        RETURNING finding_id
                        """,
                        (finding_id, int(tid)),
                    )
                    if cur.fetchone():
                        stats["threat_links_inserted"] += 1

                for code in it.get("control_codes", []):
                    cur.execute(
                        "SELECT id FROM controls WHERE framework=%s AND control_code=%s LIMIT 1",
                        ("CCM", code),
                    )
                    row = cur.fetchone()
                    if row:
                        cid = row["id"]
                    else:
                        cid = get_or_create_control(cur, "CCM", code)
                        stats["controls_created"] += 1

                    cur.execute(
                        """
                        INSERT INTO finding_controls_map (finding_id, control_id)
                        VALUES (%s, %s)
                        ON CONFLICT (finding_id, control_id) DO NOTHING
                        RETURNING finding_id
                        """,
                        (finding_id, cid),
                    )
                    if cur.fetchone():
                        stats["control_links_inserted"] += 1

            conn.commit()

        return {
            "message": "import completed",
            "tool": tool,
            "scan_id": scan_id,
            "file": source_file,
            "stats": stats
        }

    except Exception as e:
        conn.rollback()
        return {"error": str(e)}
    finally:
        conn.close()
