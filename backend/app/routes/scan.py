import os
import io
import csv
import uuid
from datetime import datetime
from flask import Blueprint, request, jsonify, Response
from werkzeug.utils import secure_filename
from ..config import Config
from ..services.importer import import_scan_file
from ..db import get_conn
from ..parsers.mapping_catalog import resolve_mapping_row
from ..parsers.detector import detect_scan_tool
from ..parsers.factory import parse_input_file
from ..parsers.validation import ScanValidationError

bp = Blueprint("scan", __name__)

ALLOWED_EXT = {".csv", ".json", ".js", ".html", ".htm"}


def _infer_mapping_source(tool, check_id, recorded_source):
    if recorded_source in ("csv", "others"):
        return recorded_source

    if not check_id:
        return "others"

    mapped = resolve_mapping_row(tool, check_id)
    return "csv" if mapped else "others"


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

def _save_uploaded_file(file_storage):
    filename = secure_filename(file_storage.filename or "")
    ext = os.path.splitext(filename.lower())[1]
    if ext not in ALLOWED_EXT:
        return None, None, jsonify({"error": f"unsupported file type: {ext}"}), 400

    disk_name = f"{uuid.uuid4().hex}_{filename}"
    save_path = os.path.join(Config.UPLOAD_DIR, disk_name)
    file_storage.save(save_path)
    return filename, save_path, None, None


@bp.post("/scan/validate")
def validate_scan():
    f = request.files.get("file")
    if not f:
        return jsonify({"error": "missing file"}), 400

    save_name, save_path, error_response, status = _save_uploaded_file(f)
    if error_response:
        return error_response, status

    try:
        detected_tool = detect_scan_tool(save_path)
        if detected_tool not in ("prowler", "scoutsuite"):
            return jsonify({"error": "unable to detect scan type. The file structure does not match Prowler or ScoutSuite format."}), 400

        parse_input_file(save_path, detected_tool)
        return jsonify({"tool": detected_tool, "file": save_name})
    except (ScanValidationError, ValueError, csv.Error, OSError) as exc:
        return jsonify({"error": str(exc)}), 400
    finally:
        try:
            os.remove(save_path)
        except OSError:
            pass


@bp.post("/scan/upload")
def upload_scan():
    tool = (request.form.get("tool") or "").strip().lower()
    profile_id = (request.form.get("profile_id") or "").strip()
    scan_name = (request.form.get("scan_name") or "").strip() or None
    scan_completion_date = (request.form.get("scan_completion_date") or "").strip() or None
    minimum_severity = (request.form.get("minimum_severity") or "").strip().lower() or None
    if minimum_severity in ("no required", "not required", "none"):
        minimum_severity = None
    f = request.files.get("file")

    if tool not in ("prowler", "scoutsuite"):
        return jsonify({"error": "tool must be prowler or scoutsuite"}), 400
    if minimum_severity and minimum_severity not in ("informational", "info", "low", "medium", "high", "critical", "warning", "danger"):
        return jsonify({"error": "minimum_severity is invalid"}), 400
    if not profile_id.isdigit():
        return jsonify({"error": "profile_id is required"}), 400
    if not f:
        return jsonify({"error": "missing file"}), 400

    save_name, save_path, error_response, status = _save_uploaded_file(f)
    if error_response:
        return error_response, status

    try:
        detected_tool = detect_scan_tool(save_path)
    except (ValueError, OSError) as exc:
        return jsonify({"error": str(exc)}), 400

    if detected_tool not in ("prowler", "scoutsuite"):
        return jsonify({"error": "unable to detect scan type. The file structure does not match Prowler or ScoutSuite format."}), 400
    if detected_tool != tool:
        return jsonify({"error": f"selected tool does not match detected scan type: {detected_tool}"}), 400

    result = import_scan_file(
        tool=tool,
        file_path=save_path,
        source_file=save_name,
        profile_id=int(profile_id),
        scan_name=scan_name,
        scan_completion_date=scan_completion_date,
        minimum_severity=minimum_severity,
    )
    if "error" not in result:
        status = 200
    else:
        status = 400 if str(result.get("error", "")).startswith("Invalid scan report:") else 500
    return jsonify(result), status


@bp.get("/scan/export/mapping-source")
def export_mapping_source_csv():
    tool = (request.args.get("tool") or "").strip().lower()
    if tool and tool not in ("prowler", "scoutsuite"):
        return jsonify({"error": "tool must be prowler or scoutsuite"}), 400

    where = ""
    params = []
    if tool:
        where = "WHERE sr.tool = %s"
        params.append(tool)

    sql = f"""
    SELECT
      f.id AS finding_id,
      sr.tool,
      sr.scan_name,
      COALESCE(f.compliance_refs->>'check_id', '') AS check_id,
      COALESCE(f.compliance_refs->>'title', f.description) AS title,
            f.description,
      {DISPLAY_SEVERITY_SQL} AS severity,
      f.service,
      f.region,
            COALESCE(f.compliance_refs->>'threat_mapping_source', '') AS threat_mapping_source,
      COALESCE(
        STRING_AGG(DISTINCT (t.id::text || ':' || t.name), '; '),
        ''
      ) AS mapped_threats
    FROM findings f
    JOIN scan_runs sr ON sr.id = f.scan_id
    LEFT JOIN finding_threats_map ftm ON ftm.finding_id = f.id
    LEFT JOIN threats t ON t.id = ftm.threat_id
    {where}
    GROUP BY f.id, sr.tool, sr.scan_name, f.compliance_refs, f.description, f.severity, f.service, f.region
    ORDER BY f.id DESC
    """

    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            rows = cur.fetchall()

        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow([
            "finding_id",
            "tool",
            "scan_name",
            "check_id",
            "title",
            "severity",
            "service",
            "region",
            "threat_mapping_source",
            "mapped_threats",
        ])
        for row in rows:
            inferred_source = _infer_mapping_source(
                row[1],
                row[3],
                (row[9] or "").strip().lower(),
            )
            writer.writerow([
                row[0],
                row[1],
                row[2],
                row[3],
                row[4],
                row[6],
                row[7],
                row[8],
                inferred_source,
                row[10],
            ])

        csv_text = out.getvalue()
        filename_tool = tool if tool else "all"
        filename = f"mapping_source_{filename_tool}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        return Response(
            csv_text,
            mimetype="text/csv",
            headers={"Content-Disposition": f"attachment; filename={filename}"},
        )
    finally:
        conn.close()
