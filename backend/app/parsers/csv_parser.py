import csv
import re
from .mapping_catalog import (
    get_mapping_ccm_controls,
    get_mapping_cis_benchmarks,
    get_mapping_cis_controls,
    get_mapping_threat_ids,
    join_refs,
    resolve_mapping_row,
)
from .validation import require_finding_fields, require_items

OTHERS_THREAT_ID = 12


def norm(v):
    if v is None:
        return None
    s = str(v).strip()
    return s if s else None


def split_multi(v):
    v = norm(v)
    if not v:
        return []
    return [x.strip() for x in v.split(",") if x.strip()]


def _pick(row, *keys):
    for k in keys:
        if k in row and norm(row.get(k)):
            return norm(row.get(k))
    return None


def _is_profile_record(row, first_field):
    first_value = row.get(first_field) if first_field else None
    return bool(norm(first_value) and norm(first_value).lower().startswith("profile:"))


def _should_skip_non_profile_row(row, first_field):
    if not first_field:
        return False
    if _pick(row, "CHECK_ID", "CheckID", "Check ID", "check_id", "checkID", "checkId"):
        return False
    return not _is_profile_record(row, first_field)


def _scoutsuite_severity(raw_severity):
    severity = norm(raw_severity)
    if not severity:
        return (None, None)
    key = severity.lower()
    if key == "danger":
        return ("critical", "Danger")
    if key == "warning":
        return ("high", "Warning")
    if key == "info":
        return ("low", "Info")
    return (severity.lower(), severity)


def parse_mapping_csv(path, tool):
    items = []

    with open(path, "r", encoding="utf-8-sig", newline="") as f:
        sample = f.read(4096)
        f.seek(0)

        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;")
            delimiter = dialect.delimiter
        except csv.Error:
            delimiter = ","

        reader = csv.DictReader(f, delimiter=delimiter)
        first_field = reader.fieldnames[0] if reader.fieldnames else None
        for row_number, row in enumerate(reader, start=2):
            if _should_skip_non_profile_row(row, first_field):
                continue

            check_id = _pick(
                row,
                "CHECK_ID",
                "CheckID",
                "Check ID",
                "check_id",
                "checkID",
                "checkId",
                "Ground Truth",
                "ground_truth",
            )
            row_title = _pick(row, "CHECK_TITLE", "CheckTitle", "Check Title", "Title", "title")
            if (tool or "").lower() == "prowler":
                row_desc = _pick(
                    row,
                    "STATUS_EXTENDED",
                    "status_extended",
                    "DESCRIPTION",
                    "Description",
                    "description",
                    "message",
                )
            else:
                row_desc = _pick(
                    row,
                    "DESCRIPTION",
                    "Description",
                    "description",
                    "message",
                    "STATUS_EXTENDED",
                    "status_extended",
                )

            mapping_row = resolve_mapping_row(tool, check_id) if check_id else None
            mapped_from_csv_catalog = mapping_row is not None

            desc = row_desc or row_title or "No description"
            title = row_title or desc

            threat_ids = []
            if mapped_from_csv_catalog:
                for t in get_mapping_threat_ids(mapping_row):
                    if t.isdigit():
                        threat_ids.append(int(t))
            if not threat_ids:
                threat_ids = [OTHERS_THREAT_ID]
            threat_mapping_source = "csv" if mapped_from_csv_catalog else "others"

            control_codes = []
            if mapped_from_csv_catalog:
                control_codes = get_mapping_ccm_controls(mapping_row)

            cis_benchmarks = []
            cis_controls = []
            if mapped_from_csv_catalog:
                cis_benchmarks = get_mapping_cis_benchmarks(mapping_row)
                cis_controls = get_mapping_cis_controls(mapping_row)
            else:
                cis_benchmarks = get_mapping_cis_benchmarks(row)
                cis_controls = get_mapping_cis_controls(row)

            severity = _pick(row, "severity", "Severity", "SEVERITY")
            severity_display = None
            if (tool or "").lower() == "scoutsuite":
                severity, severity_display = _scoutsuite_severity(severity)
            service = None
            if check_id:
                service = re.split(r"[._-]", check_id, maxsplit=1)[0]
            if not service:
                service = _pick(row, "SERVICE_NAME", "service_name", "service", "Service", "SERVICE")
            region = _pick(row, "REGION", "region", "Region")

            item = {
                "description": desc,
                "check_id": check_id,
                "title": title,
                "severity": severity,
                "severity_display": severity_display,
                "service": service,
                "region": region,
                "threat_ids": threat_ids,
                "threat_mapping_source": threat_mapping_source,
                "control_codes": control_codes,
                "cis_benchmark": join_refs(cis_benchmarks),
                "cis_control": join_refs(cis_controls),
            }
            require_finding_fields(item, f"CSV row {row_number}")
            items.append(item)

    return require_items(items)
