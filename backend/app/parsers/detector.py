import csv
import io
import json
import os
import re
from .scoutsuite_js import scoutsuite_js_to_json_text


def _header_names_from_csv(text):
    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;")
        delimiter = dialect.delimiter
    except csv.Error:
        delimiter = ","

    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    try:
        return [cell.strip().lower() for cell in next(reader)]
    except StopIteration:
        return []


def _detect_json(text):
    data = json.loads(text)

    if isinstance(data, dict) and isinstance(data.get("services"), dict):
        service_values = data["services"].values()
        if any(isinstance(service, dict) and isinstance(service.get("findings"), dict) for service in service_values):
            return "scoutsuite"

    if isinstance(data, list):
        candidates = data[:5]
    elif isinstance(data, dict):
        candidates = []
        for key in ("findings", "results", "checks"):
            section = data.get(key)
            if isinstance(section, list):
                candidates = section[:5]
                break
    else:
        candidates = []

    prowler_markers = {"check_id", "generatorid", "generator_id", "finding_info", "status_extended"}
    for candidate in candidates:
        if isinstance(candidate, dict):
            keys = {str(key).lower() for key in candidate.keys()}
            if keys & prowler_markers:
                return "prowler"

    return None


def _detect_csv(text):
    headers = set(_header_names_from_csv(text))
    if not headers:
        return None

    if {"prowler_version", "finding_uid", "status_extended"} & headers:
        return "prowler"

    normalized = {re.sub(r"[^a-z0-9]+", " ", header).strip() for header in headers}
    has_core_fields = {"check id", "title", "description"}.issubset(normalized)
    has_scoutsuite_fields = bool({"cis aws 6 0", "ccm control", "csa top 11 threats"} & normalized)
    if has_core_fields and has_scoutsuite_fields:
        return "scoutsuite"

    return None


def _detect_html(text):
    lower = text[:200000].lower()
    title_match = re.search(r"<title[^>]*>(.*?)</title>", lower, flags=re.I | re.S)
    title = title_match.group(1) if title_match else ""

    if "prowler" in title or "prowler-cloud/prowler" in lower or "prowler_version" in lower:
        return "prowler"

    if "scoutsuite" in lower or "scout suite" in lower:
        return "scoutsuite"

    has_core_headers = all(
        re.search(rf"<t[hd][^>]*>\s*{pattern}\s*</t[hd]>", lower, flags=re.I)
        for pattern in ("check\\s*id", "title", "description")
    )
    if has_core_headers:
        return "scoutsuite"

    return None


def detect_scan_tool(path):
    ext = os.path.splitext(path.lower())[1]
    with open(path, "r", encoding="utf-8-sig", errors="ignore") as handle:
        text = handle.read()

    if ext == ".json":
        return _detect_json(text)
    if ext == ".js":
        return _detect_json(scoutsuite_js_to_json_text(text))
    if ext == ".csv":
        return _detect_csv(text)
    if ext in (".html", ".htm"):
        return _detect_html(text)
    return None
