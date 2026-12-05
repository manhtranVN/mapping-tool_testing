import json
import os
import re
from .mapping_catalog import (
    get_mapping_ccm_controls,
    get_mapping_cis_benchmarks,
    get_mapping_cis_controls,
    get_mapping_threat_ids,
    join_refs,
    resolve_mapping_row,
)
from .scoutsuite_js import scoutsuite_js_to_json_text
from .validation import require_finding_fields, require_items

OTHERS_THREAT_ID = 12


def norm(v):
    if v is None:
        return None
    s = str(v).strip()
    return s if s else None


def _pick(obj, *keys):
    for k in keys:
        v = obj.get(k)
        if norm(v):
            return norm(v)
    return None


def _pick_ci(obj, *keys):
    if not isinstance(obj, dict):
        return None
    lowered = {str(k).lower(): v for k, v in obj.items()}
    for k in keys:
        v = lowered.get(k.lower())
        if norm(v):
            return norm(v)
    return None


def _looks_like_finding(obj):
    if not isinstance(obj, dict):
        return False
    keys = {str(k).lower() for k in obj.keys()}
    marker_keys = {
        "check_id",
        "event_code",
        "generatorid",
        "generator_id",
        "title",
        "description",
        "message",
        "status_extended",
        "finding_info",
    }
    return bool(keys & marker_keys)


def _extract_check_id(obj):
    check_id = _pick_ci(obj, "check_id", "checkid", "event_code")
    metadata = obj.get("metadata") if isinstance(obj.get("metadata"), dict) else {}
    if not check_id:
        check_id = _pick_ci(metadata, "event_code", "check_id", "checkid")

    generator_id = _pick_ci(obj, "generatorid", "generator_id")
    if not check_id and generator_id:
        # Prowler SecurityHub format: "prowler-<check_id>"
        if generator_id.lower().startswith("prowler-"):
            check_id = generator_id.split("-", 1)[1]
        else:
            check_id = generator_id

    finding_id = _pick_ci(obj, "id")
    if not check_id and finding_id:
        # Fallback from Id format: "prowler-<check_id>-<account>-<region>-<hash>"
        match = re.match(r"^prowler-([a-z0-9_.-]+)-\d{12}-", finding_id, flags=re.I)
        if match:
            check_id = match.group(1)

    return check_id


def _extract_severity(obj, desc):
    sev = _pick_ci(obj, "severity", "severitylabel")
    if sev and sev.lower() in {"critical", "high", "medium", "low"}:
        return sev.lower()

    sev_obj = obj.get("Severity") if isinstance(obj.get("Severity"), dict) else None
    if sev_obj:
        sev_label = _pick_ci(sev_obj, "Label")
        if sev_label:
            return sev_label.lower()

    return None


def _extract_region(obj):
    region = _pick_ci(obj, "region")
    if region:
        return region

    resources = obj.get("Resources")
    if isinstance(resources, list):
        for resource in resources:
            if isinstance(resource, dict):
                resource_region = _pick_ci(resource, "Region")
                if resource_region:
                    return resource_region

    return None


def _collect_candidates(data):
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]

    if not isinstance(data, dict):
        return []

    candidates = []
    for k in ["findings", "checks", "issues", "results", "resources"]:
        section = data.get(k)
        if isinstance(section, list):
            candidates.extend(x for x in section if isinstance(x, dict))

    if candidates:
        return candidates

    # Last resort: only consider list sections that look like findings.
    for v in data.values():
        if isinstance(v, list):
            candidates.extend(x for x in v if _looks_like_finding(x))

    if candidates:
        return candidates

    if _looks_like_finding(data):
        return [data]

    return []


def _extract_title_and_description(obj):
    finding_info = obj.get("finding_info") if isinstance(obj.get("finding_info"), dict) else {}

    title = (
        _pick_ci(obj, "title", "check", "check_title")
        or _pick_ci(finding_info, "title")
    )

    description = (
        _pick_ci(obj, "description", "message", "status_extended", "risk", "detail")
        or _pick_ci(finding_info, "desc", "description")
    )

    if description:
        return title, description.replace("\n\n", "\n")

    fallback_parts = []
    if title:
        fallback_parts.append(title)
    finding_desc = _pick_ci(finding_info, "desc", "description")
    if finding_desc and finding_desc != title:
        fallback_parts.append(finding_desc)

    return title, "\n".join(fallback_parts).replace("\n\n", "\n") if fallback_parts else None


def _severity_from_scoutsuite_level(level, desc):
    v = norm(level)
    if not v:
        return (None, None)
    key = v.lower()
    if key == "danger":
        return ("critical", "Danger")
    if key == "warning":
        return ("high", "Warning")
    if key == "info":
        return ("low", "Info")
    return (None, v)


def _extract_region_from_item_path(item_path):
    p = norm(item_path)
    if not p:
        return None
    m = re.search(r"\.regions\.([a-z0-9-]+)\.", p, flags=re.I)
    if m:
        return m.group(1)
    return None


def parse_scoutsuite_json(data):
    services = data.get("services") if isinstance(data, dict) else None
    if not isinstance(services, dict):
        return []

    items = []
    for service_name, service_obj in services.items():
        if not isinstance(service_obj, dict):
            continue

        findings = service_obj.get("findings")
        if not isinstance(findings, dict):
            continue

        for finding_key, finding_obj in findings.items():
            if not isinstance(finding_obj, dict):
                continue

            rule_title = norm(finding_obj.get("description")) or finding_key
            rule_description = norm(finding_obj.get("rationale"))
            text_parts = [rule_title]
            if rule_description and rule_description != rule_title:
                text_parts.append(rule_description)

            raw_items = finding_obj.get("items")
            path_items = raw_items if isinstance(raw_items, list) else []

            # Keep one finding per rule even when items list is empty.
            if not path_items:
                path_items = [None]

            # Collect raw detail metadata for the finding detail drawer.
            details = {}
            for detail_key in (
                "items", "path", "display_path", "rationale", "remediation",
                "references", "dashboard_name", "compliance",
                "checked_items", "flagged_items", "level", "id_suffix",
            ):
                val = finding_obj.get(detail_key)
                if val is not None:
                    details[detail_key] = val

            for item_path in path_items:
                desc = "\n".join(text_parts)
                desc = desc.replace("\n\n", "\n")
                check_id = finding_key
                title = rule_title

                mapping_row = (
                    resolve_mapping_row("scoutsuite", check_id, finding_obj)
                    if check_id
                    else None
                )

                threat_ids = []
                control_codes = []
                cis_benchmarks = []
                cis_controls = []
                if mapping_row:
                    for t in get_mapping_threat_ids(mapping_row):
                        if t.isdigit():
                            threat_ids.append(int(t))
                    control_codes = get_mapping_ccm_controls(mapping_row)
                    cis_benchmarks = get_mapping_cis_benchmarks(mapping_row)
                    cis_controls = get_mapping_cis_controls(mapping_row)
                if not threat_ids:
                    threat_ids = [OTHERS_THREAT_ID]

                service = service_name
                severity, severity_display = _severity_from_scoutsuite_level(finding_obj.get("level"), desc)
                region = _extract_region_from_item_path(item_path)

                item = {
                    "description": desc,
                    "check_id": check_id,
                    "title": title or desc,
                    "severity": severity,
                    "severity_display": severity_display,
                    "service": service,
                    "region": region,
                    "threat_ids": threat_ids,
                    "threat_mapping_source": "csv" if mapping_row else "others",
                    "control_codes": control_codes,
                    "cis_benchmark": join_refs(cis_benchmarks),
                    "cis_control": join_refs(cis_controls),
                    "details": details,
                }
                require_finding_fields(item, f"ScoutSuite finding {finding_key}")
                items.append(item)

    return require_items(items)


def parse_generic_json(path, tool):
    with open(path, "r", encoding="utf-8-sig") as f:
        text = f.read()

    if os.path.splitext(path.lower())[1] == ".js":
        text = scoutsuite_js_to_json_text(text)

    data = json.loads(text)

    if (tool or "").lower() == "scoutsuite" and isinstance(data, dict) and isinstance(data.get("services"), dict):
        return parse_scoutsuite_json(data)

    candidates = _collect_candidates(data)

    items = []
    for index, obj in enumerate(candidates, start=1):
        check_id = _extract_check_id(obj)
        title, desc = _extract_title_and_description(obj)

        mapping_row = resolve_mapping_row(tool, check_id) if check_id else None

        threat_ids = []
        control_codes = []
        cis_benchmarks = []
        cis_controls = []

        if mapping_row:
            for t in get_mapping_threat_ids(mapping_row):
                if t.isdigit():
                    threat_ids.append(int(t))
            control_codes = get_mapping_ccm_controls(mapping_row)
            cis_benchmarks = get_mapping_cis_benchmarks(mapping_row)
            cis_controls = get_mapping_cis_controls(mapping_row)
        if not threat_ids:
            threat_ids = [OTHERS_THREAT_ID]
        threat_mapping_source = "csv" if mapping_row else "others"

        service = re.split(r"[._-]", check_id, maxsplit=1)[0] if check_id else None
        if not service:
            service = _pick_ci(obj, "service")

        # Extract Prowler/generic details for the finding detail drawer.
        details = {}
        for detail_key in (
            "ProductArn", "Remediation", "Compliance", "Resources",
            "Types", "RecordState", "ProductFields", "AwsAccountId",
            "FirstObservedAt", "UpdatedAt", "CreatedAt",
        ):
            val = obj.get(detail_key)
            if val is not None:
                details[detail_key] = val

        item = {
            "description": desc,
            "check_id": check_id,
            "title": title or desc,
            "severity": _extract_severity(obj, desc),
            "service": service,
            "region": _extract_region(obj),
            "threat_ids": threat_ids,
            "threat_mapping_source": threat_mapping_source,
            "control_codes": control_codes,
            "cis_benchmark": join_refs(cis_benchmarks),
            "cis_control": join_refs(cis_controls),
            "details": details,
        }
        require_finding_fields(item, f"JSON finding {index}")
        items.append(item)

    return require_items(items)
