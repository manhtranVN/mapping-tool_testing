import csv
import json
import os
import re
from functools import lru_cache


def norm(v):
    if v is None:
        return None
    s = str(v).strip()
    return s if s else None


def _is_empty_ref(v):
    s = norm(v)
    return not s or s.lower() in {"n/a", "na", "none", "null", "-", "0"}


def split_multi(v):
    v = norm(v)
    if not v:
        return []
    return [x.strip() for x in v.split(",") if x.strip() and not _is_empty_ref(x)]


def pick_field(row, *keys):
    if not isinstance(row, dict):
        return None

    lowered = {str(k).lower(): v for k, v in row.items()}
    for key in keys:
        value = row.get(key)
        if not _is_empty_ref(value):
            return norm(value)

        value = lowered.get(str(key).lower())
        if not _is_empty_ref(value):
            return norm(value)

    return None


def get_mapping_check_id(row):
    return pick_field(
        row,
        "Ground Truth",
        "CheckID",
        "Check ID",
        "CHECK_ID",
        "check_id",
        "checkID",
        "checkId",
    )


def get_mapping_threat_ids(row):
    return split_multi(pick_field(row, "CSA Top Cloud Threats", "CSA Top 11 Threats", "Threats"))


def get_mapping_ccm_controls(row):
    return split_multi(pick_field(row, "CCMv4 Control ID", "CCM Control", "CCMv4"))


def get_mapping_cis_benchmarks(row):
    return split_multi(pick_field(row, "CIS AWS 6.0", "AWS CIS Benchmark", "CIS Benchmark", "CIS"))


def get_mapping_cis_controls(row):
    return split_multi(pick_field(row, "CIS Control", "CIS Controls"))


def join_refs(values):
    clean = []
    seen = set()
    for value in values or []:
        v = norm(value)
        if _is_empty_ref(v):
            continue
        key = v.lower()
        if key in seen:
            continue
        seen.add(key)
        clean.append(v)
    return ", ".join(clean) if clean else None


def canonical_id(value):
    v = norm(value)
    if not v:
        return None
    return re.sub(r"[^a-z0-9]", "", v.lower())


def _candidates(check_id):
    raw = norm(check_id)
    if not raw:
        return []

    values = [raw]
    values.append(re.sub(r"[_-]", ".", raw))
    values.append(re.sub(r"([._-])\d+$", "", raw))
    values.append(re.sub(r"([._-])\d+$", "", re.sub(r"[_-]", ".", raw)))

    out = []
    seen = set()
    for v in values:
        c = canonical_id(v)
        if c and c not in seen:
            seen.add(c)
            out.append(c)
    return out


def _mapping_file_for_tool(tool):
    base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    mapping_dir = os.path.join(base_dir, "mapping_data")
    name = f"{tool.lower()}_output.csv"
    return os.path.join(mapping_dir, name)


def _scoutsuite_checks_file():
    base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    return os.path.join(base_dir, "mapping_data", "scoutsuite_checks.json")


@lru_cache(maxsize=8)
def load_tool_mapping(tool):
    path = _mapping_file_for_tool(tool)
    if not os.path.exists(path):
        return {}

    index = {}
    with open(path, "r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            key = canonical_id(get_mapping_check_id(row))
            if key:
                index[key] = row

    return index


@lru_cache(maxsize=1)
def load_scoutsuite_checks():
    path = _scoutsuite_checks_file()
    if not os.path.exists(path):
        return {}

    with open(path, "r", encoding="utf-8-sig") as f:
        data = json.load(f)
    return data if isinstance(data, dict) else {}


def get_mapping_catalog_stats(tool="scoutsuite"):
    tool_lower = (tool or "").strip().lower()
    mapping = load_tool_mapping(tool_lower)
    if tool_lower == "scoutsuite":
        checks = load_scoutsuite_checks()
        param_count = sum(
            1
            for definition in checks.values()
            if isinstance(definition, dict)
            and isinstance(definition.get("key"), str)
            and _ARG_TOKEN_RE.search(definition["key"])
        )
        return {
            "mapping_rows": len(mapping),
            "definitions": len(checks),
            "parameterized_definitions": param_count,
        }
    return {
        "mapping_rows": len(mapping),
        "definitions": 0,
        "parameterized_definitions": 0,
    }



_ARG_TOKEN_RE = re.compile(r"_ARG_\d+_", flags=re.I)
_ARG_FUNCTION_RE = re.compile(
    r"_[A-Z][A-Z0-9_]*_\(\s*_ARG_\d+_\s*\)",
    flags=re.I,
)


@lru_cache(maxsize=512)
def _template_regex(template):
    value = norm(template)
    if not value or not _ARG_TOKEN_RE.search(value):
        return None
    
    placeholders = []

    def stash(_match):
        token = f"\x00{len(placeholders)}\x00"
        placeholders.append(token)
        return token

    prepared = _ARG_FUNCTION_RE.sub(stash, value)
    prepared = _ARG_TOKEN_RE.sub(stash, prepared)
    pattern = re.escape(prepared)
    for token in placeholders:
        pattern = pattern.replace(re.escape(token), r".+?")
    return re.compile(rf"^{pattern}$", flags=re.I)


def _template_matches(template, actual):
    expected = norm(template)
    observed = norm(actual)
    if not expected or not observed:
        return False

    regex = _template_regex(expected)
    if regex:
        if regex.fullmatch(observed):
            return True
        if expected.lower().endswith(".json"):
            suffixless_regex = _template_regex(expected[:-5])
            return bool(suffixless_regex and suffixless_regex.fullmatch(observed))
        return False
    return expected.casefold() == observed.casefold()


def _template_specificity(template):
    value = norm(template) or ""
    value = _ARG_FUNCTION_RE.sub("", value)
    value = _ARG_TOKEN_RE.sub("", value)
    return len(value)


_SCOUTSUITE_MATCH_FIELDS = (
    ("rationale", 8),
    ("remediation", 6),
    ("description", 5),
    ("path", 4),
    ("display_path", 3),
    ("dashboard_name", 2),
    ("service", 1),
)


def _scoutsuite_definition_score(definition, finding):
    if not isinstance(finding, dict):
        return 0

    score = 0
    for field, weight in _SCOUTSUITE_MATCH_FIELDS:
        expected = definition.get(field)
        observed = finding.get(field)
        if expected is None or observed is None:
            continue
        if _template_matches(expected, observed):
            score += weight
    return score


def _resolve_scoutsuite_template(index, check_id, finding=None):
    runtime_id = norm(check_id)
    if not runtime_id:
        return None

    candidates = []
    for definition_id, definition in load_scoutsuite_checks().items():
        if not isinstance(definition, dict):
            continue

        key_template = definition.get("key")
        if not key_template or not _template_matches(key_template, runtime_id):
            continue

        row = index.get(canonical_id(definition_id))
        if row:
            candidates.append(
                (
                    _scoutsuite_definition_score(definition, finding),
                    _template_specificity(key_template),
                    definition_id,
                    row,
                )
            )

    if not candidates:
        return None
    if len(candidates) == 1:
        return candidates[0][3]

    candidates.sort(key=lambda candidate: candidate[:2], reverse=True)
    best_rank = candidates[0][:2]
    if candidates[1][:2] == best_rank:
        return None
    return candidates[0][3]


def resolve_mapping_row(tool, check_id, finding=None):
    index = load_tool_mapping(tool)
    for candidate in _candidates(check_id):
        row = index.get(candidate)
        if row:
            return row

    if (tool or "").strip().lower() == "scoutsuite":
        return _resolve_scoutsuite_template(index, check_id, finding)
    return None
