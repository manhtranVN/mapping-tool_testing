import re


ASSIGNMENT_RE = re.compile(
    r"^\s*(?:var\s+|let\s+|const\s+)?scoutsuite_results\s*=",
    flags=re.I,
)


def scoutsuite_js_to_json_text(text):
    match = ASSIGNMENT_RE.match(text or "")
    if not match:
        raise ValueError("Invalid ScoutSuite JS report: expected `scoutsuite_results = { ... }`.")

    json_text = text[match.end():].strip()
    if json_text.endswith(";"):
        json_text = json_text[:-1].rstrip()

    if not json_text.startswith("{"):
        raise ValueError("Invalid ScoutSuite JS report: expected JSON object after `scoutsuite_results =`.")

    return json_text
