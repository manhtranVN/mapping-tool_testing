import re
from html import unescape
from html.parser import HTMLParser

from .mapping_catalog import (
    get_mapping_ccm_controls,
    get_mapping_cis_benchmarks,
    get_mapping_cis_controls,
    get_mapping_threat_ids,
    join_refs,
    resolve_mapping_row,
)
from .validation import ScanValidationError, require_finding_fields, require_items

OTHERS_THREAT_ID = 12


def norm(v):
    if v is None:
        return None
    s = str(v).strip()
    return s if s else None


def _pick(row, *keys):
    lowered = {str(k).lower(): v for k, v in row.items()}
    for k in keys:
        if k in row and norm(row.get(k)):
            return norm(row.get(k))
        v = lowered.get(str(k).lower())
        if norm(v):
            return norm(v)
    return None


def _canonical_header(value):
    return re.sub(r"[^a-z0-9]+", " ", norm(value).lower()).strip() if norm(value) else ""


def _collapse_cell_text(value):
    value = unescape(value or "")
    value = value.replace("\xa0", " ")
    value = re.sub(r"[ \t\r\f\v]+", " ", value)
    value = re.sub(r"\n\s*", "\n", value)
    return value.strip()


class _TableExtractor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tables = []
        self._in_table = False
        self._table_depth = 0
        self._current_table = None
        self._current_row = None
        self._current_cell = None
        self._cell_tag = None
        self._skip_depth = 0

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag in {"script", "style"}:
            self._skip_depth += 1
            return
        if self._skip_depth:
            return

        if tag == "table":
            if not self._in_table:
                self._in_table = True
                self._table_depth = 1
                self._current_table = []
            else:
                self._table_depth += 1
            return

        if not self._in_table:
            return

        if tag == "tr":
            self._current_row = []
        elif tag in {"td", "th"} and self._current_row is not None:
            self._current_cell = []
            self._cell_tag = tag
        elif tag in {"br", "p", "li"} and self._current_cell is not None:
            if self._current_cell and not self._current_cell[-1].endswith("\n"):
                self._current_cell.append("\n")

    def handle_endtag(self, tag):
        tag = tag.lower()
        if self._skip_depth:
            if tag in {"script", "style"}:
                self._skip_depth -= 1
            return

        if tag == "table" and self._in_table:
            self._table_depth -= 1
            if self._table_depth == 0:
                self.tables.append(self._current_table or [])
                self._current_table = None
                self._in_table = False
            return

        if not self._in_table:
            return

        if tag in {"td", "th"} and self._current_cell is not None:
            self._current_row.append((self._cell_tag, _collapse_cell_text("".join(self._current_cell))))
            self._current_cell = None
            self._cell_tag = None
        elif tag == "tr" and self._current_row is not None:
            if self._current_table is not None and self._current_row:
                self._current_table.append(self._current_row)
            self._current_row = None

    def handle_data(self, data):
        if self._skip_depth:
            return
        if self._current_cell is not None:
            self._current_cell.append(data)


def _rows_from_html_tables(raw):
    parser = _TableExtractor()
    parser.feed(raw)

    rows = []
    for table in parser.tables:
        headers = None
        for raw_row in table:
            cell_values = [cell[1] for cell in raw_row]
            if not any(cell_values):
                continue

            if any(cell[0] == "th" for cell in raw_row):
                headers = cell_values
                continue

            if not headers or len(headers) < 2:
                continue

            row = {}
            for idx, header in enumerate(headers):
                if idx >= len(cell_values):
                    break
                row[header] = cell_values[idx]
                canonical = _canonical_header(header)
                if canonical:
                    row[canonical] = cell_values[idx]

            if _pick(row, "Check ID", "CHECK_ID", "check id", "check_id"):
                rows.append(row)

    return rows


def _item_from_table_row(row, tool):
    check_id = _pick(
        row,
        "CHECK_ID",
        "CheckID",
        "Check ID",
        "check id",
        "check_id",
        "checkID",
        "checkId",
        "Ground Truth",
        "ground_truth",
    )
    row_title = _pick(row, "CHECK_TITLE", "CheckTitle", "Check Title", "check title", "Title", "title")
    if (tool or "").lower() == "prowler":
        row_desc = _pick(
            row,
            "STATUS_EXTENDED",
            "Status Extended",
            "status extended",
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
            "Status Extended",
            "status extended",
            "status_extended",
        )

    mapping_row = resolve_mapping_row(tool, check_id) if check_id else None

    desc = row_desc or row_title or "No description"
    title = row_title or desc

    threat_ids = []
    if mapping_row:
        for t in get_mapping_threat_ids(mapping_row):
            if t.isdigit():
                threat_ids.append(int(t))
    if not threat_ids:
        threat_ids = [OTHERS_THREAT_ID]

    control_codes = get_mapping_ccm_controls(mapping_row) if mapping_row else []
    cis_benchmarks = get_mapping_cis_benchmarks(mapping_row or row)
    cis_controls = get_mapping_cis_controls(mapping_row or row)

    severity = _pick(row, "severity", "Severity", "SEVERITY")
    service = None
    if check_id:
        service = re.split(r"[._-]", check_id, maxsplit=1)[0]
    if not service:
        service = _pick(row, "SERVICE_NAME", "Service Name", "service name", "service_name", "service", "Service", "SERVICE")
    region = _pick(row, "REGION", "region", "Region")

    return {
        "description": desc,
        "check_id": check_id,
        "title": title,
        "severity": severity,
        "service": service,
        "region": region,
        "threat_ids": threat_ids,
        "threat_mapping_source": "csv" if mapping_row else "others",
        "control_codes": control_codes,
        "cis_benchmark": join_refs(cis_benchmarks),
        "cis_control": join_refs(cis_controls),
    }


def parse_html_fallback(path, tool):
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        raw = f.read()

    table_rows = _rows_from_html_tables(raw)
    if table_rows:
        items = []
        for index, row in enumerate(table_rows, start=1):
            item = _item_from_table_row(row, tool)
            require_finding_fields(item, f"HTML table row {index}")
            items.append(item)
        return require_items(items)

    raise ScanValidationError(
        "Invalid scan report: no HTML table rows with checkID, Title, and Description could be read."
    )
