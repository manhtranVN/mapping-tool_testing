import os
from .csv_parser import parse_mapping_csv
from .json_parser import parse_generic_json
from .html_parser import parse_html_fallback


def parse_input_file(path, tool):
    ext = os.path.splitext(path.lower())[1]
    if ext == ".csv":
        return parse_mapping_csv(path, tool)
    if ext in (".json", ".js"):
        return parse_generic_json(path, tool)
    if ext in [".html", ".htm"]:
        return parse_html_fallback(path, tool)
    raise ValueError(f"Unsupported extension: {ext}")
