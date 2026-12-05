class ScanValidationError(ValueError):
    pass


def norm(value):
    if value is None:
        return None
    text = str(value).strip()
    return text if text else None


def require_finding_fields(item, context):
    labels = {
        "check_id": "checkID",
        "title": "Title",
        "description": "Description",
    }
    missing = [labels[key] for key in labels if not norm(item.get(key))]
    if missing:
        raise ScanValidationError(
            f"Invalid scan report: unable to read {', '.join(missing)} for {context}."
        )


def require_items(items):
    if not items:
        raise ScanValidationError(
            "Invalid scan report: no findings with checkID, Title, and Description could be read."
        )
    return items
