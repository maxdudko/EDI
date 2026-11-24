from datetime import UTC, datetime


def run(payload: object) -> object:
    text = ""
    if isinstance(payload, dict):
        raw = payload.get("text")
        if isinstance(raw, str):
            text = raw
    events: list[dict[str, str]] = []
    errors: list[dict[str, object]] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        event = _event(line)
        if event is None:
            errors.append({"line": line_number, "reason": "malformed_record"})
        else:
            events.append(event)
    return {"schema_version": 1, "events": events, "errors": errors}


def _event(line: str) -> dict[str, str] | None:
    parts = line.split("|", 4)
    if len(parts) != 5 or parts[0] != "EVT":
        return None
    raw_ms, raw_severity, source, message = parts[1], parts[2], parts[3], parts[4]
    if raw_severity == "debug":
        severity = "debug"
    elif raw_severity == "info":
        severity = "info"
    elif raw_severity == "warning":
        severity = "warning"
    elif raw_severity == "error":
        severity = "error"
    else:
        return None
    if not raw_ms.isdigit() or source == "" or message == "":
        return None
    try:
        seconds, millis = divmod(int(raw_ms), 1000)
        moment = datetime.fromtimestamp(seconds, UTC)
        timestamp = moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{millis:03d}Z"
    except (OverflowError, OSError, ValueError):
        return None
    return {
        "timestamp": timestamp,
        "severity": severity,
        "source": source,
        "message": message,
    }
