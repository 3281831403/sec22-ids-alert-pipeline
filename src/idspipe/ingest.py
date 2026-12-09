"""Intake for raw 入侵检测告警 output.

The collector hands over one text line per event, six pipe separated segments:
timestamp, 签名, severity, 源地址, 目的地址 and 摘要.

Intake is strict: a line is accepted only when it carries exactly six
segments and every segment matches the documented shape.  Anything else is
rejected with exactly one reason code, so the per-reason counts always add up
to the number of rejected lines.  A malformed segment must never reach the
payload list.

Each raw line is charged one unit, which keeps intake accounting small and
proportional to the batch size.

``parse_line`` returns the compact per-record tuple the index is built from,
which lets the pipeline file a huge batch straight into the index arrays
instead of materialising a record dict for every line.
"""

from __future__ import annotations

import re

from . import Meter

LEVELS = ("low", "medium", "high", "critical")

_TS = re.compile(r"[0-9]{10}\Z")
_KEY = re.compile(r"\d{1,3}(?:\.\d{1,3}){1,3}\Z")
_IP = re.compile(
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\Z"
)

TS_MIN = 1600000000
TS_MAX = 1900000000
SRC_MAX = 15
MSG_MAX = 100


def clean_message(message):
    """Collapse runs of whitespace inside a message."""
    return " ".join(message.split())


def parse_line(line, meter=None):
    """Parse one raw line.

    Returns ``(tuple, reason)``.  On success exactly one of the two is
    non-empty: the tuple is ``(ts, signature, severity, src, dst, summary)``
    with severity already lower-cased.  On failure the tuple is ``None`` and
    ``reason`` names the single rule that rejected the line.
    """
    meter = meter if meter is not None else Meter()
    meter.charge(1)
    parts = line.strip().split("|")
    if len(parts) != 6:
        return None, "bad_fields"
    ts_text, key, severity, src, dst, message = parts

    if not _TS.match(ts_text):
        return None, "bad_ts"
    stamp = int(ts_text)
    if not TS_MIN <= stamp <= TS_MAX:
        return None, "bad_ts"

    if not _KEY.match(key):
        return None, "bad_signature"

    severity = severity.lower()
    if severity not in LEVELS:
        return None, "bad_severity"

    if not _IP.match(src) or len(src) > SRC_MAX:
        return None, "bad_src"
    if not _IP.match(dst):
        return None, "bad_dst"

    message = clean_message(message)
    if not message or len(message) > MSG_MAX:
        return None, "bad_summary"

    return (stamp, key, severity, src, dst, message), ""


def parse_lines(lines, meter=None):
    """Split raw lines into records.

    Returns ``(records, reasons)``.  ``reasons`` maps a short code to the number
    of lines dropped for it; ids are assigned in acceptance order starting at 0.
    """
    meter = meter if meter is not None else Meter()
    records = []
    reasons = {}
    for line in lines:
        fields, reason = parse_line(line, meter=meter)
        if fields is None:
            reasons[reason] = reasons.get(reason, 0) + 1
            continue
        stamp, key, severity, src, dst, message = fields
        records.append(
            {
                "id": len(records),
                "ts": stamp,
                "signature": key,
                "severity": severity,
                "src": src,
                "dst": dst,
                "summary": message,
            }
        )
    return records, reasons
