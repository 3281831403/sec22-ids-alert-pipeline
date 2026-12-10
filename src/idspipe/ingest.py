"""Intake for raw 入侵检测告警 output.

The collector hands over one text line per event, six pipe separated segments:
timestamp, 签名, severity, 源地址, 目的地址 and 摘要.  Intake is strict: a line
is either a complete, well formed event or it is rejected with a reason code,
and a rejected line never reaches the index.  The gates mirror the independent
reference reader exactly, in the same order, so the counted acceptance numbers
are reproducible:

    bad_fields     not a string, or not exactly six pipe separated segments
    bad_ts         timestamp is not ten digits or outside 1600000000..1900000000
    bad_signature  签名 is not a dotted numeric token
    bad_severity   severity name (case insensitive) is unknown
    bad_src        源地址 is not an IPv4 literal or longer than 15 characters
    bad_dst        目的地址 is not an IPv4 literal
    empty_message  摘要 is blank after whitespace collapsing
    long_message   摘要 is longer than 100 characters after collapsing

Each accepted event is returned as a normalised tuple; severity names are
lower cased and the message whitespace is collapsed at the door.
"""

from __future__ import annotations

import re

LEVELS = ("low", "medium", "high", "critical")
RANK = {name: position for position, name in enumerate(LEVELS)}

MSG_MAX = 100
E1_MAX = 15

_TS = re.compile(r"[0-9]{10}\Z")
_KEY = re.compile(r"\d{1,3}(?:\.\d{1,3}){1,3}\Z")
_IP = re.compile(
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\Z"
)

TS_MIN = 1600000000
TS_MAX = 1900000000


def clean_message(message):
    """Collapse runs of whitespace inside a message."""
    return " ".join(message.split())


def parse_line(line):
    """Validate one raw line.

    Returns ``(reason, record)``: ``reason`` is ``None`` and ``record`` is a
    normalised ``(ts, signature, severity, src, dst, summary)`` tuple when the
    line is accepted; otherwise ``record`` is ``None`` and ``reason`` is one of
    the documented gate codes.
    """
    if not isinstance(line, str):
        return "bad_fields", None
    parts = line.strip().split("|")
    if len(parts) != 6:
        return "bad_fields", None
    ts_text, key, severity, e1, e2, message = parts

    if not _TS.match(ts_text):
        return "bad_ts", None
    stamp = int(ts_text)
    if not TS_MIN <= stamp <= TS_MAX:
        return "bad_ts", None

    if not _KEY.match(key):
        return "bad_signature", None

    level = severity.lower()
    if level not in RANK:
        return "bad_severity", None

    if not _IP.match(e1) or len(e1) > E1_MAX:
        return "bad_src", None
    if not _IP.match(e2):
        return "bad_dst", None

    summary = clean_message(message)
    if not summary:
        return "empty_message", None
    if len(summary) > MSG_MAX:
        return "long_message", None

    return None, (stamp, key, level, e1, e2, summary)


def parse_lines(lines, meter=None):
    """Split raw lines into normalised record tuples.

    Returns ``(records, reasons)``; ``reasons`` maps a gate code to the number
    of lines dropped for it.  One unit is charged per line examined.
    """
    from . import Meter

    meter = meter if meter is not None else Meter()
    records = []
    reasons = {}
    for line in lines:
        meter.charge(1)
        reason, record = parse_line(line)
        if record is None:
            reasons[reason] = reasons.get(reason, 0) + 1
        else:
            records.append(record)
    return records, reasons
