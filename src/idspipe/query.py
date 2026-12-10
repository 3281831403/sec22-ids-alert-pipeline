"""Condition validation and hit assembly.

A condition is exactly ``{"signature", "min_severity", "limit"}`` with no extra
keys.  Validation is strict so a malformed condition is rejected before any
state is touched: nothing is cached, metered or counted on rejection.

Assembly reads the per-签名 posting rather than walking every record.  On a
cache miss the posting is charged one unit per candidate and its ids are sorted
newest first and cached; the severity floor and the limit are then applied to
fresh copies, so a caller mutating a returned list cannot poison later
answers.
"""

from __future__ import annotations

import re
from array import array

from .ingest import RANK

LEVELS = ("low", "medium", "high", "critical")
LIMIT_MAX = 50

_EMPTY = array("i")

_SIGNATURE = re.compile(r"\d{1,3}(?:\.\d{1,3}){1,3}\Z")

_REQUIRED = frozenset(("signature", "min_severity", "limit"))


def validate(spec):
    """Return ``(ok, reason)`` for a condition."""
    if not isinstance(spec, dict):
        return False, "bad_spec"
    if set(spec) != _REQUIRED:
        return False, "bad_spec"
    key = spec["signature"]
    if not isinstance(key, str) or not _SIGNATURE.match(key):
        return False, "bad_signature"
    severity = spec["min_severity"]
    if not isinstance(severity, str) or severity not in RANK:
        return False, "bad_severity"
    limit = spec["limit"]
    if isinstance(limit, bool) or not isinstance(limit, int):
        return False, "bad_limit"
    if limit < 1 or limit > LIMIT_MAX:
        return False, "bad_limit"
    return True, ""


def _hit(index, rid):
    return {
        "id": rid,
        "ts": index["ts"][rid],
        "signature": index["sig_vocab"][index["sig_idx"][rid]],
        "severity": LEVELS[index["sev_idx"][rid]],
        "src": index["src_vocab"][index["src_idx"][rid]],
    }


def run(index, cache, spec, meter=None):
    """Assemble the hits for an already validated condition."""
    from . import Meter

    meter = meter if meter is not None else Meter()
    key = spec["signature"]
    limit = spec["limit"]
    floor = RANK[spec["min_severity"]]

    ordered = cache.get(key)
    if ordered is None:
        sig_pos = None
        for position, name in enumerate(index["sig_vocab"]):
            meter.charge(1)
            if name == key:
                sig_pos = position
                break
        if sig_pos is None:
            ordered = ()
        else:
            candidates = index["postings"].get(sig_pos, _EMPTY)
            for _rid in candidates:
                meter.charge(1)
            ordered = tuple(
                sorted(candidates,
                       key=lambda rid: (-index["ts"][rid], rid))
            )
        cache.put(key, ordered)

    hits = []
    for rid in ordered:
        if index["sev_idx"][rid] < floor:
            continue
        hits.append(_hit(index, rid))
        if len(hits) >= limit:
            break
    return hits
