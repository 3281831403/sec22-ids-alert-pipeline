"""Condition validation and hit assembly.

A condition is ``{"signature", "min_severity", "limit"}``.  The key set must
match exactly: an unknown extra member makes the condition malformed, the same
way a missing one does.  Every malformed condition is rejected before it can
touch the index, so a rejected request leaves the state -- counters, cache,
summary and serialised bytes -- exactly as it found it.

Assembly walks the postings of the requested 签名 in ``(-ts, id)`` order and
stops once the severity floor and the limit leave nothing more to collect.
The result is cached under the condition; a cache hit hands back a fresh copy
so a caller editing the returned list cannot alter what a later call sees.
"""

from __future__ import annotations

import re

from . import Meter

LEVELS = ("low", "medium", "high", "critical")
LIMIT_MAX = 50
_RANK = {name: position for position, name in enumerate(LEVELS)}
_SPEC_KEYS = frozenset(("signature", "min_severity", "limit"))
_SIGNATURE = re.compile(r"\d{1,3}(?:\.\d{1,3}){1,3}\Z")


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def validate(spec):
    """Return ``(ok, reason)`` for a condition."""
    if not isinstance(spec, dict):
        return False, "bad_spec"
    if set(spec) != _SPEC_KEYS:
        return False, "bad_spec"
    key = spec.get("signature")
    if not isinstance(key, str) or not _SIGNATURE.match(key):
        return False, "bad_signature"
    severity = spec.get("min_severity")
    if not isinstance(severity, str) or severity not in _RANK:
        return False, "bad_severity"
    limit = spec.get("limit")
    if not _is_int(limit):
        return False, "bad_limit"
    if limit < 1 or limit > LIMIT_MAX:
        return False, "bad_limit"
    return True, ""


def _hit(index, record_id):
    return {
        "id": record_id,
        "ts": index["ts"][record_id],
        "signature": index["sig"][record_id],
        "severity": LEVELS[index["sev"][record_id]],
        "src": index["src"][record_id],
    }


def _assemble(index, key, floor, limit, meter):
    sev = index["sev"]
    hits = []
    for record_id in index["postings"].get(key, ()):
        meter.charge(1)  # one unit per posting visited
        if sev[record_id] < floor:
            continue
        hits.append(_hit(index, record_id))
        meter.charge(1)  # one unit per emitted hit
        if len(hits) >= limit:
            break
    return hits


def run(index, cache, spec, meter=None):
    """Assemble the hits for an already validated condition."""
    meter = meter if meter is not None else Meter()
    key = spec["signature"]
    limit = spec["limit"]
    floor = _RANK[spec["min_severity"]]
    cache_key = (key, spec["min_severity"], limit)
    hits = cache.get(cache_key)
    if hits is None:
        hits = _assemble(index, key, floor, limit, meter)
        cache.put(cache_key, hits)
    return [dict(item) for item in hits]
