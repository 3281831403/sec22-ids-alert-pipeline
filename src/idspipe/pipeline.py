"""End to end wiring.

``build`` turns a batch of raw lines into the state every later call works
against; ``search`` answers one condition; ``summarize`` and ``text`` expose the
run summary.

The intake is fed one line at a time so a very large batch never has to be
materialised twice, which keeps peak memory flat when the collector replays a
busy hour.  Only accepted lines become records, and their ids are assigned in
acceptance order, so a rejected segment can never shift a later id.

A malformed condition is rejected at the entry point: it is not counted as a
request, not counted as a hit, not cached, and leaves the state byte for byte
as it was.
"""

from __future__ import annotations

from . import Meter
from . import cache as cache_mod
from . import index as index_mod
from . import ingest as ingest_mod
from . import query as query_mod
from . import report as report_mod

DEFAULT_CAPACITY = 8


def build(lines, capacity=DEFAULT_CAPACITY, meter=None):
    """Build the state for a batch of raw lines.

    Lines are parsed one at a time and filed straight into the index arrays,
    so peak memory stays close to one compact representation of the batch.
    """
    meter = meter if meter is not None else Meter()
    ts = []
    sig = []
    sev = []
    src = []
    reasons = {}
    rejected = 0
    for line in lines:
        fields, reason = ingest_mod.parse_line(line, meter=meter)
        if fields is None:
            rejected += 1
            reasons[reason] = reasons.get(reason, 0) + 1
            continue
        stamp, key, level, e1, _e2, _message = fields
        meter.charge(1)  # one unit to file the accepted record into the index
        ts.append(stamp)
        sig.append(key)
        sev.append(index_mod.severity_rank(level))
        src.append(e1)
    index_obj = index_mod.build_arrays(ts, sig, sev, src)
    return {
        "capacity": capacity,
        "index": index_obj,
        "cache": cache_mod.Cache(capacity),
        "meter": Meter(),
        "stats": {
            "accepted": len(ts),
            "rejected": rejected,
            "reject_reasons": reasons,
            "requests": 0,
            "hits": 0,
        },
    }


def search(state, spec):
    """Answer one condition; ``{"ok": bool, "hits": [...]}``.

    A malformed condition returns ``{"ok": False, "hits": []}`` and changes
    nothing in the state.
    """
    ok, _reason = query_mod.validate(spec)
    if not ok:
        return {"ok": False, "hits": []}
    hits = query_mod.run(state["index"], state["cache"], spec, meter=state["meter"])
    state["stats"]["requests"] += 1
    state["stats"]["hits"] += len(hits)
    return {"ok": True, "hits": hits}


def summarize(state):
    """Return the run summary for a state."""
    return report_mod.build(state)


def text(state):
    """Return the rendered run summary for a state."""
    return report_mod.render(report_mod.build(state))
