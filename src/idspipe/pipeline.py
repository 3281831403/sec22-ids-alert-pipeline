"""End to end wiring.

``build`` turns a batch of raw lines into the state every later call works
against; ``search`` answers one condition; ``summarize`` and ``text`` expose the
run summary.

The intake is fed one line at a time so a very large batch never has to be
materialised twice, which keeps peak memory flat when the collector replays a
busy hour.  A rejected condition never touches the cache, the meter or the run
counters: rejection leaves the state byte for byte unchanged.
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
    """Build the state for a batch of raw lines."""
    meter = meter if meter is not None else Meter()
    builder = index_mod.Builder(meter)
    accepted = 0
    rejected = 0
    reasons = {}
    for line in lines:
        meter.charge(1)
        reason, record = ingest_mod.parse_line(line)
        if record is None:
            rejected += 1
            reasons[reason] = reasons.get(reason, 0) + 1
            continue
        accepted += 1
        builder.add(record)
    index_obj = builder.finish()
    return {
        "capacity": capacity,
        "records": [],
        "index": index_obj,
        "cache": cache_mod.Cache(capacity),
        "meter": Meter(),
        "stats": {
            "accepted": accepted,
            "rejected": rejected,
            "reject_reasons": reasons,
            "requests": 0,
            "hits": 0,
        },
    }


def search(state, spec):
    """Answer one condition; ``{"ok": bool, "hits": [...]}``.

    A malformed condition is reported as ``ok=False`` with empty hits and does
    not raise or mutate any part of the state.
    """
    ok, _reason = query_mod.validate(spec)
    if not ok:
        return {"ok": False, "hits": []}
    hits = query_mod.run(state["index"], state["cache"], spec,
                         meter=state["meter"])
    state["stats"]["requests"] += 1
    state["stats"]["hits"] += len(hits)
    return {"ok": True, "hits": hits}


def summarize(state):
    """Return the run summary for a state."""
    return report_mod.build(state)


def text(state):
    """Return the rendered run summary for a state."""
    return report_mod.render(report_mod.build(state))
