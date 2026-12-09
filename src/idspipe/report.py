"""Run summary.

The summary is the only thing most operators look at, so it stays small and
flat: counters, the distinct 签名 seen, the cache counters and the busiest
源地址.

It is a pure function of the state: no clock reading and no randomness, so the
same batch always renders the same text.  The rendered form sorts its keys and
uses a stable layout because it is pasted into incident tickets and compared
between runs.
"""

from __future__ import annotations

import json

TOP_SOURCES = 3


def _top_sources(index):
    counts = {}
    for name in index["src"]:
        counts[name] = counts.get(name, 0) + 1
    ranked = sorted(counts, key=lambda name: (-counts[name], name))
    return [{"src": name, "count": counts[name]} for name in ranked[:TOP_SOURCES]]


def build(state):
    """Collect the counters for a run."""
    stats = state["stats"]
    cache = state["cache"].stats()
    index = state["index"]
    return {
        "accepted": int(stats.get("accepted", 0)),
        "rejected": int(stats.get("rejected", 0)),
        "reject_reasons": dict(stats.get("reject_reasons", {})),
        "records": int(stats.get("accepted", 0)),
        "signatures": len(index["postings"]),
        "requests": int(stats.get("requests", 0)),
        "hits": int(stats.get("hits", 0)),
        "cache_hits": int(cache["hits"]),
        "cache_misses": int(cache["misses"]),
        "top_sources": _top_sources(index),
        "version": "1",
    }


def render(report):
    """Render a summary as text."""
    return json.dumps(report, indent=1, sort_keys=True)
