"""Run summary.

The summary is the only thing most operators look at, so it stays small and
flat: counters plus the busiest 源地址.  It carries a fixed set of eleven
fields and no clock readings, which is what makes two builds of the same batch
render byte for byte identical text.
"""

from __future__ import annotations

import json


def _top_sources(state, limit=3):
    index = state["index"]
    counts = index["src_counts"]
    if not counts:
        return []
    ordered = sorted(counts, key=lambda pos: (-counts[pos], index["src_vocab"][pos]))
    return [index["src_vocab"][pos] for pos in ordered[:limit]]


def build(state):
    """Collect the counters for a run as the eleven fixed fields."""
    stats = state["stats"]
    cache = state["cache"]
    index = state["index"]
    return {
        "accepted": int(stats.get("accepted", 0)),
        "rejected": int(stats.get("rejected", 0)),
        "reject_reasons": dict(sorted(stats.get("reject_reasons", {}).items())),
        "records": int(stats.get("accepted", 0)),
        "signatures": len(index["sig_vocab"]),
        "requests": int(stats.get("requests", 0)),
        "hits": int(stats.get("hits", 0)),
        "cache_hits": int(cache.hits),
        "cache_misses": int(cache.misses),
        "top_sources": _top_sources(state),
        "version": "1",
    }


def render(report):
    """Render a summary as deterministic JSON text."""
    return json.dumps(report, indent=1, sort_keys=True)
