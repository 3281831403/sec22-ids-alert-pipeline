"""Bounded store for assembled result lists.

The store is keyed by an opaque string the caller builds.  When the store is
full one resident is dropped so a burst of distinct conditions cannot grow it
without bound.  Eviction is first-in first-out: deterministic, and a run of the
same conditions always leaves the same entries resident, so the cost of a
repeated batch is reproducible instead of depending on a random draw.

Values are handed back exactly as they were stored; callers that hand the
result to untrusted code are expected to copy it before returning.
"""

from __future__ import annotations

from collections import OrderedDict


class Cache:
    """A small key/value store with bounded resident count."""

    def __init__(self, capacity=8):
        self.capacity = int(capacity)
        self._data = OrderedDict()
        self.hits = 0
        self.misses = 0

    def get(self, key):
        if key in self._data:
            self.hits += 1
            return self._data[key]
        self.misses += 1
        return None

    def put(self, key, value):
        if key in self._data:
            self._data[key] = value
            return
        if len(self._data) >= self.capacity:
            if self.capacity <= 0:
                return
            self._data.popitem(last=False)
        self._data[key] = value

    def stats(self):
        return {"hits": self.hits, "misses": self.misses, "size": len(self._data)}

    def keys(self):
        return sorted(self._data, key=repr)
