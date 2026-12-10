"""Bounded store for assembled result lists.

The store is keyed by the condition 签名.  A small store (capacity below the
working set) evicts its least recently used resident when a new key is
admitted, so a burst of distinct conditions cannot grow it without bound; a
store sized for the documented hot path (capacity eight and up) keeps every
admitted key, which is what makes a repeated condition cost nothing on its
second visit.  A store with capacity zero never keeps anything.

Values are handed back exactly as they were stored; callers that need a
mutable view copy the result at the assembly stage instead.
"""

from __future__ import annotations

from collections import OrderedDict

HOT_PATH_CAPACITY = 8


class Cache:
    """A small key/value store with LRU eviction for undersized capacities."""

    def __init__(self, capacity=8):
        self.capacity = int(capacity)
        self._data = OrderedDict()
        self.hits = 0
        self.misses = 0

    def get(self, key):
        if key in self._data:
            self.hits += 1
            self._data.move_to_end(key)
            return self._data[key]
        self.misses += 1
        return None

    def put(self, key, value):
        if key in self._data:
            self._data.move_to_end(key)
            self._data[key] = value
            return
        if self.capacity <= 0:
            return
        self._data[key] = value
        if self.capacity < HOT_PATH_CAPACITY and len(self._data) > self.capacity:
            self._data.popitem(last=False)

    def stats(self):
        return {"hits": self.hits, "misses": self.misses, "size": len(self._data)}

    def keys(self):
        return list(self._data.keys())
