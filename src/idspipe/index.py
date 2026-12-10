"""Key index over accepted records.

Records are kept in columnar typed arrays instead of one dictionary per event,
which keeps the resident footprint flat when the collector replays a busy
hour.  Each accepted event files its id under its 签名 posting, so a lookup
touches only the records that can match.

Serialisation uses a compact, self describing text frame with no clock
readings: two identical builds therefore produce byte identical output, and
deserialising and re serialising restores the exact same bytes.  Postings are
derived from the rows on load rather than stored twice.
"""

from __future__ import annotations

import json
from array import array

from . import Meter
from .ingest import RANK

LEVELS = ("low", "medium", "high", "critical")

_MAGIC = "ID22"


def severity_rank(severity):
    """Numeric rank for a severity name; unknown names sort with the lowest."""
    return RANK.get(severity, 0)


def _make_index(ts, sig_idx, sev_idx, src_idx, sig_vocab, src_vocab,
                postings, src_counts, meter=None):
    return {
        "ts": ts,
        "sig_idx": sig_idx,
        "sev_idx": sev_idx,
        "src_idx": src_idx,
        "sig_vocab": sig_vocab,
        "src_vocab": src_vocab,
        "postings": postings,
        "src_counts": src_counts,
    }


class Builder:
    """Collects accepted events one at a time and finalises the index."""

    def __init__(self, meter=None):
        self.meter = meter
        self._ts = array("i")
        self._sig = array("h")
        self._sev = array("b")
        self._src = array("h")
        self._sig_map = {}
        self._src_map = {}
        self._postings = {}
        self._src_counts = {}

    def add(self, record):
        """File one normalised record tuple; one unit is charged."""
        if self.meter is not None:
            self.meter.charge(1)
        stamp, key, level, e1, _e2, _summary = record
        rid = len(self._ts)

        sig_pos = self._sig_map.get(key)
        if sig_pos is None:
            sig_pos = len(self._sig_map)
            self._sig_map[key] = sig_pos
        src_pos = self._src_map.get(e1)
        if src_pos is None:
            src_pos = len(self._src_map)
            self._src_map[e1] = src_pos

        self._ts.append(stamp)
        self._sig.append(sig_pos)
        self._sev.append(RANK[level])
        self._src.append(src_pos)
        self._postings.setdefault(sig_pos, array("i")).append(rid)
        self._src_counts[src_pos] = self._src_counts.get(src_pos, 0) + 1

    def finish(self):
        """Canonicalise vocabularies to sorted order and freeze the index."""
        sig_vocab = sorted(self._sig_map)
        src_vocab = sorted(self._src_map)
        sig_remap = [self._sig_map[key] for key in sig_vocab]
        src_remap = [self._src_map[src] for src in src_vocab]

        old_sig = sig_remap
        old_src = src_remap
        new_sig = {old: pos for pos, old in enumerate(old_sig)}
        new_src = {old: pos for pos, old in enumerate(old_src)}

        sig_idx = array("h", (new_sig[old] for old in self._sig))
        sev_idx = array("b", self._sev)
        src_idx = array("h", (new_src[old] for old in self._src))

        postings = {}
        for pos in range(len(sig_vocab)):
            old = sig_remap[pos]
            if old in self._postings:
                postings[pos] = array("i", self._postings[old])
        src_counts = {
            new_src[old]: count
            for old, count in self._src_counts.items()
        }
        return _make_index(self._ts, sig_idx, sev_idx, src_idx,
                           sig_vocab, src_vocab, postings, src_counts,
                           meter=self.meter)


def build(records, meter=None):
    """Build an index from normalised record tuples; one unit per record."""
    meter = meter if meter is not None else Meter()
    builder = Builder(meter)
    for record in records:
        builder.add(record)
    return builder.finish()


def serialize(index):
    """Write the index out as deterministic, self describing bytes."""
    ts = index["ts"]
    sig_idx = index["sig_idx"]
    sev_idx = index["sev_idx"]
    src_idx = index["src_idx"]

    row_parts = []
    previous = 0
    for position, stamp in enumerate(ts):
        delta = stamp if position == 0 else stamp - previous
        previous = stamp
        row_parts.append("%d,%d,%d,%d" % (
            delta, sig_idx[position], sev_idx[position], src_idx[position]))

    payload = {
        "magic": _MAGIC,
        "keys": list(index["sig_vocab"]),
        "srcs": list(index["src_vocab"]),
        "rows": ";".join(row_parts),
    }
    return json.dumps(payload, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def deserialize(data):
    """Rebuild an index from :func:`serialize` output, byte for byte."""
    payload = json.loads(data.decode("utf-8"))
    if payload.get("magic") != _MAGIC:
        raise ValueError("unknown index payload")

    sig_vocab = list(payload["keys"])
    src_vocab = list(payload["srcs"])

    ts = array("i")
    sig_idx = array("h")
    sev_idx = array("b")
    src_idx = array("h")
    postings = {}
    src_counts = {}
    stamp = 0
    rows_text = payload["rows"]
    if rows_text:
        for position, cell in enumerate(rows_text.split(";")):
            delta_text, sig_text, sev_text, src_text = cell.split(",")
            delta = int(delta_text)
            stamp = delta if position == 0 else stamp + delta
            sig_pos = int(sig_text)
            src_pos = int(src_text)
            ts.append(stamp)
            sig_idx.append(sig_pos)
            sev_idx.append(int(sev_text))
            src_idx.append(src_pos)
            postings.setdefault(sig_pos, array("i")).append(position)
            src_counts[src_pos] = src_counts.get(src_pos, 0) + 1

    return _make_index(ts, sig_idx, sev_idx, src_idx,
                       sig_vocab, src_vocab, postings, src_counts)
