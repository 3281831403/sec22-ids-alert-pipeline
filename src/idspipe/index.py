"""Key index over accepted records.

The index keeps compact parallel arrays rather than a copy of every payload
dict, so a large batch does not have to live twice in memory.  For every
record id it remembers the timestamp, 签名, severity rank and 源地址; that is
exactly what a hit needs.

Postings per 签名 are sorted newest first (``(-ts, id)``), so answering a
condition is a prefix walk and stops as soon as the limit is satisfied.

The serialised form is canonical -- sorted vocabularies, delta encoded
timestamps, no whitespace, no clock readings and no randomness -- so the same
batch always yields the same bytes and a deserialised index serialises back
to exactly those bytes.
"""

from __future__ import annotations

import json

from . import Meter

LEVELS = ("low", "medium", "high", "critical")

_RANK = {name: position for position, name in enumerate(LEVELS)}

_MAGIC = "ID21"


def severity_rank(severity):
    """Numeric rank for a severity name; unknown names sort with the lowest."""
    return _RANK.get(severity, 0)


def _postings(ids, ts):
    """Group ids by 签名, newest first, ties broken by id."""
    grouped = {}
    for record_id in ids:
        grouped.setdefault(record_id[1], []).append(record_id[0])
    for key in grouped:
        grouped[key].sort(key=lambda rid: (-ts[rid], rid))
    return grouped


def build_arrays(ts, sig, sev, src):
    """Assemble the index from compact per-id arrays.

    Filing a record into its 签名 posting list is part of the build, so the
    caller accounts for one unit per accepted record; see :func:`build`.
    """
    n = len(ts)
    postings = {}
    for record_id in range(n):
        postings.setdefault(sig[record_id], []).append(record_id)
    for key in postings:
        postings[key].sort(key=lambda rid: (-ts[rid], rid))
    return {"n": n, "ts": ts, "sig": sig, "sev": sev, "src": src, "postings": postings}


def build(records, meter=None):
    """Build the index from record dicts; one unit is charged per record."""
    meter = meter if meter is not None else Meter()
    for _record in records:
        meter.charge(1)
    ts = [record["ts"] for record in records]
    sig = [record["signature"] for record in records]
    sev = [severity_rank(record["severity"]) for record in records]
    src = [record["src"] for record in records]
    return build_arrays(ts, sig, sev, src)


def _compact(index):
    ts = index["ts"]
    sigs = sorted(set(index["sig"]))
    srcs = sorted(set(index["src"]))
    sig_pos = {name: position for position, name in enumerate(sigs)}
    src_pos = {name: position for position, name in enumerate(srcs)}
    records = []
    previous = 0
    for position in range(index["n"]):
        stamp = ts[position]
        records.append(
            [
                stamp if position == 0 else stamp - previous,
                sig_pos[index["sig"][position]],
                index["sev"][position],
                src_pos[index["src"][position]],
            ]
        )
        previous = stamp
    return sigs, srcs, records


def serialize(index):
    """Write the index out as bytes."""
    sigs, srcs, records = _compact(index)
    payload = {
        "magic": _MAGIC,
        "sigs": sigs,
        "srcs": srcs,
        "recs": records,
    }
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def deserialize(data):
    """Rebuild an index from :func:`serialize` output."""
    payload = json.loads(data.decode("utf-8"))
    if payload.get("magic") != _MAGIC:
        raise ValueError("unknown index payload")
    sigs = payload["sigs"]
    srcs = payload["srcs"]
    records = payload["recs"]
    ts = []
    sig = []
    sev = []
    src = []
    stamp = 0
    for position, (delta, sig_pos, rank, src_pos) in enumerate(records):
        stamp = stamp + delta if position else delta
        ts.append(stamp)
        sig.append(sigs[sig_pos])
        sev.append(rank)
        src.append(srcs[src_pos])
    return build_arrays(ts, sig, sev, src)
