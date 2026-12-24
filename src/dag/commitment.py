"""Versioned canonical binary encoding for MGQ state commitments.

Contract v1 accepts the value domain supported by structa.encoding.enc: None, bool,
int, bytes, NFC strings, lists/tuples, and string-keyed maps. Identifiers and
partition labels must belong to that domain. No repr(), pickle, locale, or hash()
participates in the encoding.
"""
from __future__ import annotations
import hashlib
from .encoding import enc, u, raw, CanonicalEncodingError

MAGIC=b'STRUCTA-MGQ-STATE\0'
VERSION=1
DOMAIN=b'STRUCTA-MGQ-COMMITMENT-v2\0'

def _blob(data: bytes) -> bytes:
    return u(len(data), 64)+data

def _seq(items) -> bytes:
    items=tuple(items)
    return u(len(items), 64)+b''.join(_blob(x) for x in items)

def encode_mgq_state(*, classes, causal_edges, query_fields, operations, observations, partitions) -> bytes:
    """Encode semantic MGQ state independent of insertion order."""
    class_rows=[]
    for members in classes:
        encoded=sorted(enc(x) for x in members)
        class_rows.append(_seq(encoded))
    class_rows.sort()
    edges=sorted((_seq((enc(a),enc(b))) for a,b in causal_edges))
    queries=tuple(raw(x) for x in query_fields)
    op_rows=[]
    for name, table in operations.items():
        for (a,b), result in table.items():
            op_rows.append(_seq((raw(name),enc(a),enc(b),enc(result))))
    op_rows.sort()
    obs_rows=[]
    for node, values in observations.items():
        obs_rows.append(_seq((enc(node),enc(dict(values)))))
    obs_rows.sort()
    part_rows=[]
    for name, mapping in partitions.items():
        for node,label in mapping.items():
            part_rows.append(_seq((raw(name),enc(node),enc(label))))
    part_rows.sort()
    return (MAGIC+u(VERSION,16)+_seq(class_rows)+_seq(edges)+
            _seq(queries)+_seq(op_rows)+_seq(obs_rows)+_seq(part_rows))

def mgq_commitment(**state) -> str:
    return hashlib.sha256(DOMAIN+encode_mgq_state(**state)).hexdigest()
