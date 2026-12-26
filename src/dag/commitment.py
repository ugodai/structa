"""Versioned canonical binary encoding for MGQ state commitments.

Contract v1 accepts the value domain supported by structa.encoding.enc: None, bool,
int, bytes, NFC strings, lists/tuples, and string-keyed maps. Identifiers and
partition labels must belong to that domain. No repr(), pickle, locale, or hash()
participates in the encoding.
"""
from __future__ import annotations

import hashlib
import unicodedata

from .encoding import CanonicalEncodingError, dec, enc, raw, u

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

def _take_u(data: bytes, offset: int, bits: int):
    length=bits//8
    if offset+length>len(data): raise CanonicalEncodingError('truncated unsigned integer')
    return int.from_bytes(data[offset:offset+length],'big'),offset+length

def _take_blob(data: bytes, offset: int):
    length,offset=_take_u(data,offset,64)
    if offset+length>len(data): raise CanonicalEncodingError('truncated blob')
    return bytes(data[offset:offset+length]),offset+length

def _take_seq(data: bytes, offset: int):
    count,offset=_take_u(data,offset,64)
    items=[]
    for _ in range(count):
        item,offset=_take_blob(data,offset)
        items.append(item)
    return tuple(items),offset

def decode_mgq_state(data: bytes) -> dict:
    """Strictly decode and re-encode a language-neutral MGQ state v1 blob."""
    if not isinstance(data,(bytes,bytearray)):
        raise CanonicalEncodingError('MGQ state must be bytes')
    data=bytes(data)
    if not data.startswith(MAGIC): raise CanonicalEncodingError('invalid MGQ state magic')
    offset=len(MAGIC)
    version,offset=_take_u(data,offset,16)
    if version!=VERSION: raise CanonicalEncodingError(f'unsupported MGQ state version: {version}')

    class_blobs,offset=_take_seq(data,offset)
    classes=[]
    for class_blob in class_blobs:
        member_blobs,inner_offset=_take_seq(class_blob,0)
        if inner_offset!=len(class_blob): raise CanonicalEncodingError('trailing bytes in class')
        members=[]
        for member_blob in member_blobs:
            member,next_offset=dec(member_blob,0)
            if next_offset!=len(member_blob): raise CanonicalEncodingError('trailing bytes in class member')
            members.append(member)
        classes.append(members)

    edge_blobs,offset=_take_seq(data,offset)
    causal_edges=set()
    for edge_blob in edge_blobs:
        pair_blobs,inner_offset=_take_seq(edge_blob,0)
        if inner_offset!=len(edge_blob) or len(pair_blobs)!=2:
            raise CanonicalEncodingError('invalid causal edge')
        pair=[]
        for item in pair_blobs:
            value,next_offset=dec(item,0)
            if next_offset!=len(item): raise CanonicalEncodingError('trailing bytes in causal edge')
            pair.append(value)
        causal_edges.add((pair[0],pair[1]))

    query_blobs,offset=_take_seq(data,offset)
    query_fields=[]
    for query in query_blobs:
        try: value=query.decode('utf-8')
        except UnicodeDecodeError as e: raise CanonicalEncodingError('invalid UTF-8 query field') from e
        if unicodedata.normalize('NFC',value)!=value: raise CanonicalEncodingError('query field is not NFC')
        query_fields.append(value)

    operation_blobs,offset=_take_seq(data,offset)
    operations={}
    for operation_blob in operation_blobs:
        row,inner_offset=_take_seq(operation_blob,0)
        if inner_offset!=len(operation_blob) or len(row)!=4:
            raise CanonicalEncodingError('invalid operation row')
        name=row[0]
        try: name=name.decode('utf-8')
        except UnicodeDecodeError as e: raise CanonicalEncodingError('invalid UTF-8 operation name') from e
        if unicodedata.normalize('NFC',name)!=name: raise CanonicalEncodingError('operation name is not NFC')
        left,next_offset=dec(row[1],0)
        if next_offset!=len(row[1]): raise CanonicalEncodingError('trailing bytes in operation input')
        right,next_offset=dec(row[2],0)
        if next_offset!=len(row[2]): raise CanonicalEncodingError('trailing bytes in operation input')
        result,next_offset=dec(row[3],0)
        if next_offset!=len(row[3]): raise CanonicalEncodingError('trailing bytes in operation result')
        operations.setdefault(name,{})[(left,right)]=result

    observation_blobs,offset=_take_seq(data,offset)
    observations={}
    for observation_blob in observation_blobs:
        row,inner_offset=_take_seq(observation_blob,0)
        if inner_offset!=len(observation_blob) or len(row)!=2:
            raise CanonicalEncodingError('invalid observation row')
        node,next_offset=dec(row[0],0)
        if next_offset!=len(row[0]): raise CanonicalEncodingError('trailing bytes in observation node')
        values,next_offset=dec(row[1],0)
        if next_offset!=len(row[1]): raise CanonicalEncodingError('trailing bytes in observation')
        if not isinstance(values,dict): raise CanonicalEncodingError('observation must be a map')
        observations[node]=values

    partition_blobs,offset=_take_seq(data,offset)
    partitions={}
    for partition_blob in partition_blobs:
        row,inner_offset=_take_seq(partition_blob,0)
        if inner_offset!=len(partition_blob) or len(row)!=3:
            raise CanonicalEncodingError('invalid partition row')
        name=row[0]
        try: name=name.decode('utf-8')
        except UnicodeDecodeError as e: raise CanonicalEncodingError('invalid UTF-8 partition name') from e
        if unicodedata.normalize('NFC',name)!=name: raise CanonicalEncodingError('partition name is not NFC')
        node,next_offset=dec(row[1],0)
        if next_offset!=len(row[1]): raise CanonicalEncodingError('trailing bytes in partition node')
        label,next_offset=dec(row[2],0)
        if next_offset!=len(row[2]): raise CanonicalEncodingError('trailing bytes in partition label')
        partitions.setdefault(name,{})[node]=label
    if offset!=len(data): raise CanonicalEncodingError('trailing bytes in MGQ state')

    state=dict(classes=classes,causal_edges=causal_edges,query_fields=tuple(query_fields),
               operations=operations,observations=observations,partitions=partitions)
    if encode_mgq_state(**state)!=data:
        raise CanonicalEncodingError('MGQ state is not canonically encoded')
    return state
