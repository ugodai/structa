# Evidence bundle protocol (v3)

All integers are unsigned big-endian. `H` is SHA-256. Signatures are Ed25519.
`name` is a `u16` length followed by UTF-8 bytes.

## 1. Quotient claim

`claim_digest = H(claim)`, where `claim` is, in this order:

1. magic `STRUCTA-QUOTIENT-CLAIM\0\x02`;
2. **E0**: `u16` count, then partitions sorted by name. Each: `name`, `u16` block
   count, blocks sorted, each a `u16` size and its 32-byte digests sorted;
3. **tables**: `u16` count, then sorted by name. Each: `name`, `u32` row count,
   rows `left || right || result` sorted by `(left, right)`.

Canonical rules: blocks have at least two elements and are disjoint within a
partition; partitions without blocks and undefined rows are omitted; names and
row keys are unique. A decoder re-encodes and requires identical bytes. A named
table with no rows is kept: it is an operation defined nowhere.

## 2. Chain from claim to signatures

```
claim_digest
  -> rewrite witness field claim_digest        (witness encoding v2)
  -> w = H(domain || witness)
  -> t = H(domain || s(before) || w || s(after))
  -> graph_root = H(domain || snapshot hash || all s || all w || all t)
  -> checkpoint_hash                           (covers graph_root and context)
  -> anchor signature and witness receipts
```

Every rewrite touching a merged vertex must carry the digest, every merged vertex
must be reached by such a rewrite, and at least one rewrite must carry it. Free
text such as `rationale` is not a binding.

## 3. Context

The checkpoint carries, in this order: `policy_hash`, `dag_root`, `epoch` (`u64`),
`nonce` (32 bytes).

- `policy_hash = H("STRUCTA-QUOTIENT-POLICY-v1\0" || name(policy_id) ||
  query fields || required operations || name(contract))`; each list is a `u16`
  count followed by sorted unique names.
- `dag_root = H("STRUCTA-DAG-ROOT-v1\0" || u32 count || sorted node digests)`
  over exactly the bundled nodes.

The receiver supplies `graph_id`, `epoch`, `nonce` and its policy; all must match.
Graph receipts sign `checkpoint_hash`, so they cannot move to another context.

`policy_id` names the observation function. The hash does **not** cover its code:
change the function, change the id.

With a `ChallengeStore`, a nonce is consumed only when a bundle is accepted, so it
is accepted once. Without one, single use is the caller's job.

## 4. Verification result

| Flag | Question |
|---|---|
| `structure_valid` | encodings, hashes, signatures, witness threshold, acyclic DAG, exact node set, claim binding, context |
| `admissible` | do the graph's merges equal the least closure, and satisfy the receiver's causal contract |
| `policy_coverage` | does each required operation have at least one node, all binary and inside the graph |

`admissible` and `policy_coverage` are `None` when they could not be evaluated.
They are reported even if signatures or context fail, as information only.
**Accept only when `valid`**, which means all three are `True`; contents are
returned only then.

Coverage cannot show that the sender included every operation that happened.
`unlisted_operations` names codes present that the policy does not require.

## 5. Replay budget

`QuotientPolicy` carries `max_nodes`, `max_tables` and `max_steps` (`None` means
unlimited). Budgets are not part of `policy_hash`: they limit the receiver's work,
not what is accepted. When one is exceeded, `status` is `BUDGET_EXCEEDED`,
`admissible` is `None`, the challenge is not consumed, and `budget` holds the stop
point: `limit`, `phase`, `used`, `needed`, `allowed`. The stop point is
reproducible for the same input. There is no resume: retry with a larger budget.

The budget covers the quotient replay. Decoding, hashing and signature checks are
bounded by the bundle size instead. `status` is otherwise `VALID` or `INVALID`.

## 6. Secure-link chunking

An application message is carried as one encrypted SPCP plaintext only while
`len(kind) + len(payload) <= 1 MiB`. The kind is one byte. Larger payloads use
the authenticated `CHUNK` plaintext kind.

The chunk header is, in order:

```text
16-byte random transfer id
u8 original application kind
u32 chunk index
u32 chunk count
u64 total payload length
```

Chunk plaintext is bounded to `MAX_PAYLOAD - 34` bytes. Chunked payloads are
bounded to 1 GiB, at most 16 transfer assemblies may be incomplete at one link,
and an incomplete transfer expires after 30 seconds.

The receiver rejects a transfer unless:

- the original kind is one of GOSSIP, SNAPSHOT, DELTA or ACK;
- `total` is larger than an in-place payload and at most 1 GiB;
- `count` equals `ceil(total / chunk_payload_limit)` and is at least 2;
- `index < count`;
- every chunk has exactly `min(chunk_payload_limit, total - index * limit)` bytes;
- all chunks for a transfer have consistent kind, count and total;
- no transfer id, metadata pair or duplicate chunk is replayed while receiving;
- the transfer remains below the incomplete-transfer limit and timeout.

Once all chunks arrive, the receiver returns exactly `(original_kind, payload)`.
Every chunk is authenticated and sequence-checked by SPCP, whose transport
profile requires strictly ordered delivery. A malformed or inconsistent chunk
is rejected and does not produce an application message.

## SPCP rekey, admission and message limits

**Rekey.** Each direction has its own epoch. The next key is
`HKDF-Expand(key, "StructA-KDF-v2:rekey" || session id || generation || epoch ||
direction)` and counters restart at 0. A sender advances after 2^20 frames or
1 GiB, or on `rekey()`. A receiver accepts the current epoch, or the next one at
counter 0, and switches only after that frame authenticates. A peer without this
change rejects epoch 1.

**Admission.** A guarded responder answers `HELLO` with `COOKIE =
time(f64) || HMAC(secret, domain || time || source || H(hello))`; the initiator
returns `HELLO_COOKIE = cookie || hello`. Cookie, per-source and overall rate
limits and a bounded pending table are checked before public-key work.

**Limits.** A receiver refuses a message, or the total announced by incomplete
transfers, above `max_message_bytes` (default 64 MiB) on the first chunk, and
closes the link. A sender pauses on a full transport: `send` returns `False` until
`flush` completes. Bundles are limited by `QuotientPolicy.max_bytes`.
