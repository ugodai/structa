# Threat model and audit scope

Written by the project for reviewers. It is a statement of intent, not evidence
that the properties hold.

## Parties and trust

| Party | Trusted for | Not trusted for |
|---|---|---|
| Receiver (verifier) | its policy, observation function, trusted keys, database, clock | - |
| Sender | nothing beyond holding its identity key | contents of bundles, claims, table completeness |
| Anchor signer | naming which graph state is meant | truth of the data |
| Witnesses (threshold) | not signing two states for one sequence | truth of the data |
| Network | nothing | - |

## Properties intended

1. A bundle reported `VALID` matches the receiver's graph id, epoch, nonce and
   policy, carries the anchor signature and the witness threshold, and its merges
   are the admissible least closure.
2. No modification of bundle bytes is accepted.
3. SPCP gives mutual authentication, confidentiality and ordered, replay-free
   delivery between holders of the two identity keys.
4. After a rekey, the current key does not reveal earlier epochs.
5. Untrusted input fails with documented errors and bounded memory.
6. With `HandshakeGuard`, an unproven address causes no public-key work or state.

## Out of scope or not provided

- Truth or completeness of recorded provenance.
- Compromised receiver host, identity keys, or rolled-back databases.
- Recovery after theft of a current session key (rekey is a symmetric ratchet).
- Traffic analysis; peer ids are sent in clear.
- Volumetric network denial of service.
- Reliable wiping of keys from Python memory.
- The Raft prototype: review it separately.

## Where to look first

| Area | Files |
|---|---|
| Handshake, record layer, rekey | `src/evidence/spcp.py` |
| Admission control | `src/evidence/guard.py` |
| Chunking and limits | `src/evidence/link.py` |
| Bundle verification | `src/evidence/bundle.py`, `quotient_claim.py`, `src/anchoring/` |
| Canonical encodings | `src/dag/encoding.py`, `src/witness/witness_encoding.py`, `graph_integrity.py` |
| Consensus | `src/consensus/`, `docs/CONSENSUS.md` |

## Checks that exist

Unit and differential tests, mutation checks done by hand, decoder fuzzing
(`tests/test_fuzz_decoders.py`, deeper with `STRUCTA_EXAMPLES`), Lean proofs of
T1-T3 for the abstract model (`formal/`).

## Missing before an audit is meaningful

A frozen tag; one specification of the SPCP wire format and state machine with
test vectors; a symbolic protocol model (Tamarin or ProVerif); dependency review;
coverage-guided fuzzing of network handlers.
