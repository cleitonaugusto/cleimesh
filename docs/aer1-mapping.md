# Mapping CleiMesh receipt outcomes onto AER-1's five outcomes

This note maps what the CleiMesh verifier (`audit verify`, `cleimesh-receipt`)
decides about a receipt onto the five outcomes used by AER-1, so the three
implementations in the MCP work-contract discussion
([#3215](https://github.com/modelcontextprotocol/modelcontextprotocol/discussions/3215))
can be compared on the same record without a new format.

CleiMesh receipts follow **draft-sahu-agent-action-receipts** (the `-01`
conformance suite passes, 18/18, read from its own manifest, not vendored) and
the authorization tokens follow the IETF **AAT** vectors (229/229). The point of
convergence is that all three verifiers read a record the same way; the anchor is
the IETF drafts, not any one implementation's corpus.

## The five outcomes

AER-1 scores a record as one of: **verified**, **verification failed**,
**rejected: unresolvable record**, **not checked**, **absent**. CleiMesh's
`verify_log` returns a per-line list of failures (a log is valid only when it is
empty); each line resolves to one of the five as follows.

| AER-1 outcome | CleiMesh condition |
|---|---|
| **verified** | The line parses, its Ed25519 signature verifies under the anchor key, and its `prev_hash` links to the previous line; `step_id` and `seq` invariants hold. |
| **verification failed** | The line parses but a check fails: signature does not verify, signed by another key, `prev_hash` does not match, `step_id` repeats an earlier line (the same action recorded twice, draft-sahu `-01`), or a `seq` gap/repeat. |
| **rejected: unresolvable record** | The line cannot be read as a receipt: not UTF-8, not JSON, a duplicate member name, or a required field missing or of the wrong type. After such a line the chain's `prev_hash` values stop being meaningful, but every later line's own signature is still checked. |
| **not checked** | A dimension `audit verify` does not grade. In particular the tool-definition digest is **not** scored inside the receipt: the pin is compared to the server's current `tools/list` *before* the call, and a mismatch withholds the tool and writes its own `cleimesh.tool_withheld` receipt. So "the chain is intact" never silently becomes "the definition was right". |
| **absent** | A field a receipt does not carry. Receipts written before a field existed, or `null` when a server was added without pins, read as not recorded — a result of its own, not a pass or a fail. |

## Record-level invalid cases

AER-1's record-level invalid vectors test a checker's *reading* of a record
rather than its cryptography. Our schema differs from AER-1's in two ways that
make part of that list not applicable, and the rest map directly. Each applicable
case is exercised against the verifier in
`cleimesh-receipt/tests/receipts.rs::aer1_record_level_invalid_cases_are_refused`,
with the unmodified draft-sahu vector as the passing control.

- `duplicate-member-name` — **refused at parse** (duplicate member names are
  rejected at every depth, so a lenient parser cannot read the line two ways).
- `NaN` — **refused** (not JSON).
- `non-utf8-bytes` / lone surrogate — **refused** (not JSON; a raw non-UTF-8 byte
  on the line is caught before parsing).
- `seq: true` — **refused**. This is the case that counts as `seq 1` where a
  checker treats booleans as integers; `as_u64` on a boolean is `None` here, so
  the line is rejected rather than miscounted.
- `hash-bad-format` — a signature (or key) that is not the exact lowercase-hex
  length is **refused**.

**Not applicable, because the fields differ** (stated so the gap is explicit, not
as a claim of strength):

- The timestamp-string cases (`impossible-date`, `feb29-non-leap`,
  `leap-second-created-at`, `lowercase-timestamp`, `timestamp-no-timezone`) have
  no analog: CleiMesh's `ts_ms` is an integer epoch, not an ISO-8601 string. The
  analog attack is a non-integer `ts_ms` (fractional, string, or negative), which
  is refused.
- The id-grammar cases (`uppercase-id`, `id-trailing-newline`) do not map:
  CleiMesh `step_id` / `action_id` are opaque strings with no casing rule. A raw
  control character inside a string is still refused (not JSON), and a repeated
  `step_id` is caught as "the same action recorded twice".

## Where the formats still differ

- **Hashes.** CleiMesh digests are SHA-256 over the canonical JSON (objects
  sorted by code point at every depth, no whitespace) of the structured content —
  unsalted, like AER-1. Verfy salts its result and argument hashes so that the
  digest of a short value cannot be guessed once receipts reach a server; that is
  a real trade-off, noted here rather than hidden.
- **Timestamps and ids**, as above: integer epoch vs ISO-8601 string; opaque ids
  vs an id grammar.
- **Anchoring.** CleiMesh anchors to an RFC 6962 transparency log; AER-1 and Verfy
  anchor to their own logs. The receipt chain itself is verifiable offline in all
  three.
