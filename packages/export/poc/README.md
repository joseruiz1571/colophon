# Proof-of-Control claim-set export

```
bun packages/cli/main.ts export poc <bundle> --pubkey <cosign.pub> --out <file.json>
```

Restates a verified packet's Decisions under the claim names of the [Proof-of-Control Standard](https://github.com/LFDT-ProofOfControl/ov-poc-standard) evidence claim set, at commit `54a7bc6`. For a keyless packet, pass `--certificate-identity-regexp` and `--oidc-issuer` in place of `--pubkey`.

The file is **not an evidence token of that standard**. A token is signed at each step and omits claims it does not have. This file is unsigned, and a claim Colophon cannot make is `null` with its reason under `not_claimed`. The packet is the evidence: to check this file, verify the packet and export it again. The same packet and signer give the same bytes.

It fails closed. If the packet does not verify, holds no Decisions, or has a trace with no head, it exits 1 and writes nothing. It never writes to the packet.

| claim | from | differs from the standard |
|---|---|---|
| `agent_id` | `Decision.agent_id`, or null | the harness's word, not authenticated |
| `initiating_user` | `Decision.principal`, or null | the harness's word, not authenticated |
| `interception_point` | `PRE_CALL_TOOL_INVOCATION` for the gate and hook; null for a foreign PEP | |
| `step_index` | position in the trace, from 0 | counts per session, not per agent |
| `chain_head` | `Decision.this_sha256` | covers the whole Decision and its predecessor; the standard hashes the previous head, the snapshot and the verdict |
| `policy_bundle_hash` | `Decision.policy_sha256`, or null | |
| `target_resource` | the argument that names a resource, as redacted in the trace; null for a shell command | |
| `canonical_snapshot_hash` | SHA-256 of `evaluated_input` in RFC 8785 form; null if absent or redacted | names the Record by hash, under `colophon.record_sha256`, and does not include it |
| `verdict` | `Decision.effect`, in capitals | |
| `alg` | the algorithm of the packet's signing key | the packet has one signature; no claim is signed by itself |
| `agbom_digest`, `merkle_root`, `tree_size`, `path_summary_hash`, `signature` | always null | Colophon has none of these |

`harness_reported_outcomes` lists what the harness said happened after a Decision. An empty list means no report. It does not mean nothing ran.

The tier in the header covers custody of the packet. [`docs/proof-of-control.md`](../../../docs/proof-of-control.md) has the full grading, and this export changes none of it.
