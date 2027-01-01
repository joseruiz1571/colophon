# Changelog

Each entry names the SPEC sections, claims and decisions behind it. STATUS.md says which claims pass.

## From v0.1.0 to v0.3.0

v0.2.0 (released 2026-12-07) added the Claude Code plugin, `colophon init` and the GitHub Action. v0.3.0 adds:

- hardening from the adversarial audit (D59)
- verdict replay, `bundle verify --replay` and COL-12 (D60)
- the sandbox symlink fix (D61)
- harness-reported outcomes and actor fields such as `agent_id` (D62)
- `export poc` and `--anchor` (D63)

## 0.3.0

Proof-of-Control claim-set export and optional log anchoring (SPEC F22, S118 to S124, D63).

- `colophon export poc <bundle> --out <file.json>` restates a verified packet's Decisions, and any harness-reported outcomes, under the Proof-of-Control claim names. Claims Colophon cannot make are null with a reason. It refuses a packet that does not verify, and it never writes to the packet. The file is not a Proof-of-Control evidence token.
- `bundle sign --anchor` also enters a local key signature in the public Rekor log, and `bundle verify --anchor` requires a verified entry. Both fail closed. Without the flag nothing changes and nothing leaves the machine.
- The README is shorter. Its detail moved to `docs/reference.md`.
- The GitHub Action example now pins `@v0.3.0`.

Actor fields and harness-reported outcomes (SPEC F21, S111 to S117, D62).

- A Decision may carry `agent_id`, `parent_agent_id`, `principal`, `grant_ref` and `tool_use_id` when the hook input supplied them. `session_id` is never copied into `agent_id` or `principal`.
- PostToolUse and PostToolUseFailure append a hash-chained outcome in `<session>.outcomes.jsonl`. `bundle verify` checks that chain and its Decision back-references. Anomalies are printed and do not by themselves fail verification. `--replay` still counts only Decisions. A packet with no outcomes file verifies as before.
- A session that recorded only a harness-reported outcome, with no Decision trace, is not sealed. The next SessionStart no longer crashes on that missing trace.

Security: the sandbox check could be passed by a write path that goes through a link leading outside and then `..` (`out/link/../x`). Such a path is now denied in the gate and the hook (S110, D61).

Verdict replay (SPEC F20, S100 to S109, D60).

- `bundle verify --replay` runs the packet's own policy over its recorded inputs, after custody passes, and exits 0 only if every verdict agrees (COL-12). Without the flag nothing changes and OPA is not launched.
- Decisions from the gate and the hook now record `as_of`, `evaluated_input`, `projection_version`, `opa_version`, `query` and, when needed, `redaction_loss`. Older packets still verify; under `--replay` they read `legacy-incomplete`.
- `bundle verify --out` refuses a directory inside the bundle.

Hardening from the adversarial audit of 2026-12-31 (SPEC F19, S93 to S99, D59; `THREAT_MODEL.md`).

- A packet is built from one locked snapshot of the trace, so a call that lands during sealing cannot put one trace in the packet and another in its assessment.
- Credentials inside objects inside arrays are now redacted. Before this they were not, and COL-10 refused to sign the packet.
- COL-05 reads not-satisfied for a session with no recorded allows.
- A foreign capture that omits its enforcement mode reads `UNKNOWN`. It used to read `ENFORCE`.
- `bundle verify` counts bindings as `bound/total` and recomputes evidence ids. Its `trace:` and `policy:` lines changed wording.
- **May break scripts:** the CLI now refuses unknown, repeated, contradictory and stray arguments, and `--flag=value`, which it used to ignore.

## 0.2.0

Three ways in for someone who is not the author.

- **Claude Code plugin** (SPEC F17, S87 to S92, D51 to D53). One install. It signs a Declaration for the project, decides every tool call against it, and seals the session into a signed packet when the session ends. Guide: `docs/claude-code.md`.
- **`colophon init`** (SPEC F16, S67, D41). Drafts a Declaration from the permissions already in your Claude Code settings, and lists every rule it could not carry over.
- **GitHub Action** (SPEC F18, S80 to S86, D43). Runs a coding agent on a pull request under a Record signed keyless by the workflow, and leaves a keyless-signed packet on the pull request. Guide: `docs/github-action.md`. The example now pins `@v0.2.0`.

Fixed.

- A plugin state folder reached through a symlink, as a temp folder is on macOS, no longer puts this machine's absolute path into the packet (S91, D54).
- A packet built outside a clone of this repository, as every plugin packet is, now prints a first verify command that runs as written with cosign alone, and says where the CLI command runs from (S91, D58).

Recorded.

- The plugin was run in a live Claude Code session (D55).
- The redacted policy hashes reproduce from the original exports (D56).
- The README opens in plain words and says what has been shown so far.

Unchanged.

- The format versions inside a packet (`record_version`, `manifest_version`, `trace_head_version`, `catalog_version`) are still `0.1.0`. This release changes the software, not the formats (D57).
- The packet attached to the v0.1.0 release verifies with this code (`bundle verify`, checked 2026-12-06).

Known limits.

- A plugin packet's paths are relative to the plugin's state folder, so its verify commands run as written on the machine that sealed it. Someone handed only the bundle and the public key gives their own two paths (D58).
- The Action is not published to the GitHub Marketplace.

## 0.1.0

2026-11-20. The first tagged release: Declaration, Record, gate, hash-chained trace, evidence, OSCAL assessment results and a Cosign-signed bundle, with a signed release packet attached to the release (S58, D37).
