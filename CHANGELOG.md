# Changelog

Each entry names the SPEC sections, claims and decisions behind it. STATUS.md says which claims pass.

## 0.2.0

Three ways in for someone who is not the author.

- **Claude Code plugin** (SPEC F17, S87 to S92, D51 to D53). One install. It signs a Declaration for the project, decides every tool call against it, and seals the session into a signed packet when the session ends. Guide: `docs/claude-code.md`.
- **`colophon init`** (SPEC F16, S67, D41). Drafts a Declaration from the permissions already in your Claude Code settings, and lists every rule it could not carry over.
- **GitHub Action** (SPEC F18, S80 to S86, D43). Runs a coding agent on a pull request under a Record signed keyless by the workflow, and leaves a keyless-signed packet on the pull request. Guide: `docs/github-action.md`. The example now pins `@v0.2.0`.

Fixed.

- A plugin state folder reached through a symlink, as a temp folder is on macOS, no longer puts this machine's absolute path into the packet (S91, D54).

Recorded.

- The plugin was run in a live Claude Code session (D55).
- The redacted policy hashes reproduce from the original exports (D56).
- The README opens in plain words and says what has been shown so far.

Unchanged.

- The format versions inside a packet (`record_version`, `manifest_version`, `trace_head_version`, `catalog_version`) are still `0.1.0`. This release changes the software, not the formats (D57).
- The packet attached to the v0.1.0 release verifies with this code (`bundle verify`, checked 2026-12-06).

Known limits.

- In a packet sealed by the plugin, the narrative's first verify command cannot be run from one directory as written. The `cosign` line beside it can (D55).
- The Action is not published to the GitHub Marketplace.

## 0.1.0

2026-11-20. The first tagged release: Declaration, Record, gate, hash-chained trace, evidence, OSCAL assessment results and a Cosign-signed bundle, with a signed release packet attached to the release (S58, D37).
