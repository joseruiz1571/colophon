# Claude Code settings fixtures for `colophon init`

`acme-web/` is a project whose `.claude/settings.json` and `.claude/settings.local.json` say, in Claude Code's permission syntax, roughly what `declarations/claude-coder.yaml` says in Colophon's: edits under `src/`, `tests/` and `docs/`, Bash on approval, fetches only from the docs host. `user-settings.json` stands in for `~/.claude/settings.json`. Several rules are ones a Declaration cannot hold (a command prefix, a single file, a home path, a whole MCP server, per-path denies), so the draft's "Not carried over" list has something in it.

All names are synthetic (SPEC §2).
