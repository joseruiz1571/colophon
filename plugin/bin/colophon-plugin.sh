#!/bin/sh
# Colophon Claude Code plugin: the one command behind the hooks.
#
#   colophon-plugin.sh start   [data-dir]   SessionStart: install dependencies once, then `colophon plugin start`
#   colophon-plugin.sh hook    [data-dir]   PreToolUse:   `colophon plugin hook`, fail closed
#   colophon-plugin.sh outcome [data-dir]   PostToolUse / PostToolUseFailure: `colophon plugin outcome`
#   colophon-plugin.sh seal    [data-dir]   SessionEnd:   `colophon plugin seal`
#
# Claude Code lets a PreToolUse call through when its hook exits non-zero
# without a decision. So in hook mode this wrapper prints a deny itself
# whenever the real hook cannot run or does not answer with a decision:
# no bun, dependencies not installed, a crash, an empty answer. Those denies
# carry no trace line, because nothing that writes the trace could run.
# Every other refusal comes from gate.rego through `colophon plugin hook`.
#
# outcome mode must not do that. The tool already ran. A failure prints {}
# and exits 0, and never a PreToolUse deny.

mode="$1"
data="$2"

case "$data" in
  ""|*'${'*) ;;
  *) CLAUDE_PLUGIN_DATA="$data"; export CLAUDE_PLUGIN_DATA ;;
esac

if [ -n "$CLAUDE_PLUGIN_ROOT" ]; then
  root="$CLAUDE_PLUGIN_ROOT"
else
  root=$(cd "$(dirname "$0")/../.." && pwd)
fi
cli="$root/packages/cli/main.ts"
stamp="$root/node_modules/.colophon-plugin-installed"

deny() {
  # $1 is one of the fixed sentences below: no quotes or backslashes, so no escaping is needed.
  printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"[COL-GATE-OPA-ERROR] policy: %s"}}\n' "$1"
  echo "colophon-plugin: deny: $1" >&2
  exit 0
}

say() {
  # SessionStart message for the user. $1 is a fixed sentence (see deny).
  printf '{"systemMessage":"Colophon: %s"}\n' "$1"
  exit 0
}

bun=""
if command -v bun >/dev/null 2>&1; then
  bun=$(command -v bun)
elif [ -n "$BUN_INSTALL" ] && [ -x "$BUN_INSTALL/bin/bun" ]; then
  bun="$BUN_INSTALL/bin/bun"
elif [ -x "$HOME/.bun/bin/bun" ]; then
  bun="$HOME/.bun/bin/bun"
fi

case "$mode" in
  hook)
    [ -n "$bun" ] || deny "colophon plugin cannot run: bun is not installed or not on PATH, so no call can be decided. Install bun 1.4 or later and start a new session."
    [ -f "$stamp" ] || deny "colophon plugin cannot run: its dependencies are not installed yet. Start a new session so the plugin can install them."
    out=$("$bun" "$cli" plugin hook)
    status=$?
    if [ "$status" -ne 0 ]; then
      deny "colophon plugin hook exited without a decision, so the call is refused."
    fi
    case "$out" in
      '{'*'"permissionDecision"'*) printf '%s\n' "$out" ;;
      *) deny "colophon plugin hook answered without a decision, so the call is refused." ;;
    esac
    exit 0
    ;;
  outcome)
    # The tool already ran. Never synthesize a PreToolUse deny from this mode.
    if [ -z "$bun" ] || [ ! -f "$stamp" ]; then
      echo "colophon-plugin: harness-reported outcome not recorded (bun or dependencies missing)" >&2
      printf '{}\n'
      exit 0
    fi
    out=$("$bun" "$cli" plugin outcome)
    status=$?
    if [ "$status" -ne 0 ] || [ -z "$out" ]; then
      echo "colophon-plugin: outcome command failed; nothing recorded" >&2
      printf '{}\n'
      exit 0
    fi
    printf '%s\n' "$out"
    exit 0
    ;;
  start)
    [ -n "$bun" ] || say "bun is not installed or not on PATH, so every tool call in this session will be refused. Install bun 1.4 or later, plus opa and cosign 3, and start a new session."
    lock=$(cksum < "$root/bun.lock" 2>/dev/null)
    if [ ! -f "$stamp" ] || [ "$(cat "$stamp" 2>/dev/null)" != "$lock" ]; then
      echo "colophon-plugin: installing dependencies from the lockfile (bun install --frozen-lockfile)" >&2
      if (cd "$root" && "$bun" install --frozen-lockfile >&2); then
        printf '%s' "$lock" > "$stamp"
      else
        say "installing the plugin's dependencies failed, so every tool call in this session will be refused. Check that bun can reach its registry and start a new session."
      fi
    fi
    exec "$bun" "$cli" plugin start
    ;;
  seal)
    if [ -z "$bun" ] || [ ! -f "$stamp" ]; then
      echo "colophon-plugin: cannot seal (bun or dependencies missing); the next session start seals what is left" >&2
      exit 0
    fi
    exec "$bun" "$cli" plugin seal
    ;;
  *)
    echo "usage: colophon-plugin.sh <start|hook|outcome|seal> [data-dir]" >&2
    exit 2
    ;;
esac
