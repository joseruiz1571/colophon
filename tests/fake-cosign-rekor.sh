#!/usr/bin/env bash
# Probe helper (S123, S124): the real cosign for the key signature, with an
# OFFLINE STAND-IN for the Rekor log. The log entry is not cryptography. It lets
# a fresh clone exercise --anchor (which flags are passed, what happens when the
# log is down, silent or disagrees) with no network and no public log entry.
#
#   sign-blob   with --signing-config: the real cosign, untouched (offline).
#               without it, which is how cosign uses the public log:
#               FAKE_REKOR=down fails; FAKE_REKOR=silent signs and logs nothing;
#               otherwise it signs and adds an entry holding the blob's hash.
#   verify-blob without --insecure-ignore-tlog, the entry must be there and hold
#               the blob's hash. Either way the real cosign then checks the
#               signature, on a copy without the stand-in entry it cannot parse.
# Every call is appended to $FAKE_COSIGN_LOG when it is set.
set -u
[ -n "${FAKE_COSIGN_LOG:-}" ] && printf '%s\n' "$*" >> "$FAKE_COSIGN_LOG"
sha() { shasum -a 256 "$1" | cut -c1-64; }
cmd="${1:-}"
ignore=no
case " $* " in *" --signing-config "*) exec cosign "$@";; *" --insecure-ignore-tlog "*) ignore=yes;; esac
case "$cmd" in sign-blob|verify-blob) ;; *) exec cosign "$@";; esac
shift
blob="${*: -1}"; key=""; bundle=""
while [ $# -gt 0 ]; do case "$1" in --key) key="$2"; shift 2;; --bundle) bundle="$2"; shift 2;; *) shift;; esac; done
tmp=$(mktemp -d "${TMPDIR:-/tmp}/fake-rekor.XXXXXX") || exit 1; trap 'rm -rf "$tmp"' EXIT
if [ "$cmd" = sign-blob ]; then
  [ "${FAKE_REKOR:-up}" = down ] && { echo "fake-rekor: log unreachable" >&2; exit 1; }
  cosign signing-config create --no-default-fulcio --no-default-oidc --no-default-rekor --no-default-tsa --out "$tmp/off.json" || exit 1
  cosign sign-blob --yes --key "$key" --bundle "$tmp/sig.json" --signing-config "$tmp/off.json" "$blob" || exit 1
  if [ "${FAKE_REKOR:-up}" = silent ]; then cp "$tmp/sig.json" "$bundle"; exit 0; fi
  jq --arg h "$(sha "$blob")" '.verificationMaterial.tlogEntries = [{logIndex: "4242", integratedTime: "1798761600", fake_sha256: $h}]' "$tmp/sig.json" > "$bundle"
else
  [ $ignore = yes ] || [ "$(jq -r '.verificationMaterial.tlogEntries[0].fake_sha256 // ""' "$bundle")" = "$(sha "$blob")" ] || { echo "fake-rekor: the log entry is not for this blob" >&2; exit 1; }
  jq 'del(.verificationMaterial.tlogEntries)' "$bundle" > "$tmp/sig.json"
  cosign verify-blob --key "$key" --insecure-ignore-tlog --bundle "$tmp/sig.json" "$blob"
fi
