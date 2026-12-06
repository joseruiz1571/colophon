#!/usr/bin/env bash
# Probe helper (S80, S81, S82): an OFFLINE STAND-IN for cosign's keyless mode.
# It is not cryptography. It lets a fresh clone exercise the keyless plumbing
# (which identity is passed where, that no key and no tlog bypass is used, that
# a wrong identity or an altered blob is refused) without a CI runner, an OIDC
# token or the network. The real thing is proven in CI by action-selftest.yml.
#
#   sign-blob   refuses --key; needs FAKE_IDENTITY (the "ambient" signer) and
#               writes {fake_keyless, identity, issuer, sha256 of the blob}.
#   verify-blob refuses --key and --insecure-ignore-tlog; passes only if the
#               blob hashes as recorded, the recorded identity matches
#               --certificate-identity-regexp, and the issuer is equal.
# Every call is appended to $FAKE_COSIGN_LOG when it is set.
set -u
[ -n "${FAKE_COSIGN_LOG:-}" ] && printf '%s\n' "$*" >> "$FAKE_COSIGN_LOG"
cmd="${1:-}"; shift || true
sha() { shasum -a 256 "$1" | cut -c1-64; }
case "$cmd" in
  version)
    echo "GitVersion:    v3.1.3-fake-keyless"; exit 0;;
  sign-blob)
    bundle=""; blob=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --key) echo "fake-keyless: sign-blob was given --key" >&2; exit 2;;
        --bundle) bundle="$2"; shift 2;;
        --yes) shift;;
        --*) shift 2;;
        *) blob="$1"; shift;;
      esac
    done
    [ -n "${FAKE_IDENTITY:-}" ] || { echo "fake-keyless: no ambient identity (FAKE_IDENTITY)" >&2; exit 1; }
    [ -f "$blob" ] || { echo "fake-keyless: blob not found: $blob" >&2; exit 1; }
    jq -n --arg id "$FAKE_IDENTITY" --arg iss "${FAKE_ISSUER:-https://token.actions.githubusercontent.com}" --arg h "$(sha "$blob")" \
      '{mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json", fake_keyless: true, identity: $id, issuer: $iss, sha256: $h}' > "$bundle"
    exit 0;;
  verify-blob)
    bundle=""; blob=""; re=""; iss=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --key) echo "fake-keyless: verify-blob was given --key" >&2; exit 2;;
        --insecure-ignore-tlog) echo "fake-keyless: keyless verify must not ignore the transparency log" >&2; exit 2;;
        --bundle) bundle="$2"; shift 2;;
        --certificate-identity-regexp) re="$2"; shift 2;;
        --certificate-oidc-issuer) iss="$2"; shift 2;;
        --*) shift 2;;
        *) blob="$1"; shift;;
      esac
    done
    [ -f "$bundle" ] && [ -f "$blob" ] || { echo "fake-keyless: missing bundle or blob" >&2; exit 1; }
    [ "$(jq -r '.fake_keyless // false' "$bundle")" = "true" ] || { echo "fake-keyless: not a fake keyless bundle" >&2; exit 1; }
    [ "$(jq -r .sha256 "$bundle")" = "$(sha "$blob")" ] || { echo "fake-keyless: blob does not match the signature" >&2; exit 1; }
    printf '%s' "$(jq -r .identity "$bundle")" | grep -Eq -- "$re" || { echo "fake-keyless: none of the expected identities matched what was in the certificate" >&2; exit 1; }
    [ "$(jq -r .issuer "$bundle")" = "$iss" ] || { echo "fake-keyless: issuer mismatch" >&2; exit 1; }
    echo "Verified OK"; exit 0;;
  *)
    echo "fake-keyless: unsupported command $cmd" >&2; exit 2;;
esac
