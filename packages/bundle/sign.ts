/**
 * Cosign 3.x over a blob. Three modes, never silently swapped:
 *   key      — local key pair, offline. Cosign 3 requires a signing config to
 *              sign without a transparency log; we create one with no services.
 *   anchored — the same key pair, with the signature entered in the public
 *              Rekor log (D63). Only on request: it needs the network, and the
 *              entry is public and permanent.
 *   keyless  — ambient OIDC (CI). Uses the default public Sigstore instance.
 * Every function throws on failure. Nothing here returns "signed" unless the
 * signature artifact exists on disk after cosign exited 0.
 */
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export class SignError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SignError";
  }
}

export function cosignBinary(): string {
  return process.env["COLOPHON_COSIGN_BIN"] ?? "cosign";
}

function run(args: string[], opts: { cwd?: string; env?: Record<string, string> } = {}): { status: number | null; stdout: string; stderr: string; error?: Error } {
  const r = spawnSync(cosignBinary(), args, { cwd: opts.cwd, env: { ...process.env, ...(opts.env ?? {}) }, encoding: "utf8", timeout: 120_000 });
  return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "", error: r.error };
}

function must(what: string, r: ReturnType<typeof run>): void {
  if (r.error) throw new SignError(`${what}: cosign (${cosignBinary()}) could not run: ${r.error.message}`);
  if (r.status !== 0) throw new SignError(`${what}: cosign exited ${r.status}: ${(r.stderr || r.stdout).trim().slice(0, 500)}`);
}

export function cosignVersion(): string {
  const r = run(["version"]);
  must("version", r);
  const m = /GitVersion:\s*(\S+)/.exec(r.stdout + r.stderr);
  return m?.[1] ?? "unknown";
}

/** Generate cosign.key / cosign.pub in `dir`. Password from `password` (may be empty). */
export function generateKeyPair(dir: string, password: string): { key: string; pub: string } {
  mkdirSync(dir, { recursive: true });
  const key = join(dir, "cosign.key");
  const pub = join(dir, "cosign.pub");
  if (existsSync(key) || existsSync(pub)) throw new SignError(`key pair already exists in ${dir}`);
  must("generate-key-pair", run(["generate-key-pair"], { cwd: dir, env: { COSIGN_PASSWORD: password } }));
  if (!existsSync(key) || !existsSync(pub)) throw new SignError(`generate-key-pair exited 0 but ${key} / ${pub} not found`);
  return { key, pub };
}

/** A signing config with no Fulcio, Rekor, TSA, or OIDC: what Cosign 3 needs to sign a blob offline with a key. */
export function offlineSigningConfig(dir: string): string {
  mkdirSync(dir, { recursive: true });
  const out = join(dir, "signing-config.offline.json");
  if (existsSync(out)) return out;
  must("signing-config create", run(["signing-config", "create", "--no-default-fulcio", "--no-default-oidc", "--no-default-rekor", "--no-default-tsa", "--out", out]));
  if (!existsSync(out)) throw new SignError(`signing-config create exited 0 but ${out} not found`);
  return out;
}

export type SignKeyOptions = { blob: string; key: string; password: string; out: string; signingConfig: string };

/** Sign `blob` with a key; writes the Cosign 3 bundle to `out`. Throws unless `out` exists afterwards. */
export function signBlobWithKey(o: SignKeyOptions): void {
  if (!existsSync(o.blob)) throw new SignError(`blob not found: ${o.blob}`);
  if (!existsSync(o.key)) throw new SignError(`key not found: ${o.key}`);
  must("sign-blob", run(["sign-blob", "--yes", "--key", o.key, "--bundle", o.out, "--signing-config", o.signingConfig, o.blob], { env: { COSIGN_PASSWORD: o.password } }));
  if (!existsSync(o.out) || statSync(o.out).size === 0) throw new SignError(`sign-blob exited 0 but no signature bundle at ${o.out}`);
}

/** What a signature bundle says about its transparency-log entry. Only cosign's verification makes it true. */
export type LogEntry = { logIndex: string; integratedAt: string | null };

/** The first transparency-log entry a Cosign 3 bundle carries, or null when it carries none. */
export function logEntryOf(bundle: string): LogEntry | null {
  const doc = JSON.parse(readFileSync(bundle, "utf8")) as { verificationMaterial?: { tlogEntries?: { logIndex?: string | number; integratedTime?: string | number }[] } } | null;
  const e = doc?.verificationMaterial?.tlogEntries?.[0];
  if (!e || e.logIndex === undefined) return null;
  const at = Number(e.integratedTime ?? 0);
  return { logIndex: String(e.logIndex), integratedAt: Number.isSafeInteger(at) && at > 0 && at < 8.64e12 ? new Date(at * 1000).toISOString() : null };
}

/**
 * Sign with a key and enter the signature in the transparency log: no offline
 * signing config, so cosign uses the public Sigstore services. The result is
 * written somewhere private first, so a signature that was not logged never
 * lands at `out` and never replaces one already there.
 */
export function signBlobAnchored(o: Omit<SignKeyOptions, "signingConfig">): LogEntry {
  if (!existsSync(o.blob)) throw new SignError(`blob not found: ${o.blob}`);
  if (!existsSync(o.key)) throw new SignError(`key not found: ${o.key}`);
  const tmp = mkdtempSync(join(tmpdir(), "colophon-anchor-"));
  try {
    const made = join(tmp, "signature.json");
    must("sign-blob (anchored)", run(["sign-blob", "--yes", "--key", o.key, "--bundle", made, o.blob], { env: { COSIGN_PASSWORD: o.password } }));
    const entry = existsSync(made) ? logEntryOf(made) : null;
    if (!entry) throw new SignError("sign-blob (anchored): cosign exited 0 but the signature carries no transparency-log entry; nothing was written");
    copyFileSync(made, o.out);
    return entry;
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

/** Keyless (ambient OIDC, e.g. GitHub Actions). Network to the public Sigstore instance. */
export function signBlobKeyless(o: { blob: string; out: string }): void {
  if (!existsSync(o.blob)) throw new SignError(`blob not found: ${o.blob}`);
  must("sign-blob (keyless)", run(["sign-blob", "--yes", "--bundle", o.out, o.blob]));
  if (!existsSync(o.out) || statSync(o.out).size === 0) throw new SignError(`sign-blob exited 0 but no signature bundle at ${o.out}`);
}

/** `anchor`: also require a transparency-log entry. A keyless signature always has one checked. */
export type VerifyOptions = { blob: string; bundle: string; anchor?: boolean } & ({ pubkey: string } | { certIdentityRegexp: string; oidcIssuer: string });

/** Verify a Cosign 3 bundle over `blob`. Throws SignError on any failure. */
export function verifyBlob(o: VerifyOptions): void {
  if (!existsSync(o.blob)) throw new SignError(`blob not found: ${o.blob}`);
  if (!existsSync(o.bundle)) throw new SignError(`signature bundle not found: ${o.bundle}`);
  if (o.anchor && !logEntryOf(o.bundle)) throw new SignError("the signature carries no transparency-log entry (--anchor asked for one; bundle sign --anchor makes one)");
  const args = ["verify-blob", "--bundle", o.bundle];
  if ("pubkey" in o) {
    if (!existsSync(o.pubkey)) throw new SignError(`public key not found: ${o.pubkey}`);
    args.push("--key", o.pubkey);
    // Key mode signs offline with no transparency-log entry; tell cosign not to demand one, unless the caller does.
    if (!o.anchor) args.push("--insecure-ignore-tlog");
  } else {
    args.push("--certificate-identity-regexp", o.certIdentityRegexp, "--certificate-oidc-issuer", o.oidcIssuer);
  }
  args.push(o.blob);
  must("verify-blob", run(args));
}
