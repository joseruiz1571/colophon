/**
 * D63 / F22: `--anchor` on bundle sign and bundle verify (S123, S124), against
 * tests/fake-cosign-rekor.sh: a real key signature with a stand-in for the log.
 * Nothing here reaches the network or the public log.
 */
import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { generateKeyPair, offlineSigningConfig, signBlobWithKey } from "../packages/bundle/sign.ts";
import { recordSignaturePath } from "../packages/gate/server.ts";
import { runHook, sealSession } from "../packages/hook/index.ts";
import { buildRecord, loadDeclaration } from "../packages/schema/record.ts";

const ROOT = resolve(import.meta.dir, "..");
const dir = mkdtempSync(join(tmpdir(), "colophon-rekor-test-"));
const keys = generateKeyPair(join(dir, "keys"), "test");
const signingConfig = offlineSigningConfig(join(dir, "keys"));
const recordPath = join(dir, "claude-coder.record.json");
writeFileSync(recordPath, JSON.stringify(buildRecord(loadDeclaration(join(ROOT, "packages/fixtures/declarations/claude-coder.yaml"))), null, 2) + "\n");
signBlobWithKey({ blob: recordPath, key: keys.key, password: "test", out: recordSignaturePath(recordPath), signingConfig });
runHook(JSON.stringify({ session_id: "a", cwd: "/work/acme-web", hook_event_name: "PreToolUse", tool_name: "Read", tool_input: { file_path: "/work/acme-web/src/a.ts" } }), { recordPath, pubkeyPath: keys.pub, traceDir: join(dir, "trace") });
const sealed = sealSession({ sessionId: "a", traceDir: join(dir, "trace"), recordPath, pubkeyPath: keys.pub, outRoot: join(dir, "packets"), signer: { mode: "key", key: keys.key, pub: keys.pub, password: "test", signingConfig } }).bundleDir;

const log = join(dir, "cosign.log");
/** The CLI over the stand-in, with the cosign command lines it ran. */
function cli(args: string[], env: Record<string, string> = {}) {
  rmSync(log, { force: true });
  const r = spawnSync(process.execPath, [join(ROOT, "packages/cli/main.ts"), ...args], { encoding: "utf8", env: { ...process.env, COLOPHON_COSIGN_BIN: join(ROOT, "tests/fake-cosign-rekor.sh"), FAKE_COSIGN_LOG: log, ...env } as Record<string, string> });
  return { ...r, cosign: existsSync(log) ? readFileSync(log, "utf8").trim().split("\n") : [] };
}
const packet = (name: string) => {
  cpSync(sealed, join(dir, name), { recursive: true });
  return join(dir, name);
};
const SIGN = ["--key", keys.key, "--password", "test"];
const TRUST = ["--pubkey", keys.pub];
const signature = (b: string) => join(b, "manifest.sigstore.json");

describe("S123 offline is the default, and --anchor changes exactly the log", () => {
  test("S123 without --anchor, signing gets the empty service list and verifying skips the log", () => {
    const b = packet("plain");
    const s = cli(["bundle", "sign", b, ...SIGN]);
    expect(s.status).toBe(0);
    expect(s.cosign).toHaveLength(1);
    expect(s.cosign[0]).toContain("--signing-config");
    expect(s.stdout).not.toContain("anchor");
    const v = cli(["bundle", "verify", b, ...TRUST]);
    expect(v.status).toBe(0);
    expect(v.cosign.every((l) => l.includes("--insecure-ignore-tlog"))).toBe(true);
    expect(v.stdout).not.toContain("anchor");
  }, 30_000);

  test("S123 with --anchor, signing goes to the log and verifying requires it for the manifest", () => {
    const b = packet("anchored");
    const s = cli(["bundle", "sign", "--anchor", b, ...SIGN]);
    expect(s.stderr).toBe("");
    expect(s.status).toBe(0);
    expect(s.cosign).toHaveLength(1);
    expect(s.cosign[0]).not.toMatch(/--signing-config|--tlog-upload/);
    expect(s.stdout).toContain("anchored: transparency-log entry 4242, logged 2027-01-01T00:00:00.000Z (public and permanent)");
    const v = cli(["bundle", "verify", b, ...TRUST, "--anchor", "--out", join(dir, "ar")]);
    expect(v.status).toBe(0);
    expect(v.stdout).toContain("anchor: ok (transparency-log entry 4242, logged 2027-01-01T00:00:00.000Z; it covers manifest.json, not the time of any call)");
    expect(v.cosign.filter((l) => l.endsWith("manifest.json")).every((l) => !l.includes("--insecure-ignore-tlog"))).toBe(true);
    expect(v.cosign.filter((l) => l.endsWith(".record.json")).every((l) => l.includes("--insecure-ignore-tlog"))).toBe(true);
    expect(readFileSync(join(dir, "ar", "verification-results.json"), "utf8")).toContain("in the transparency log (entry 4242");
    expect(cli(["bundle", "verify", b, ...TRUST]).status).toBe(0);
  }, 30_000);
});

describe("S124 --anchor fails closed", () => {
  test("S124 a log that is down, or a signature that was not logged, exits 1 and leaves the earlier signature as it was", () => {
    const b = packet("down");
    const before = readFileSync(signature(b), "utf8");
    for (const [mode, why] of [["down", /log unreachable/], ["silent", /carries no transparency-log entry; nothing was written/]] as const) {
      const r = cli(["bundle", "sign", b, ...SIGN, "--anchor"], { FAKE_REKOR: mode });
      expect(r.stderr).toMatch(why);
      expect(r.status).toBe(1);
      expect(r.stdout).toBe("");
      expect(readFileSync(signature(b), "utf8")).toBe(before);
    }
  }, 30_000);

  test("S124 verifying with --anchor refuses an offline signature without asking cosign, and an entry for something else", () => {
    const b = packet("unlogged");
    const r = cli(["bundle", "verify", b, ...TRUST, "--anchor"]);
    expect(r.stderr).toContain("FAIL signature: the signature carries no transparency-log entry");
    expect(r.stdout).toContain("NOT VERIFIED");
    expect(r.status).toBe(1);
    expect(r.cosign.some((l) => l.endsWith("manifest.json"))).toBe(false);

    expect(cli(["bundle", "sign", b, ...SIGN, "--anchor"]).status).toBe(0);
    const doc = JSON.parse(readFileSync(signature(b), "utf8"));
    doc.verificationMaterial.tlogEntries[0].fake_sha256 = "0".repeat(64);
    writeFileSync(signature(b), JSON.stringify(doc));
    const wrong = cli(["bundle", "verify", b, ...TRUST, "--anchor"]);
    expect(wrong.stderr).toContain("the log entry is not for this blob");
    expect(wrong.stdout).not.toContain("anchor: ok");
    expect(wrong.status).toBe(1);
  }, 30_000);

  test("S124 --anchor is a strict switch: it takes no value, is refused with --keyless and is unknown elsewhere", () => {
    const b = packet("strict");
    const cases: [string[], RegExp][] = [
      [["bundle", "sign", b, "--keyless", "--anchor"], /--keyless and --anchor contradict/],
      [["bundle", "sign", b, ...SIGN, "--anchor=yes"], /unknown flag --anchor=yes/],
      [["bundle", "verify", b, ...TRUST, "--anchor", "--anchor"], /--anchor given more than once/],
      [["record", "sign", recordPath, ...SIGN, "--anchor"], /unknown flag --anchor for record sign/],
      [["export", "poc", b, ...TRUST, "--anchor", "--out", join(dir, "x.json")], /unknown flag --anchor for export poc/],
      [["demo", "--anchor"], /unknown flag --anchor for demo/],
    ];
    for (const [args, want] of cases) {
      const r = cli(args);
      expect(r.stderr).toMatch(want);
      expect(r.status).toBe(1);
      expect(r.cosign).toEqual([]);
    }
  }, 30_000);
});
