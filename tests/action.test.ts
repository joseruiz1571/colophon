/**
 * The GitHub Action's code paths (S80-S82), offline. Keyless signing needs an
 * OIDC token and the public Sigstore instance, which a fresh clone does not
 * have, so these tests run against tests/fake-cosign-keyless.sh: a stand-in
 * that records every call and refuses a key, a transparency-log bypass, a
 * wrong identity or an altered blob. It proves the plumbing, not the
 * cryptography; action-selftest.yml proves the real thing in CI (S86).
 * opa must be on the path.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { signBlobKeyless } from "../packages/bundle/sign.ts";
import { verifyBundle } from "../packages/bundle/verify.ts";
import { recordSignaturePath } from "../packages/gate/server.ts";
import { runHook, sealSession, settingsSnippet, shellWord, tracePathFor } from "../packages/hook/index.ts";
import { buildRecord, loadDeclaration } from "../packages/schema/record.ts";
import { readTrace } from "../packages/trace/trace.ts";
import { buildViewModel, type ViewModel } from "../packages/view/index.ts";
import { code, plain, renderSummary } from "../packages/view/summary.ts";

const ROOT = resolve(import.meta.dir, "..");
const FIX = join(ROOT, "packages/fixtures");
const FAKE = join(import.meta.dir, "fake-cosign-keyless.sh");
const CLI = join(ROOT, "packages/cli/main.ts");
const ISSUER = "https://token.actions.githubusercontent.com";
// What Fulcio would put in the certificate for a pull-request run of a workflow.
const SIGNER = "https://github.com/acme/web/.github/workflows/agent.yml@refs/pull/7/merge";
// What the action derives from GITHUB_WORKFLOW_REF: this workflow file, any ref.
const RE = "^https://github\\.com/acme/web/\\.github/workflows/agent\\.yml@.*$";
const OTHER = "^https://github\\.com/acme/other/\\.github/workflows/agent\\.yml@.*$";

const dir = mkdtempSync(join(tmpdir(), "colophon-action-"));
const log = join(dir, "cosign.log");
const recordPath = join(dir, "claude-coder.record.json");
const traceDir = join(dir, "trace");
const events = readFileSync(join(FIX, "claude-hook/events.jsonl"), "utf8").split("\n").filter((l) => l.trim());
const saved = { bin: process.env["COLOPHON_COSIGN_BIN"], id: process.env["FAKE_IDENTITY"], log: process.env["FAKE_COSIGN_LOG"], re: process.env["COLOPHON_CERT_IDENTITY_REGEXP"], iss: process.env["COLOPHON_OIDC_ISSUER"] };
const env = { COLOPHON_COSIGN_BIN: FAKE, FAKE_IDENTITY: SIGNER, FAKE_COSIGN_LOG: log };
const calls = (): string[] => readFileSync(log, "utf8").split("\n").filter((l) => l.trim());

beforeAll(() => {
  Object.assign(process.env, env);
  // No environment fallback in these tests: every identity is passed explicitly.
  delete process.env["COLOPHON_CERT_IDENTITY_REGEXP"];
  delete process.env["COLOPHON_OIDC_ISSUER"];
  writeFileSync(log, "");
  writeFileSync(recordPath, JSON.stringify(buildRecord(loadDeclaration(join(FIX, "declarations/claude-coder.yaml"))), null, 2) + "\n");
  signBlobKeyless({ blob: recordPath, out: recordSignaturePath(recordPath) });
  // Each claim runs alone under -t, so the session and its packet are made here, not by another claim's test.
  const keyless = { certIdentityRegexp: RE, oidcIssuer: ISSUER };
  for (const l of events) runHook(l, { recordPath, keyless, traceDir });
  sealSession({ sessionId: "cc-live-0001", traceDir, recordPath, keyless, outRoot: join(dir, "fixture-packets"), signer: { mode: "keyless", ...keyless } });
}, 60_000);

afterAll(() => {
  const restore = (k: string, v: string | undefined) => (v === undefined ? delete process.env[k] : (process.env[k] = v));
  restore("COLOPHON_COSIGN_BIN", saved.bin);
  restore("FAKE_IDENTITY", saved.id);
  restore("FAKE_COSIGN_LOG", saved.log);
  restore("COLOPHON_CERT_IDENTITY_REGEXP", saved.re);
  restore("COLOPHON_OIDC_ISSUER", saved.iss);
});

function cli(args: string[], extra: Record<string, string> = {}): { code: number; out: string; err: string } {
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", env: { ...process.env, ...env, ...extra } });
  return { code: r.status ?? -1, out: r.stdout ?? "", err: r.stderr ?? "" };
}

describe("S81 hook binds a keyless Record against the named identity", () => {
  test("the fixture session decides as with a key, and every bind names the identity, never a key", () => {
    writeFileSync(log, "");
    const keyless = { certIdentityRegexp: RE, oidcIssuer: ISSUER };
    const got = events.map((l) => runHook(l, { recordPath, keyless, traceDir: join(dir, "trace-s81") }).output.hookSpecificOutput.permissionDecision);
    expect(got).toEqual(["allow", "allow", "allow", "ask", "deny", "deny", "deny", "deny"]);
    const binds = calls().filter((c) => c.startsWith("verify-blob"));
    expect(binds).toHaveLength(events.length);
    for (const b of binds) {
      expect(b).toContain(`--certificate-identity-regexp ${RE}`);
      expect(b).toContain(`--certificate-oidc-issuer ${ISSUER}`);
      expect(b).not.toMatch(/--key|--insecure-ignore-tlog/);
    }
  });

  test("a Record signed by another workflow, or a half-given identity, is a deny on every call", () => {
    const other = runHook(events[0]!, { recordPath, keyless: { certIdentityRegexp: OTHER, oidcIssuer: ISSUER }, traceDir: join(dir, "trace-other") });
    expect(other.output.hookSpecificOutput.permissionDecision).toBe("deny");
    expect(other.output.hookSpecificOutput.permissionDecisionReason).toMatch(/^\[COL-GATE-OPA-ERROR\].*signature does not verify/);
    const half = cli(["hook", "--record", recordPath, "--certificate-identity-regexp", RE, "--trace-dir", join(dir, "trace-half")], {});
    const r = spawnSync(process.execPath, [CLI, "hook", "--record", recordPath, "--certificate-identity-regexp", RE, "--trace-dir", join(dir, "trace-half")], { input: events[0], encoding: "utf8", env: { ...process.env, ...env } });
    expect(half.code).toBe(0);
    expect(JSON.parse(r.stdout).hookSpecificOutput.permissionDecision).toBe("deny");
    expect(JSON.parse(r.stdout).hookSpecificOutput.permissionDecisionReason).toMatch(/hook misconfigured: a keyless identity needs both/);
  });

  test("the settings command carries the identity through the shell intact", () => {
    const s = settingsSnippet({ cli: CLI, recordPath, keyless: { certIdentityRegexp: RE, oidcIssuer: ISSUER }, traceDir, bun: process.execPath }) as { hooks: { PreToolUse: { hooks: { command: string }[] }[] } };
    const command = s.hooks.PreToolUse[0]!.hooks[0]!.command;
    expect(command.startsWith(`${process.execPath} `)).toBe(true);
    // The shell sees exactly the words we meant: print them one per line.
    const words = spawnSync("bash", ["-c", `printf '%s\\n' ${command}`], { encoding: "utf8" }).stdout.split("\n").filter((w) => w.length > 0);
    expect(words[words.indexOf("--certificate-identity-regexp") + 1]).toBe(RE);
    expect(words[words.indexOf("--oidc-issuer") + 1]).toBe(ISSUER);
    expect(words).not.toContain("--pubkey");
    expect(shellWord("it's")).toBe(`'it'\\''s'`);
    expect(shellWord("/plain/path.json")).toBe("/plain/path.json");
  });
});

describe("S80 seal --keyless signs with the ambient identity and verifies against the named one", () => {
  test("the packet is signed without a key and verifies only against the right identity", () => {
    writeFileSync(log, "");
    const p = sealSession({ sessionId: "cc-live-0001", traceDir, recordPath, keyless: { certIdentityRegexp: RE, oidcIssuer: ISSUER }, outRoot: join(dir, "packets"), signer: { mode: "keyless", certIdentityRegexp: RE, oidcIssuer: ISSUER } });
    expect(p.results).toHaveLength(9);
    expect(p.results.every((r) => r.state === "satisfied")).toBe(true);
    const signs = calls().filter((c) => c.startsWith("sign-blob"));
    expect(signs).toHaveLength(1);
    expect(signs[0]).toMatch(/manifest\.json$/);
    expect(signs[0]).not.toContain("--key");
    expect(calls().filter((c) => c.startsWith("verify-blob")).every((c) => c.includes(`--certificate-identity-regexp ${RE}`) && !/--key|--insecure-ignore-tlog/.test(c))).toBe(true);
    expect(verifyBundle({ dir: p.bundleDir, certIdentityRegexp: RE, oidcIssuer: ISSUER }).ok).toBe(true);
    expect(verifyBundle({ dir: p.bundleDir, certIdentityRegexp: OTHER, oidcIssuer: ISSUER }).ok).toBe(false);
  }, 30_000);

  test("the CLI refuses a keyless seal with no identity, with a key as well, or against another workflow's Record", () => {
    const base = ["seal", "--session", "cc-live-0001", "--trace-dir", traceDir, "--record", recordPath, "--out", join(dir, "packets-cli")];
    const none = cli([...base, "--keyless"]);
    expect(none.code).toBe(1);
    expect(none.err).toMatch(/needs --certificate-identity-regexp and --oidc-issuer/);
    const both = cli([...base, "--keyless", "--certificate-identity-regexp", RE, "--oidc-issuer", ISSUER, "--key", "x.key"]);
    expect(both.code).toBe(1);
    expect(both.err).toMatch(/one kind of signature/);
    const other = cli([...base, "--keyless", "--certificate-identity-regexp", OTHER, "--oidc-issuer", ISSUER]);
    expect(other.code).toBe(1);
    expect(other.err).toMatch(/record rejected/);
    for (const r of [none, both, other]) expect(r.out).not.toMatch(/^SIGNATURE:/m);
    const ok = cli([...base, "--keyless", "--certificate-identity-regexp", RE, "--oidc-issuer", ISSUER]);
    expect(ok.code).toBe(0);
    expect(ok.out).toMatch(/^SIGNATURE: /m);
  }, 30_000);
});

describe("S82 summary shows verified packets only, and nothing a packet can turn into Markdown", () => {
  test("a verified packet is tallied; a tampered one is NOT VERIFIED with none of its content", () => {
    const bundle = join(dir, "fixture-packets", "cc-live-0001", "bundle");
    const good = renderSummary([buildViewModel({ dir: bundle, certIdentityRegexp: RE, oidcIssuer: ISSUER })]);
    expect(good).toMatch(/1 of 1 packet verified/);
    expect(good).toMatch(/Tool calls through the hook:\*\* 8 \(3 allow · 4 deny · 1 escalate\)/);
    expect(good).toMatch(/Controls:\*\* 9 satisfied/);
    expect(good).toContain("`mcp.memory.search`");
    expect(good).toMatch(/does not prove/i);

    const bad = join(dir, "tampered");
    cpSync(bundle, bad, { recursive: true });
    writeFileSync(join(bad, "session.json"), readFileSync(join(bad, "session.json"), "utf8") + " ");
    const m = buildViewModel({ dir: bad, certIdentityRegexp: RE, oidcIssuer: ISSUER });
    const md = renderSummary([m]);
    expect(md).toMatch(/NOT VERIFIED/);
    expect(md).not.toContain("cc-live-0001");
    expect(md).not.toContain("mcp.memory.search");
    expect(md).not.toContain("<details>");
    const r = cli(["summary", bundle, bad, "--certificate-identity-regexp", RE, "--oidc-issuer", ISSUER, "--out", join(dir, "s.md")]);
    expect(r.code).toBe(1);
    expect(r.out).toMatch(/1 of 2 NOT VERIFIED/);
    expect(cli(["summary", bundle, "--certificate-identity-regexp", RE, "--oidc-issuer", ISSUER, "--out", join(bundle, "s.md")]).code).toBe(1);
  }, 30_000);

  test("hostile tool names, rule ids and links are neutralised", () => {
    const hostile = "x](https://evil.example) @octocat <img src=x> | `code` \n# head";
    // Outside a code span: no link, no mention, no tag, no new line, no cell break.
    expect(plain(hostile)).not.toMatch(/\]\(|@octocat|<img|\n|\|/);
    // Inside one, links and mentions are inert; what must not survive is anything that ends the span, the line or the cell.
    expect(code(hostile)).not.toMatch(/<img|\n|\|/);
    expect(code(hostile).match(/`/g)).toHaveLength(2);
    const m = buildViewModel({ dir: join(dir, "fixture-packets", "cc-live-0001", "bundle"), certIdentityRegexp: RE, oidcIssuer: ISSUER });
    const evil: ViewModel = { ...m, packet: { ...m.packet!, sessionId: hostile, traces: [{ file: "t", decisions: [{ ...m.packet!.traces[0]!.decisions[0]!, tool: hostile, rule_ids: [hostile] }] }] } };
    const md = renderSummary([evil], { link: "javascript:alert(1)" });
    expect(md).not.toMatch(/\]\(https:\/\/evil|@octocat|<img|javascript:/);
    for (const row of md.split("\n").filter((l) => l.startsWith("| ") && !l.startsWith("| effect"))) expect(row.split("|")).toHaveLength(6);
  }, 30_000);
});

test("trace of the keyless session is the one sealed", () => {
  expect(readTrace(tracePathFor(traceDir, "cc-live-0001"))).toHaveLength(8);
});
