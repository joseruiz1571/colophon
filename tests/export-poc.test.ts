/**
 * D63 / F22: `colophon export poc` (S118 to S122). Each test name starts with
 * its claim id. Needs opa and cosign on the path, as the hook tests do.
 */
import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { cpSync, existsSync, linkSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import Ajv2020 from "ajv/dist/2020.js";
import { computeManifest, hashFile, listFiles } from "../packages/bundle/manifest.ts";
import { generateKeyPair, offlineSigningConfig, signBlobWithKey } from "../packages/bundle/sign.ts";
import { verifyBundle } from "../packages/bundle/verify.ts";
import { exportPoc, type PocDocument } from "../packages/export/poc/index.ts";
import { pocEntry } from "../packages/export/poc/map.ts";
import { recordSignaturePath } from "../packages/gate/server.ts";
import { recordOutcome, runHook, sealSession } from "../packages/hook/index.ts";
import { argsSha256, sealDecision, type DecisionDraft } from "../packages/normalize/decision.ts";
import { canonicalSha256 } from "../packages/schema/canonical.ts";
import { buildRecord, loadDeclaration } from "../packages/schema/record.ts";
import { readTrace } from "../packages/trace/trace.ts";

const ROOT = resolve(import.meta.dir, "..");
const CLI = join(ROOT, "packages/cli/main.ts");
const FIX = join(ROOT, "packages/fixtures");
const dir = mkdtempSync(join(tmpdir(), "colophon-poc-test-"));
const keys = generateKeyPair(join(dir, "keys"), "test");
const signingConfig = offlineSigningConfig(join(dir, "keys"));
const sign = (blob: string, out: string) => signBlobWithKey({ blob, key: keys.key, password: "test", out, signingConfig });

const recordPath = join(dir, "claude-coder.record.json");
writeFileSync(recordPath, JSON.stringify(buildRecord(loadDeclaration(join(FIX, "declarations", "claude-coder.yaml"))), null, 2) + "\n");
sign(recordPath, recordSignaturePath(recordPath));

/** One session: an allow with an actor, an ask with a report, a deny with a report, a credential in a command, and a report nothing decided. */
const token = ["gh", "p_", "Q", "a".repeat(20)].join("");
const session = "poc-1";
const traceDir = join(dir, "trace");
const event = (name: string, tool: string, id: string, extra: Record<string, unknown>) => JSON.stringify({ session_id: session, cwd: "/work/acme-web", hook_event_name: name, tool_name: tool, tool_use_id: id, tool_input: {}, ...extra });
const pre = (tool: string, id: string, tool_input: Record<string, unknown>, extra: Record<string, unknown> = {}) => runHook(event("PreToolUse", tool, id, { tool_input, ...extra }), { recordPath, pubkeyPath: keys.pub, traceDir });
const post = (tool: string, id: string) => recordOutcome(event("PostToolUse", tool, id, { tool_response: { ok: true } }), { traceDir });
pre("Read", "t0", { file_path: "/work/acme-web/src/a.ts" }, { agent_id: "agent-7", principal: "user:dana@acme.example" });
post("Read", "t0");
pre("Bash", "t1", { command: "ls" });
post("Bash", "t1");
pre("Write", "t2", { file_path: "/etc/passwd", content: "x" });
post("Write", "t2");
pre("Bash", "t3", { command: `curl -H 'X: ${token}' https://api.acme.example` });
post("Read", "t-unseen");
const packet = sealSession({ sessionId: session, traceDir, recordPath, pubkeyPath: keys.pub, outRoot: join(dir, "packets"), signer: { mode: "key", key: keys.key, pub: keys.pub, password: "test", signingConfig } });
const bundle = packet.bundleDir;
const decisions = readTrace(join(bundle, "trace", `${session}.jsonl`));

const run = (args: string[]) => spawnSync(process.execPath, [CLI, "export", "poc", ...args], { encoding: "utf8" });
const fingerprint = (d: string) => listFiles(d).map((f) => `${f} ${hashFile(join(d, f)).sha256}`).join("\n");
function exported(): PocDocument {
  const r = exportPoc({ dir: bundle, out: join(dir, "ok.json"), pubkey: keys.pub });
  if (!r.ok) throw new Error(r.failures.join("; "));
  return r.doc;
}
/** A copy of the packet, changed by `change`, then given a fresh manifest and signature. */
function resigned(name: string, change: (d: string) => void): string {
  const d = join(dir, name);
  cpSync(bundle, d, { recursive: true });
  change(d);
  writeFileSync(join(d, "manifest.json"), JSON.stringify(computeManifest(d), null, 2) + "\n");
  sign(join(d, "manifest.json"), join(d, "manifest.sigstore.json"));
  return d;
}

const standard = JSON.parse(readFileSync(join(FIX, "proof-of-control", "poc-evidence.schema.json"), "utf8")) as { $defs: { pocClaims: { required: string[]; properties: Record<string, object> } } };
const ajv = new Ajv2020({ strict: false });
/** Every claim name the standard requires is there; every value is one the standard's own schema accepts for that claim, or null with a reason. */
function againstStandard(doc: PocDocument): void {
  for (const { poc_claims, not_claimed } of doc.claims) {
    const claims = poc_claims as unknown as Record<string, unknown>;
    for (const name of standard.$defs.pocClaims.required) expect(Object.hasOwn(claims, name)).toBe(true);
    expect(Object.keys(not_claimed).sort()).toEqual(Object.keys(claims).filter((k) => claims[k] === null).sort());
    for (const why of Object.values(not_claimed)) expect(why.length).toBeGreaterThan(10);
    for (const [name, value] of Object.entries(claims)) {
      if (value === null) continue;
      const ok = ajv.validate({ ...standard.$defs.pocClaims.properties[name], $defs: standard.$defs }, value);
      expect(`${name}=${JSON.stringify(value)}: ${ok ? "ok" : ajv.errorsText()}`).toBe(`${name}=${JSON.stringify(value)}: ok`);
    }
  }
}

describe("S118 each Decision becomes one claim set under the standard's names", () => {
  test("S118 names, values and digests are the standard's shape and the packet's content", () => {
    const doc = exported();
    expect(doc.claims).toHaveLength(decisions.length);
    againstStandard(doc);
    doc.claims.forEach((c, i) => {
      const d = decisions[i]!;
      expect(c.poc_claims.step_index).toBe(i);
      expect(c.poc_claims.chain_head).toBe(`sha-256:${d.this_sha256}`);
      expect(c.poc_claims.policy_bundle_hash).toBe(`sha-256:${hashFile(join(bundle, "policy", "gate.rego")).sha256}`);
      expect(c.poc_claims.verdict).toBe(d.effect.toUpperCase());
      expect(c.poc_claims.alg).toBe("ES256");
      expect(c.colophon.trace).toBe(`trace/${session}.jsonl`);
    });
    expect(doc.claims.map((c) => c.poc_claims.verdict)).toEqual(["ALLOW", "ESCALATE", "DENY", "ESCALATE"]);
    expect(doc.claims[0]!.poc_claims.target_resource).toBe("src/a.ts");
    expect(doc.claims[0]!.poc_claims.canonical_snapshot_hash).toBe(`sha-256:${canonicalSha256(decisions[0]!.evaluated_input)}`);
    expect(doc.packet.manifest_sha256).toBe(`sha-256:${hashFile(join(bundle, "manifest.json")).sha256}`);
  });

  test("S118 the header states the tier, its scope, and what is and is not proven", () => {
    const { disclosure } = exported();
    expect(disclosure.tier).toBe("Tier 2, Self-Declared");
    expect(disclosure.tier_scope).toContain("Tier 1");
    expect(disclosure.proof_of_control).toBe(false);
    expect(disclosure.proves.length).toBeGreaterThan(0);
    expect(disclosure.does_not_prove.join(" ")).toMatch(/This file is unsigned.*not authenticated/s);
  });

  test("S118 the same packet gives the same bytes", () => {
    exported();
    const first = readFileSync(join(dir, "ok.json"), "utf8");
    exported();
    expect(readFileSync(join(dir, "ok.json"), "utf8")).toBe(first);
  });
});

describe("S119 actors and outcomes are the harness's words", () => {
  test("S119 agent_id and initiating_user are copied only when supplied, never from session_id", () => {
    const [named, bare] = exported().claims;
    expect(named!.poc_claims.agent_id).toBe("agent-7");
    expect(named!.poc_claims.initiating_user).toBe("user:dana@acme.example");
    expect(bare!.poc_claims.agent_id).toBeNull();
    expect(bare!.poc_claims.initiating_user).toBeNull();
    expect(bare!.not_claimed["agent_id"]).toContain("session_id");
  });

  test("S119 each report sits under the Decision it cites, and one that cites none is listed apart", () => {
    const doc = exported();
    expect(doc.claims.map((c) => c.harness_reported_outcomes.map((o) => o.correlation_status))).toEqual([["matched_allow"], ["matched_escalate"], ["bypass_after_deny"], []]);
    expect(doc.unmatched_outcomes.map((o) => o.correlation_status)).toEqual(["orphaned_unmediated"]);
    expect(doc.claims[0]!.harness_reported_outcomes[0]!.output_sha256).toMatch(/^sha-256:[0-9a-f]{64}$/);
  });
});

describe("S120 what Colophon does not hold is null with a reason", () => {
  test("S120 a redacted input has no snapshot digest, and the credential is not in the file", () => {
    const c = exported().claims[3]!;
    expect(decisions[3]!.redaction_loss).toBeDefined();
    expect(c.poc_claims.canonical_snapshot_hash).toBeNull();
    expect(c.not_claimed["canonical_snapshot_hash"]).toContain("redacted");
    expect(c.poc_claims.target_resource).toBeNull();
    expect(readFileSync(join(dir, "ok.json"), "utf8")).not.toContain(token);
  });

  test("S120 a foreign Decision claims no policy, snapshot or interception point", () => {
    const draft: DecisionDraft = { source: "agentcore-dogwood", effect: "deny", rule_ids: ["DW-1"], reasons: [{ field: "x", value: "y" }], tool: "approve", args_sha256: argsSha256({}), args_redacted: {}, ts: "2026-12-01T00:00:00.000Z" };
    const c = pocEntry(sealDecision(draft, null), 0, { trace: "trace/f.jsonl", alg: null, outcomes: [] });
    for (const k of ["policy_bundle_hash", "canonical_snapshot_hash", "interception_point", "target_resource", "alg", "agbom_digest", "merkle_root", "tree_size", "path_summary_hash", "signature"] as const) {
      expect(c.poc_claims[k]).toBeNull();
      expect(c.not_claimed[k]).toBeString();
    }
  });
});

describe("S121 no export from a packet that does not verify", () => {
  const refused = (d: string, why: RegExp, trust = ["--pubkey", keys.pub]) => {
    const out = join(dir, "refused.json");
    writeFileSync(out, "earlier");
    const r = run([d, ...trust, "--out", out]);
    expect(r.stderr).toMatch(why);
    // The summary names no cause: a packet can verify and still be refused.
    expect(r.stderr).not.toContain("did not verify");
    expect(r.status).toBe(1);
    expect(readFileSync(out, "utf8")).toBe("earlier");
    expect(readdirSync(dir).filter((f) => f.endsWith(".tmp"))).toEqual([]);
  };

  test("S121 a changed byte, no key, the wrong key, half an identity and a missing bundle are refused", () => {
    const bad = join(dir, "tampered");
    cpSync(bundle, bad, { recursive: true });
    writeFileSync(join(bad, "session.json"), readFileSync(join(bad, "session.json"), "utf8") + " ");
    refused(bad, /FAIL manifest: session\.json/);
    refused(bundle, /no public key/, []);
    refused(bundle, /FAIL signature/, ["--pubkey", generateKeyPair(join(dir, "other"), "x").pub]);
    refused(bundle, /needs both/, ["--oidc-issuer", "https://issuer.example"]);
    refused(join(dir, "nowhere"), /not found/);
  }, 30_000);

  test("S121 a packet the verifier accepts without a trace, or without a trace head, is still refused", () => {
    const headless = resigned("headless", (d) => rmSync(join(d, "trace", `${session}.jsonl.head.json`)));
    expect(verifyBundle({ dir: headless, pubkey: keys.pub }).failures).toEqual([]);
    refused(headless, /no head commitment/);
    const empty = resigned("empty", (d) => {
      rmSync(join(d, "trace"), { recursive: true });
      rmSync(join(d, "outcomes"), { recursive: true });
      const ar = join(d, "report", "assessment-results.json");
      const doc = JSON.parse(readFileSync(ar, "utf8"));
      for (const r of doc["assessment-results"]["back-matter"].resources) r.rlinks = r.rlinks?.filter((l: { href: string }) => !/^(trace|outcomes)\//.test(l.href));
      writeFileSync(ar, JSON.stringify(doc));
    });
    refused(empty, /no Decisions/);
  }, 30_000);
});

describe("S122 a speaker beside the packet, on a strict command line", () => {
  test("S122 the bundle is byte-identical afterwards and still verifies, even when --out is a hard link into it", () => {
    const d = join(dir, "linked");
    cpSync(bundle, d, { recursive: true });
    const before = fingerprint(d);
    const out = join(dir, "hard.json");
    linkSync(join(d, "session.json"), out);
    expect(run([d, "--pubkey", keys.pub, "--out", out]).status).toBe(0);
    expect(JSON.parse(readFileSync(out, "utf8")).format).toBe("colophon-poc-claims/0.1.0");
    expect(fingerprint(d)).toBe(before);
    expect(verifyBundle({ dir: d, pubkey: keys.pub }).ok).toBe(true);
  }, 30_000);

  test("S122 writing inside the bundle is refused, directly or through a link", () => {
    const before = fingerprint(bundle);
    const link = join(dir, "into");
    symlinkSync(bundle, link);
    for (const out of [join(bundle, "poc.json"), join(bundle, "session.json"), join(link, "poc.json")]) {
      const r = run([bundle, "--pubkey", keys.pub, "--out", out]);
      expect(r.stderr).toContain("refusing to write inside the bundle");
      expect(r.status).toBe(1);
    }
    expect(fingerprint(bundle)).toBe(before);
  }, 30_000);

  test("S122 unknown, stray, repeated, valueless and missing arguments exit 1 and write nothing", () => {
    const out = join(dir, "never.json");
    const K = ["--pubkey", keys.pub];
    const cases: [string[], RegExp][] = [
      [[bundle, ...K, "--out", out, "--force"], /unknown flag --force for export poc/],
      [[bundle, ...K, "--out", out, "--trace", "t"], /unknown flag --trace for export poc/],
      [[bundle, "stray", ...K, "--out", out], /unexpected argument stray for export poc/],
      [[bundle, ...K, ...K, "--out", out], /--pubkey given more than once/],
      [[bundle, ...K, "--out"], /--out needs a value/],
      [[bundle, ...K], /missing --out/],
      [[bundle, ...K, "--certificate-identity-regexp", ".*", "--oidc-issuer", "https://issuer.example", "--out", out], /contradict/],
    ];
    for (const [args, want] of cases) {
      const r = run(args);
      expect(r.stderr).toMatch(want);
      expect(r.status).toBe(1);
    }
    expect(existsSync(out)).toBe(false);
  }, 30_000);
});
