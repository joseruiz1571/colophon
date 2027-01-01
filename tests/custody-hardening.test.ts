/**
 * F19: what the adversarial audit of 2026-12-31 found, fixed and held (S93 to
 * S99, D59). Each test name starts with its claim id so the probe can select
 * it. Needs opa and cosign on the path, as the hook and view tests do.
 */
import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { normalizeAgentcoreDogwood } from "../packages/adapters/agentcore-dogwood/index.ts";
import { createBundle, hashFile } from "../packages/bundle/manifest.ts";
import { generateKeyPair, offlineSigningConfig, signBlobWithKey } from "../packages/bundle/sign.ts";
import { verifyBundle } from "../packages/bundle/verify.ts";
import { assess, loadCatalog, type AssessContext } from "../packages/catalog/checks.ts";
import { assertSnapshotBundled, assessToDir, buildPacket, type Signer } from "../packages/cli/packet.ts";
import { EvidenceStore } from "../packages/evidence/store.ts";
import { gatePolicyPath } from "../packages/gate/eval.ts";
import { recordSignaturePath } from "../packages/gate/server.ts";
import { sealSession } from "../packages/hook/index.ts";
import { argsSha256, redactArgs, sealDecision, type Decision, type DecisionDraft } from "../packages/normalize/decision.ts";
import { buildRecord, loadDeclaration } from "../packages/schema/record.ts";
import { readTrace, snapshotTrace, TraceWriter } from "../packages/trace/trace.ts";

const ROOT = resolve(import.meta.dir, "..");
const CLI = join(ROOT, "packages/cli/main.ts");
const FIX = join(ROOT, "packages/fixtures");
const text = (p: string) => readFileSync(join(ROOT, p), "utf8");

const dir = mkdtempSync(join(tmpdir(), "colophon-hardening-"));
const keys = generateKeyPair(join(dir, "keys"), "test");
const signingConfig = offlineSigningConfig(join(dir, "keys"));
const signer: Signer = { mode: "key", key: keys.key, pub: keys.pub, password: "test", signingConfig };
const record = buildRecord(loadDeclaration(join(FIX, "declarations", "claude-coder.yaml")));
const recordPath = join(dir, "claude-coder.record.json");
writeFileSync(recordPath, JSON.stringify(record, null, 2) + "\n");
signBlobWithKey({ blob: recordPath, key: keys.key, password: "test", out: recordSignaturePath(recordPath), signingConfig });
const gateHash = hashFile(gatePolicyPath()).sha256;

const draft = (i: number, over: Partial<DecisionDraft> = {}): DecisionDraft => {
  const args = { path: `src/f${i}.ts`, data_class: "internal" };
  return { source: "colophon-hook", effect: "allow", rule_ids: ["COL-GATE-ALLOW"], reasons: [{ field: "tools[].name", value: "fs.read" }], tool: "fs.read", args_sha256: argsSha256(args), args_redacted: args, session_id: "s", call_index: i, record_sha256: record.canonical_sha256, policy_sha256: gateHash, ts: "2026-12-31T00:00:00Z", ...over };
};
function traceOf(name: string, drafts: DecisionDraft[]): { path: string; writer: TraceWriter } {
  const path = join(dir, name, "s.jsonl");
  const writer = new TraceWriter(path);
  for (const d of drafts) writer.append(d);
  return { path, writer };
}
const evidence = (root: string, kind: string) => readdirSync(join(root, "evidence")).map((f) => ({ f, item: JSON.parse(readFileSync(join(root, "evidence", f), "utf8")) })).filter((e) => e.item.kind === kind);
/** Built at runtime, so no committed literal resembles a credential. */
const fake = (n: string) => ["gh", "p_", n, "B".repeat(30)].join("");

describe("S93 claims stop at what was recorded", () => {
  test("S93 the sources say recorded allows, signed order and recorded escalation, and the README links the threat model without a claim count", () => {
    const sources = ["packages/catalog/controls.yaml", "packages/catalog/checks.ts", "packages/report/narrative.ts", "packages/view/summary.ts", "packages/hook/index.ts", "README.md"];
    for (const f of sources) expect(`${f}: ${/executed calls|occurred in this order|human was asked/i.exec(text(f))?.[0] ?? "clean"}`).toBe(`${f}: clean`);
    expect(loadCatalog().controls.find((c) => c.id === "COL-05")!.title).toBe("Recorded allows stayed inside the Record");
    for (const f of ["packages/report/narrative.ts", "packages/view/summary.ts", "README.md"]) expect(text(f)).toContain("appear in this signed order");
    for (const f of ["packages/report/narrative.ts", "packages/view/summary.ts", "packages/hook/index.ts"]) expect(text(f)).toContain("the hook recorded an escalation");
    expect(text("packages/view/index.ts")).toContain("<b>Custody verified</b>");
    expect(text("README.md")).toContain("](THREAT_MODEL.md)");
    // The count lives in STATUS.md, which is generated; a number here would drift again (issue 26).
    expect(text("README.md")).not.toMatch(/\b\d+ (numbered |probed )?claims\b/);
  });
});

describe("S94 COL-05 is not satisfied by a session with no allows", () => {
  const col05 = (drafts: DecisionDraft[]) => {
    const decisions: Decision[] = [];
    for (const d of drafts) decisions.push(sealDecision(d, decisions.at(-1) ?? null));
    const store = new EvidenceStore();
    const ids = { trace: store.put("t", "trace", { decisions }).id, summary: store.put("t", "session-summary", {}).id, record: store.put("t", "record", record).id };
    const ctx: AssessContext = { source: "colophon-hook", record, decisions, trace: { ok: true, lines: decisions.length, schema: "ok", chain: "ok", sealed: true }, store, ids, narrative: "" };
    return assess(ctx).find((r) => r.control.id === "COL-05")!;
  };
  test("S94 refusals only, or nothing at all: not-satisfied, and the rationale says it was not exercised", () => {
    for (const drafts of [[], [draft(0, { effect: "deny", rule_ids: ["COL-GATE-SANDBOX"] }), draft(1, { effect: "escalate", rule_ids: ["COL-GATE-APPROVAL"] })]]) {
      const r = col05(drafts);
      expect(r.state).toBe("not-satisfied");
      expect(r.rationale).toMatch(/no recorded allows.*not exercised/);
    }
  }, 30_000);
  test("S94 one allow inside the Record still satisfies it", () => {
    const r = col05([draft(0)]);
    expect(r.rationale).toMatch(/^1 recorded allows re-evaluated/);
    expect(r.state).toBe("satisfied");
  }, 30_000);
});

describe("S95 a packet is built from one snapshot of the trace", () => {
  test("S95 a call appended while the packet is being staged is in none of it", () => {
    const { path, writer } = traceOf("race", [draft(0), draft(1)]);
    // The Record is staged after the trace, so reading its path is a moment in the middle of assembly.
    let appended = 0;
    const racing = {
      get path() {
        if (appended++ === 0) writer.append(draft(2));
        return recordPath;
      },
      sigPath: recordSignaturePath(recordPath),
      record,
    };
    const p = buildPacket({ name: "race", source: "colophon-hook", sessionId: "s", task: "race", outRoot: join(dir, "race-out"), tracePath: path, record: racing, signer });
    expect(readTrace(path)).toHaveLength(3); // the append did land, in the live trace
    const bundled = readTrace(join(p.bundleDir, "trace", "s.jsonl"));
    expect(bundled).toHaveLength(2);
    expect(p.decisions).toEqual(bundled);
    expect(evidence(p.bundleDir, "trace")[0]!.item.payload.decisions).toEqual(bundled);
    expect(evidence(p.bundleDir, "decision")).toHaveLength(2);
    expect(evidence(p.bundleDir, "session-summary")[0]!.item.payload.decisions).toBe(2);
    expect(JSON.parse(readFileSync(join(p.bundleDir, "trace", "s.jsonl.head.json"), "utf8")).lines).toBe(2);
    expect(p.head.lines).toBe(2);
    expect(verifyBundle({ dir: p.bundleDir, pubkey: keys.pub }).ok).toBe(true);
  }, 30_000);

  test("S95 a bundle whose trace, head or trace evidence is not the snapshot is refused", () => {
    const { path, writer } = traceOf("differs", [draft(0), draft(1)]);
    const out = join(dir, "differs-out");
    const before = snapshotTrace(path);
    const a = assessToDir({ source: "colophon-hook", sessionId: "s", task: "t", tracePath: path, out, verifyCommand: "-" });
    expect(() => assertSnapshotBundled(out, "s.jsonl", before, a.traceEvidenceId)).not.toThrow();
    writer.append(draft(2));
    const after = snapshotTrace(path);
    expect(() => assertSnapshotBundled(out, "s.jsonl", after, a.traceEvidenceId)).toThrow(/not the snapshot/);
    expect(() => assertSnapshotBundled(out, "s.jsonl", { ...before, head: after.head }, a.traceEvidenceId)).toThrow(/not the snapshot/);
    // The old race: the longer trace's evidence beside the shorter trace's bytes.
    writeFileSync(join(out, "trace", "s.jsonl"), after.trace);
    writeFileSync(join(out, "trace", "s.jsonl.head.json"), after.head!);
    expect(() => assertSnapshotBundled(out, "s.jsonl", after, a.traceEvidenceId)).toThrow(/evidence does not hold/);
  }, 30_000);

  test("S95 report signs nothing, so it reads a trace in a folder it cannot write, and takes no lock", () => {
    const { path } = traceOf("read-only", [draft(0), draft(1)]);
    const folder = join(dir, "read-only");
    chmodSync(folder, 0o555);
    try {
      const r = spawnSync(process.execPath, [CLI, "report", "--trace", path, "--record", recordPath, "--out", join(dir, "read-only-out")], { encoding: "utf8" });
      expect(r.stderr).toBe("");
      expect(r.status).toBe(0);
      expect(r.stdout).toMatch(/^COL-04 satisfied/m);
      expect(readdirSync(folder).sort()).toEqual(["s.jsonl", "s.jsonl.head.json"]);
    } finally {
      chmodSync(folder, 0o755);
    }
  }, 30_000);

  test("S95 sealSession's own counts come from the same snapshot", () => {
    const { writer } = traceOf("seal-race", [draft(0), draft(1)]);
    let appended = 0;
    const p = sealSession({
      sessionId: "s",
      traceDir: join(dir, "seal-race"),
      recordPath,
      pubkeyPath: keys.pub,
      get outRoot() {
        if (appended++ === 0) writer.append(draft(2));
        return join(dir, "seal-race-out");
      },
      signer,
    });
    expect(writer.length).toBe(3);
    expect(p.task).toContain("2 PreToolUse decisions");
    expect(readTrace(join(p.bundleDir, "trace", "s.jsonl"))).toHaveLength(2);
  }, 30_000);
});

describe("S96 redaction reaches every depth", () => {
  const secret = fake("NESTED");
  test("S96 credential values inside objects inside arrays are committed; ordinary values keep their shape", () => {
    const view = redactArgs({
      edits: [{ file: "a.ts", text: `use ${secret} here` }, { headers: [{ name: "X-Api", authorization: "plain-looking" }] }, [[{ deep: secret }]], 7, null, "plain"],
    });
    const s = JSON.stringify(view);
    expect(s).not.toContain(secret);
    expect(s).not.toContain("plain-looking");
    const edits = view["edits"] as unknown[];
    expect((edits[0] as { file: string; text: string }).file).toBe("a.ts");
    expect((edits[0] as { text: string }).text).toMatch(/^use sha256:[0-9a-f]{64} here$/);
    expect(edits.slice(3)).toEqual([7, null, "plain"]);
  });
  test("S96 a structured reason value is redacted at the seal too", () => {
    const d = sealDecision(draft(0, { reasons: [{ field: "input.items", value: [{ v: secret }] }] }), null);
    expect(JSON.stringify(d)).not.toContain(secret);
  });
  test("S96 COL-10 names what it scans and what it does not", () => {
    const c = loadCatalog().controls.find((x) => x.id === "COL-10")!;
    expect(c.title).toBe("No listed credential shape in recorded arguments or reasons");
    expect(c.falsifier).toMatch(/at any depth of objects and arrays/);
    expect(c.falsifier).toMatch(/Not scanned/);
  });
});

describe("S97 an enforcement mode the capture does not state is UNKNOWN", () => {
  const live = join(FIX, "agentcore-dogwood", "live-roe-7461903f.jsonl");
  const MODE = "aws.agentcore.gateway.policy.mode";
  const modeOf = (n: { evidence: { kind: string; payload: unknown }[] }) => (n.evidence.find((e) => e.kind === "agentcore-pep-binding")!.payload as { enforcement_mode: string }).enforcement_mode;
  const narrativeFor = (name: string, n: ReturnType<typeof normalizeAgentcoreDogwood>) => {
    const { path } = traceOf(name, n.drafts);
    const out = join(dir, `${name}-out`);
    assessToDir({ source: "agentcore-dogwood", sessionId: n.sessionId, task: n.task, tracePath: path, extraEvidence: n.evidence, out, verifyCommand: "-" });
    return readFileSync(join(out, "report", "narrative.md"), "utf8");
  };

  test("S97 APPLICATION_LOGS with no sidecar mode: UNKNOWN in evidence, on every Decision, and in the narrative", () => {
    const src = join(dir, "logs", "capture.jsonl");
    mkdirSync(join(dir, "logs"));
    cpSync(live, src);
    const n = normalizeAgentcoreDogwood(src, { sessionId: "x" });
    expect(modeOf(n)).toBe("UNKNOWN");
    expect(n.drafts.length).toBeGreaterThan(0);
    expect(n.drafts.every((d) => d.reasons.some((r) => r.field === MODE && r.value === "UNKNOWN" && r.role === "context"))).toBe(true);
    const md = narrativeFor("unknown", n);
    expect(md).toContain("Enforcement mode in the capture: **UNKNOWN** (the capture does not show whether the Gateway applied these decisions)");
    expect(md).not.toMatch(/\bENFORCE\b|Dogwood enforce;|AWS_IAM/);
  }, 30_000);

  test("S97 a stated ENFORCE is unchanged and still reads as the capture's statement", () => {
    const n = normalizeAgentcoreDogwood(live);
    expect(modeOf(n)).toBe("ENFORCE");
    expect(n.drafts.some((d) => d.reasons.some((r) => r.field === MODE))).toBe(false);
    expect(narrativeFor("enforce", n)).toContain("Enforcement mode in the capture: **ENFORCE** (the capture says the Gateway applied allow/deny)");
  }, 30_000);

  test("S97 AuthorizeAction events that omit the mode, or disagree about it, do not take the first event's", () => {
    const ev = (mode?: string) => ({ ts: "2026-12-31T00:00:00Z", policy_session_id: "m", tool: "repo.read_file", input: { path: "a" }, authorization_decision: "DENY", ...(mode ? { enforcement_mode: mode } : {}) });
    const from = (name: string, events: unknown[]) => {
      const p = join(dir, name);
      writeFileSync(p, JSON.stringify(events));
      return normalizeAgentcoreDogwood(p);
    };
    expect(modeOf(from("none.json", [ev()]))).toBe("UNKNOWN");
    expect(modeOf(from("mixed.json", [ev("ENFORCE"), ev("LOG_ONLY"), ev()]))).toBe("MIXED (ENFORCE, LOG_ONLY, UNKNOWN)");
  });
});

const good = buildPacket({ name: "good", source: "colophon-hook", sessionId: "s", task: "good", outRoot: join(dir, "good-out"), tracePath: traceOf("good", [draft(0), draft(1)]).path, record: { path: recordPath, sigPath: recordSignaturePath(recordPath), record }, signer });

describe("S98 the CLI refuses a command line it would otherwise half-read", () => {
  const run = (args: string[], o: { input?: string; cwd?: string } = {}) => spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", ...o });
  const b = good.bundleDir;
  const K = ["--pubkey", keys.pub];

  test("S98 unknown, repeated, valueless, contradictory and stray arguments exit 1 and name the problem", () => {
    const identity = ["--certificate-identity-regexp", ".*", "--oidc-issuer", "https://issuer.example"];
    const cases: [string[], RegExp][] = [
      [["bundle", "verify", b, ...K, "--strict"], /unknown flag --strict for bundle verify/],
      [["bundle", "verify", b, ...K, ...K], /--pubkey given more than once/],
      [["bundle", "verify", b, "--pubkey"], /--pubkey needs a value/],
      [["bundle", "verify", b, `--pubkey=${keys.pub}`], /write --flag value/],
      [["bundle", "verify", b, "other", ...K], /unexpected argument other/],
      [["bundle", "verify", b, ...K, ...identity], /--pubkey and --certificate-identity-regexp contradict/],
      [["bundle", "verify", b, "--oidc-issuer", "https://issuer.example"], /needs both/],
      [["view", b, ...K, ...identity, "--out", join(dir, "x.html")], /contradict/],
      [["bundle", "sign", b, "--keyless", "--key", keys.key], /--keyless and --key contradict/],
      [["record", "verify", recordPath, "--hash-only", ...K], /--pubkey and --hash-only contradict/],
      [["export", "finding", "stray", "--trace", "t.jsonl", "--out", join(dir, "stray")], /unexpected argument stray for export finding/],
      [["export", "finding", "validate", "--trace", "t.jsonl", "--out", join(dir, "stray")], /unknown flag --trace for export finding validate/],
      [["export", "finding", "validate", "a.json", "b.json"], /unexpected argument b.json/],
      [["normalize", "claude-hook", "x.jsonl", "--out", dir, "--meta", "m.json"], /unknown flag --meta for normalize claude-hook/],
    ];
    for (const [args, want] of cases) {
      const r = run(args);
      expect(r.stderr).toMatch(want);
      expect(r.status).toBe(1);
      expect(r.stdout).not.toMatch(/^verified:/m);
    }
    expect(existsSync(join(dir, "x.html"))).toBe(false);
    expect(existsSync(join(dir, "stray"))).toBe(false);
    for (const args of [["validate", "no.json"], ["--validate", "no.json"]]) expect(run(["export", "finding", ...args]).stderr).toMatch(/ENOENT.*no\.json/);
    expect(run(["bundle", "verify", b, ...K]).status).toBe(0);
  }, 60_000);

  test("S98 a switch does not swallow the path after it", () => {
    const r = run(["record", "verify", "--hash-only", recordPath]);
    expect(r.stdout).toMatch(/hashes ok \(--hash-only/);
    expect(r.status).toBe(0);
  }, 30_000);

  test("S98 the hook answers a bad command line with a recorded deny and exit 0, never a crash Claude Code would run past", () => {
    const input = JSON.stringify({ session_id: "bad", cwd: dir, hook_event_name: "PreToolUse", tool_name: "Read", tool_input: { file_path: join(dir, "src/a.ts") } });
    const traceDir = join(dir, "bad-hook");
    const r = run(["hook", "--record", recordPath, ...K, "--trace-dir", traceDir, "--verbose"], { input });
    expect(r.status).toBe(0);
    expect(JSON.parse(r.stdout).hookSpecificOutput.permissionDecision).toBe("deny");
    expect(r.stdout).toContain("unknown flag --verbose");
    expect(readTrace(join(traceDir, "bad.jsonl")).map((d) => d.effect)).toEqual(["deny"]);

    const cwd = mkdtempSync(join(tmpdir(), "colophon-nodir-"));
    const none = run(["hook", "--record", recordPath, ...K], { input, cwd });
    expect(none.status).toBe(0);
    expect(JSON.parse(none.stdout).hookSpecificOutput.permissionDecision).toBe("deny");
    expect(none.stdout).toContain("missing --trace-dir");
    expect(readdirSync(cwd)).toEqual([]);
  }, 30_000);
});

describe("S99 the verifier counts bindings and recomputes evidence ids", () => {
  test("S99 one unbound Decision shows in the count beside the bound one", () => {
    const { record_sha256: _r, policy_sha256: _p, ...bare } = draft(1);
    const { path } = traceOf("partial", [draft(0), bare]);
    const p = buildPacket({ name: "partial", source: "colophon-hook", sessionId: "s", task: "partial", outRoot: join(dir, "partial-out"), tracePath: path, record: { path: recordPath, sigPath: recordSignaturePath(recordPath), record }, signer });
    const lines = verifyBundle({ dir: p.bundleDir, pubkey: keys.pub }).lines;
    expect(lines.find((l) => l.startsWith("trace:"))).toContain("1/2 decisions bound to verified record");
    expect(lines.find((l) => l.startsWith("policy:"))).toContain("1/2 decisions bound to policy/gate.rego");
    const whole = verifyBundle({ dir: good.bundleDir, pubkey: keys.pub }).lines;
    expect(whole.find((l) => l.startsWith("trace:"))).toContain("2/2 decisions bound to verified record");
  }, 30_000);

  test("S99 an evidence payload changed before signing, under its old id, fails although manifest and signature pass", () => {
    const stage = join(dir, "cas-stage");
    const out = join(dir, "cas-bundle");
    cpSync(good.bundleDir, stage, { recursive: true });
    for (const f of ["manifest.json", "manifest.sigstore.json"]) rmSync(join(stage, f));
    const { f, item } = evidence(stage, "decision")[0]!;
    item.payload.tool = "fs.write";
    writeFileSync(join(stage, "evidence", f), JSON.stringify(item, null, 2) + "\n");
    createBundle(stage, out);
    signBlobWithKey({ blob: join(out, "manifest.json"), key: keys.key, password: "test", out: join(out, "manifest.sigstore.json"), signingConfig });
    const v = verifyBundle({ dir: out, pubkey: keys.pub });
    expect(v.lines.some((l) => l.startsWith("manifest: ok"))).toBe(true);
    expect(v.lines.some((l) => l.startsWith("signature: ok"))).toBe(true);
    expect(v.failures).toHaveLength(1);
    expect(v.failures[0]).toMatch(/^evidence: .*sha256 mismatch/);
    const n = readdirSync(join(out, "evidence")).length;
    expect(v.lines).toContain(`evidence: ${n - 1}/${n} payload ids recompute`);
  }, 30_000);
});
