/**
 * F20: verify-time verdict replay (COL-12, S100 to S109, D60). Each test name
 * starts with its claim id so the probe can select it. Needs opa and cosign on
 * the path, as the hook and view tests do.
 */
import { afterAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { chmodSync, cpSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createBundle, outInsideBundle } from "../packages/bundle/manifest.ts";
import { replayVerdicts, type ReplayInput, type StagedPolicyFile } from "../packages/bundle/replay.ts";
import { generateKeyPair, offlineSigningConfig, signBlobWithKey } from "../packages/bundle/sign.ts";
import { verifyBundle } from "../packages/bundle/verify.ts";
import { loadCatalog } from "../packages/catalog/checks.ts";
import { parse } from "../packages/cli/args.ts";
import { buildPacket, type Signer } from "../packages/cli/packet.ts";
import { decideBound } from "../packages/gate/eval.ts";
import { POLICY_OPERANDS, replayFields } from "../packages/gate/projection.ts";
import { recordSignaturePath } from "../packages/gate/server.ts";
import { runHook } from "../packages/hook/index.ts";
import { argsSha256, redactArgs, redactionLoss, sealDecision, type Decision, type DecisionDraft, type Reason } from "../packages/normalize/decision.ts";
import { IsolatedOpa, REPLAY_CAPABILITIES } from "../packages/policy/isolated.ts";
import { GATE_POLICY } from "../packages/policy/opa.ts";
import { sha256Hex } from "../packages/schema/canonical.ts";
import { buildRecord, loadDeclaration } from "../packages/schema/record.ts";
import { readTrace, TraceWriter } from "../packages/trace/trace.ts";

const ROOT = resolve(import.meta.dir, "..");
const CLI = join(ROOT, "packages/cli/main.ts");
const FIX = join(ROOT, "packages/fixtures");
const dir = mkdtempSync(join(tmpdir(), "colophon-replay-test-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

const keys = generateKeyPair(join(dir, "keys"), "test");
const signingConfig = offlineSigningConfig(join(dir, "keys"));
const signer: Signer = { mode: "key", key: keys.key, pub: keys.pub, password: "test", signingConfig };
const sign = (blob: string, out: string) => signBlobWithKey({ blob, key: keys.key, password: "test", out, signingConfig });
const declaration = loadDeclaration(join(FIX, "declarations", "claude-coder.yaml"));
const record = buildRecord(declaration);
const recordPath = join(dir, "claude-coder.record.json");
writeFileSync(recordPath, JSON.stringify(record, null, 2) + "\n");
sign(recordPath, recordSignaturePath(recordPath));

const AS_OF = "2026-12-31T12:00:00.000Z";
/** Built at runtime, so no committed literal resembles a credential. */
const fake = (n: string) => ["gh", "p_", n, "B".repeat(30)].join("");

/** A Decision as a Colophon PEP writes it: really evaluated, with the fields replay needs. */
function native(i: number, name: string, args: Record<string, unknown>, o: { source?: string; raw?: Record<string, unknown>; context?: Reason[]; policy?: string } = {}): DecisionDraft {
  const context = { session_id: "s", call_index: i, as_of: AS_OF };
  const call = { name, arguments: args };
  const d = decideBound(record, call, context, o.policy ?? GATE_POLICY, true);
  const seen = o.raw ?? args;
  return { source: o.source ?? "colophon-hook", ...d.verdict, reasons: [...d.verdict.reasons, ...(o.context ?? [])], tool: name, args_sha256: argsSha256(seen), args_redacted: redactArgs(seen), session_id: "s", call_index: i, record_sha256: record.canonical_sha256, ...(d.policy_sha256 ? { policy_sha256: d.policy_sha256 } : {}), ...(d.evaluated ? replayFields(call, context) : {}), ts: "2026-12-31T12:00:00.050Z" };
}
const allowed = (i: number) => native(i, "fs.read", { path: `src/f${i}.ts`, data_class: "internal" });
/** Two rules bind it, each naming a different field. */
const refused = (i: number) => native(i, "fs.write", { path: "/etc/hosts", data_class: "secret" });
const without = (d: DecisionDraft, ...ks: (keyof DecisionDraft)[]) => Object.fromEntries(Object.entries(d).filter(([k]) => !ks.includes(k as keyof DecisionDraft))) as DecisionDraft;

function seal(drafts: DecisionDraft[]): Decision[] {
  const out: Decision[] = [];
  for (const d of drafts) out.push(sealDecision(d, out.at(-1) ?? null));
  return out;
}
const policyFile = (path: string): [string, StagedPolicyFile] => {
  const bytes = readFileSync(path);
  return [sha256Hex(bytes), { path: "policy/gate.rego", sha256: sha256Hex(bytes), bytes }];
};
const replay = (drafts: DecisionDraft[], over: Partial<ReplayInput> = {}) => replayVerdicts({ custody: true, traces: [{ file: "s.jsonl", sealed: true, decisions: seal(drafts) }], records: new Map([[record.canonical_sha256, record]]), policies: new Map([policyFile(GATE_POLICY)]), ...over });
const counts = (matched: number, diverged = 0, unavailable = 0, foreign = 0, error = 0) => ({ matched, diverged, unavailable, foreign, error });

function packet(name: string, drafts: DecisionDraft[]): string {
  const path = join(dir, name, "s.jsonl");
  const w = new TraceWriter(path);
  for (const d of drafts) w.append(d);
  return buildPacket({ name, source: "colophon-hook", sessionId: "s", task: name, outRoot: join(dir, `${name}-out`), tracePath: path, record: { path: recordPath, sigPath: recordSignaturePath(recordPath), record }, signer }).bundleDir;
}

/** The real OPA behind a wrapper that logs each launch. */
const real = Bun.which("opa")!;
function counted(name: string, body = `exec "${real}" "$@"`): { bin: string; launches: () => string[] } {
  const bin = join(dir, `opa-${name}.sh`);
  const log = join(dir, `opa-${name}.log`);
  writeFileSync(bin, `#!/bin/sh\necho "$1" >> "${log}"\n${body}\n`);
  chmodSync(bin, 0o755);
  return { bin, launches: () => (existsSync(log) ? readFileSync(log, "utf8").trim().split("\n") : []) };
}
function withOpa<T>(bin: string, fn: () => T): T {
  const before = process.env["COLOPHON_OPA_BIN"];
  process.env["COLOPHON_OPA_BIN"] = bin;
  try {
    return fn();
  } finally {
    if (before === undefined) delete process.env["COLOPHON_OPA_BIN"];
    else process.env["COLOPHON_OPA_BIN"] = before;
  }
}
function verify(bundle: string, args: string[] = [], env: Record<string, string> = {}) {
  const r = spawnSync("bun", [CLI, "bundle", "verify", bundle, "--pubkey", keys.pub, ...args], { encoding: "utf8", env: { ...process.env, ...env } });
  return { code: r.status, out: r.stdout, err: r.stderr };
}
const good = packet("good", [allowed(0), refused(1)]);

describe("S100 one instant, taken before OPA, judged and recorded", () => {
  test("S100 a hook call that crosses review_due between the verdict and the write is replayed at the instant it was judged", () => {
    const due = buildRecord({ ...declaration, review_due: "2099-06-01" });
    const path = join(dir, "due.record.json");
    writeFileSync(path, JSON.stringify(due, null, 2) + "\n");
    sign(path, recordSignaturePath(path));
    const clock = ["2099-05-31T23:59:59.999Z", "2099-06-01T00:00:00.001Z"];
    let reads = 0;
    const r = runHook(JSON.stringify({ session_id: "cross", hook_event_name: "PreToolUse", tool_name: "Read", tool_input: { file_path: "src/a.ts" }, cwd: dir }), { recordPath: path, pubkeyPath: keys.pub, traceDir: join(dir, "cross"), now: () => new Date(clock[Math.min(reads++, 1)]!) });
    const [d] = readTrace(r.tracePath!);
    expect([d!.as_of, d!.ts]).toEqual(clock);
    expect(d!.evaluated_input!.context.as_of).toBe(clock[0]!);
    const o = { records: new Map([[due.canonical_sha256, due]]) };
    expect(replay([without(d!, "prev_sha256" as never, "this_sha256" as never)], o).counts).toEqual(counts(1));
    // The drift this closes: judged at ts, the same call is stale.
    const late = { ...d!, as_of: clock[1]!, evaluated_input: { ...d!.evaluated_input!, context: { ...d!.evaluated_input!.context, as_of: clock[1]! } } };
    const again = replay([without(late, "prev_sha256" as never, "this_sha256" as never)], o);
    expect(again.counts).toEqual(counts(0, 1));
    expect(again.lines.join("\n")).toContain("COL-GATE-STALE");
  });

  test("S100 the gate takes its instant before it asks for the verdict, and passes that one on", () => {
    const src = readFileSync(join(ROOT, "packages/gate/server.ts"), "utf8");
    expect(src.indexOf("as_of: new Date().toISOString()")).toBeGreaterThan(0);
    expect(src.indexOf("as_of: new Date().toISOString()")).toBeLessThan(src.indexOf("decideBound(record, call, context)"));
  });
});

describe("S101 the Decision records what was evaluated, without a credential", () => {
  test("S101 the recorded input, query, projection and engine version are there and nothing is marked lost", () => {
    const d = allowed(0);
    expect(d.evaluated_input).toEqual({ call: { name: "fs.read", arguments: { path: "src/f0.ts", data_class: "internal" } }, context: { session_id: "s", call_index: 0, as_of: AS_OF } });
    expect([d.projection_version, d.query, d.opa_version]).toEqual(["1", "data.colophon.gate.decision", /^Version: (\S+)/.exec(spawnSync("opa", ["version"], { encoding: "utf8" }).stdout)![1]]);
    expect(d.redaction_loss).toBeUndefined();
  });

  test("S101 every redacted or shortened value is named by pointer and kind, and the value is nowhere in the Decision", () => {
    const secret = fake("s101");
    const args = { path: `out/${secret}/x`, scopes: ["ok", secret], token: 7, body: "b".repeat(300), nested: [{ "a/b": secret }] };
    expect(redactionLoss(args, "/call/arguments")).toEqual([
      { path: "/call/arguments/path", kind: "credential" },
      { path: "/call/arguments/scopes/1", kind: "credential" },
      { path: "/call/arguments/token", kind: "credential" },
      { path: "/call/arguments/body", kind: "truncated" },
      { path: "/call/arguments/nested/0/a~1b", kind: "credential" },
    ]);
    expect(JSON.stringify(seal([native(0, "fs.write", args)]))).not.toContain(secret);
  });

  test("S101 projection 1 names every argument gate.rego reads", () => {
    const rego = readFileSync(GATE_POLICY, "utf8");
    const read = new Set([...rego.matchAll(/\b(?:args|a)\.([a-z_]+)/g)].map((m) => m[1]!));
    for (const m of rego.matchAll(/some k in \[([^\]]+)\]/g)) for (const k of m[1]!.split(",")) read.add(k.trim().replaceAll('"', ""));
    expect([...read].sort()).toEqual([...POLICY_OPERANDS].sort());
  });
});

describe("S102 --replay is a strict switch and custody comes first", () => {
  test("S102 it takes no value, is refused twice, and is refused where it means nothing", () => {
    expect(parse(["bundle", "verify", "--replay", "b", "--pubkey", "k"])).toMatchObject({ positional: ["bundle", "verify", "b"], flags: { replay: true }, problems: [] });
    for (const bad of [["bundle", "verify", "b", "--replay", "--replay"], ["bundle", "verify", "b", "--replay=yes"], ["bundle", "verify", "b", "c", "--replay"], ["view", "b", "--replay"], ["bundle", "verify", "b", "--replay", "--out"]]) expect({ bad, n: parse(bad).problems.length > 0 }).toEqual({ bad, n: true });
  });

  test("S102 without it OPA is never launched and the output says nothing of replay", () => {
    const opa = counted("off");
    const r = verify(good, ["--out", join(dir, "off-report")], { COLOPHON_OPA_BIN: opa.bin });
    expect(r.code).toBe(0);
    expect(opa.launches()).toEqual([]);
    expect(r.out).not.toMatch(/^(replay|NOT REPLAYED)|COL-12/im);
    expect(readFileSync(join(dir, "off-report", "verification-results.json"), "utf8")).not.toContain("COL-12");
  });

  test("S102 a custody failure blocks replay: no launch, exit 1, both answers printed", () => {
    const bad = join(dir, "tampered");
    cpSync(good, bad, { recursive: true });
    const trace = join(bad, "trace", "s.jsonl");
    writeFileSync(trace, readFileSync(trace, "utf8").replace("src/f0.ts", "src/f9.ts"));
    const opa = counted("blocked");
    const r = verify(bad, ["--replay"], { COLOPHON_OPA_BIN: opa.bin });
    expect(r.code).toBe(1);
    expect(opa.launches()).toEqual([]);
    expect(r.out).toContain("replay: COL-12 not-satisfied; blocked");
    expect(r.out).toContain(`NOT VERIFIED: ${bad}`);
    expect(r.out).toContain(`NOT REPLAYED: ${bad} (blocked; the policy was not run)`);
  });

  test("S102 custody and replay read one private copy: a bundle swapped after custody changes nothing", () => {
    const live = join(dir, "swapped");
    cpSync(good, live, { recursive: true });
    const staged = join(live, "policy", "gate.rego");
    // The engine's version is asked after custody and before the first evaluation: that is when the swap lands.
    const opa = counted("swap", `if [ "$1" = version ]; then echo "package colophon.gate" > "${staged}"; echo '{}' > "${join(live, "trace", "s.jsonl")}"; fi\nexec "${real}" "$@"`);
    const r = verify(live, ["--replay"], { COLOPHON_OPA_BIN: opa.bin });
    expect(readFileSync(staged, "utf8")).toBe("package colophon.gate\n");
    expect(r.out).toContain("(2 of 2 verdicts agree)");
    expect(r.code).toBe(0);
  });
});

describe("S102 the private copy", () => {
  test("S102 is removed when replay ends, and when a broken bundle stops the copy part way", () => {
    const broken = join(dir, "broken");
    cpSync(good, broken, { recursive: true });
    symlinkSync(join(dir, "nowhere"), join(broken, "zz-dangling"));
    const tmp = mkdtempSync(join(dir, "tmp-"));
    expect(verify(good, ["--replay"], { TMPDIR: tmp }).code).toBe(0);
    expect(verify(broken, ["--replay"], { TMPDIR: tmp }).code).toBe(1);
    expect(readdirSync(tmp).filter((f) => f.startsWith("colophon-"))).toEqual([]);
  });
});

describe("S105 a verdict the staged policy does not give is diverged", () => {
  const flip = (d: DecisionDraft): DecisionDraft => ({ ...d, effect: d.effect === "allow" ? "deny" : "allow" });
  test("S105 one flipped effect, re-chained and re-signed, passes custody and fails replay", () => {
    const b = packet("flipped", [allowed(0), flip(allowed(1)), refused(2)]);
    expect(verify(b).code).toBe(0);
    const r = verify(b, ["--replay"]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("2/3 matched (2 matched, 1 diverged, 0 unavailable, 0 foreign, 0 error)");
    expect(r.out).toContain(`verified: ${b}`);
    expect(r.out).toContain(`NOT REPLAYED: ${b}`);
    // and a refusal turned into an allow, the direction that matters
    expect(replay([flip(refused(0))]).counts).toEqual(counts(0, 1));
  });

  test("S105 rule and field are compared as ordered pairs: swapped, dropped, doubled or renamed all diverge", () => {
    const d = refused(0);
    expect(d.rule_ids).toEqual(["COL-GATE-DATACLASS", "COL-GATE-SANDBOX"]);
    const [a, b] = d.reasons as [Reason, Reason];
    const cases: Partial<DecisionDraft>[] = [
      { reasons: [b, a] },
      { rule_ids: [...d.rule_ids].reverse() },
      { rule_ids: [...d.rule_ids].reverse(), reasons: [b, a] },
      { rule_ids: d.rule_ids.slice(0, 1), reasons: [a] },
      { rule_ids: [...d.rule_ids, d.rule_ids[1]!], reasons: [a, b, b] },
      { reasons: [a, { ...b, role: "explanation" }] },
      { reasons: [a, b, { field: "invented", value: 1, role: "context" }] },
    ];
    expect(replay([d]).counts).toEqual(counts(1));
    for (const c of cases) expect(replay([{ ...d, ...c }]).counts).toEqual(counts(0, 1));
  });

  test("S105 context the hook or the gate appends never counts against an honest row", () => {
    const hook = native(0, "fs.read", { path: "src/a.ts", data_class: "internal" }, { context: [{ field: "claude.tool_name", value: "Read", role: "context" }, { field: "claude.tool_use_id", value: "t1", role: "context" }, { field: "defaults.data_class", value: "internal", role: "context" }] });
    const gate = native(1, "fs.read", { path: "/private/real/a.ts", data_class: "internal" }, { source: "colophon-gate", raw: { path: "/link/a.ts", data_class: "internal" }, context: [{ field: "path.canonical", value: "/private/real/a.ts", role: "context" }] });
    expect(replay([hook, gate]).counts).toEqual(counts(2));
  });

  test("S105 a row whose evaluated input is not its own call diverges without running the policy", () => {
    const d = allowed(0);
    const other = allowed(1);
    for (const c of [{ tool: "shell.exec" }, { evaluated_input: other.evaluated_input }, { as_of: "2026-01-01T00:00:00.000Z" }, { args_redacted: { path: "src/else.ts", data_class: "internal" } }] as Partial<DecisionDraft>[]) {
      const r = replay([{ ...d, ...c }]);
      expect({ counts: r.counts, ran: r.evaluations }).toEqual({ counts: counts(0, 1), ran: 0 });
    }
    // The gate's canonical path must be the one its own reason names.
    const gate = native(0, "fs.read", { path: "/real/a.ts", data_class: "internal" }, { source: "colophon-gate", raw: { path: "/link/a.ts", data_class: "internal" } });
    expect(replay([gate]).counts).toEqual(counts(0, 1));
  });
});

describe("S106 what cannot be replayed exactly is unavailable, with its reason", () => {
  const reason = (d: DecisionDraft): Record<string, unknown> => {
    const r = replay([d]);
    return { ...r.traces[0]!.reasons, ran: r.evaluations, state: r.state };
  };
  test("S106 a redacted policy operand is lossy-redacted, end to end, exit 1", () => {
    const d = native(0, "fs.write", { path: `src/${fake("s106")}.ts`, data_class: "internal" });
    expect(reason(d)).toEqual({ "unavailable (lossy-redacted)": 1, ran: 0, state: "not-satisfied" });
    const b = packet("lossy", [allowed(0), d]);
    expect(verify(b).code).toBe(0);
    const r = verify(b, ["--replay"]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("unavailable (lossy-redacted)");
  });

  test("S106 a loss the policy does not read still replays; one a staged policy names does not", () => {
    const args = { command: `echo ${"x".repeat(300)}`, data_class: "internal" };
    expect(native(0, "shell.exec", args).redaction_loss).toEqual([{ path: "/call/arguments/command", kind: "truncated" }]);
    expect(replay([native(0, "shell.exec", args)]).counts).toEqual(counts(1));
    const custom = join(dir, "reads-command.rego");
    writeFileSync(custom, readFileSync(GATE_POLICY, "utf8") + `\ndenies contains {"rule_id": "X-RM", "reason": {"field": "command", "value": "rm"}} if contains(args.command, "rm -rf")\n`);
    expect(replay([native(0, "shell.exec", args, { policy: custom })], { policies: new Map([policyFile(custom)]) }).traces[0]!.reasons).toEqual({ "unavailable (lossy-redacted)": 1 });
  });

  test("S106 a packet from before these fields verifies, and its rows are legacy-incomplete", () => {
    const old = without(allowed(0), "as_of", "evaluated_input", "projection_version", "opa_version", "query");
    const b = packet("legacy", [old]);
    expect(verify(b).code).toBe(0);
    const r = verify(b, ["--replay"]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("unavailable (legacy-incomplete)");
    for (const k of ["as_of", "projection_version", "opa_version", "query", "policy_sha256", "record_sha256"] as const) {
      // evaluated_input cannot stand without the fields that explain it, so only the optional ones are dropped here.
      const got: Record<string, unknown> = { k, ...reason(without(allowed(0), k)) };
      expect(got).toEqual({ k, "unavailable (legacy-incomplete)": 1, ran: 0, state: "not-satisfied" });
    }
  });

  test("S106 a fail-closed refusal, an unknown projection and a packet's own query are never run", () => {
    expect(reason(native(0, "fs.read", {}, { policy: "/nonexistent.rego" }))).toMatchObject({ "unavailable (never-evaluated)": 1, ran: 0 });
    expect(reason({ ...allowed(0), projection_version: "2" })).toMatchObject({ "unavailable (unknown-projection)": 1, ran: 0 });
    expect(reason({ ...allowed(0), query: "data.attacker.decision" })).toMatchObject({ "unavailable (unknown-projection)": 1, ran: 0 });
  });
});

describe("S107 the engine is closed and a failure is never a verdict", () => {
  const extra = (rule: string) => {
    const p = join(dir, `p-${sha256Hex(rule).slice(0, 8)}.rego`);
    writeFileSync(p, readFileSync(GATE_POLICY, "utf8") + `\n${rule}\n`);
    return policyFile(p);
  };
  /** The row claims the staged file decided it, so the staged file is what runs. */
  const under = ([sha, file]: [string, StagedPolicyFile], limits?: ReplayInput["limits"]) => replay([{ ...allowed(0), policy_sha256: sha }], { policies: new Map([[sha, file]]), ...(limits ? { limits } : {}) });

  test("S107 a staged policy that reaches for the network, the runtime or randomness does not compile: error, not a verdict", () => {
    for (const call of [`http.send({"method": "get", "url": "http://127.0.0.1:9"})`, "opa.runtime()", `net.lookup_ip_addr("localhost")`, `rand.intn("x", 5)`, `uuid.rfc4122("x")`]) {
      const r = under(extra(`denies contains {"rule_id": "X", "reason": {"field": "x", "value": "x"}} if ${call}`));
      expect({ call, counts: r.counts, state: r.state }).toEqual({ call, counts: counts(0, 0, 0, 0, 1), state: "not-satisfied" });
      expect(r.lines.join("\n")).toContain("undefined function");
    }
  });

  test("S107 the capabilities file holds no nondeterministic builtin but the clock, which the query pins", () => {
    const caps = JSON.parse(readFileSync(REPLAY_CAPABILITIES, "utf8")) as { builtins: { name: string; nondeterministic?: boolean }[]; allow_net: string[] };
    expect(caps.builtins.filter((b) => b.nondeterministic).map((b) => b.name)).toEqual(["time.now_ns"]);
    expect(caps.allow_net).toEqual([]);
    const opa = new IsolatedOpa();
    const bytes = Buffer.from("package p\nimport rego.v1\nt := time.now_ns()\n");
    expect(opa.evaluate({ sha256: sha256Hex(bytes), bytes }, {}, "data.p.t", 1_577_923_200_000n * 1_000_000n)).toBe(1_577_923_200_000_000_000);
    opa.close();
  });

  test("S107 the engine gets an empty environment and a private directory", () => {
    const seen = join(dir, "env.txt");
    const opa = counted("env", `/usr/bin/env > "${seen}"; pwd >> "${seen}"\nexec "${real}" "$@"`);
    process.env["COLOPHON_TEST_MARK"] = "must-not-pass";
    const r = withOpa(opa.bin, () => replay([allowed(0)]));
    delete process.env["COLOPHON_TEST_MARK"];
    expect(r.counts).toEqual(counts(1));
    const env = readFileSync(seen, "utf8");
    expect(env).not.toMatch(/COLOPHON|^HOME=|^USER=/m);
    expect(env).toContain("colophon-replay-");
  });

  test("S107 an undefined, malformed, slow or missing answer is an error", () => {
    const empty = join(dir, "empty.rego");
    writeFileSync(empty, "package colophon.gate\n");
    expect(under(policyFile(empty)).lines.join("\n")).toContain("undefined result");
    writeFileSync(empty, `package colophon.gate\ndecision := {"effect": "maybe"}\n`);
    expect(under(policyFile(empty)).lines.join("\n")).toContain("malformed verdict");
    const v = `if [ "$1" = version ]; then echo "Version: 1.0.0"; exit 0; fi\n`;
    const slow = counted("slow", `${v}exec /bin/sleep 20`);
    const rows = [allowed(0), allowed(1), allowed(2)];
    const t = Date.now();
    const r = withOpa(slow.bin, () => replay(rows, { limits: { callMs: 400, totalMs: 600 } }));
    expect(Date.now() - t).toBeLessThan(5_000);
    expect(r.counts).toEqual(counts(0, 0, 0, 0, 3));
    expect(r.lines.join("\n")).toContain("replay time limit reached");
    expect(withOpa("/nonexistent/opa", () => replay(rows)).counts).toEqual(counts(0, 0, 0, 0, 3));
  });

  test("S107 a missing OPA fails --replay and leaves plain verification alone", () => {
    const env = { COLOPHON_OPA_BIN: "/nonexistent/opa" };
    expect(verify(good, [], env).code).toBe(0);
    const r = verify(good, ["--replay"], env);
    expect(r.code).toBe(1);
    expect(r.out).toContain("opa not found");
    expect(r.out).toContain(`verified: ${good}`);
  });

  test("S107 the policy installed here, and COLOPHON_GATE_POLICY, are not consulted", () => {
    const other = join(dir, "other.rego");
    writeFileSync(other, "package colophon.gate\n");
    expect(verify(good, ["--replay"], { COLOPHON_GATE_POLICY: other }).code).toBe(0);
    // and a packet whose own policy differs from the installed one is judged by its own
    const [sha, file] = extra(`denies contains {"rule_id": "X-ALL", "reason": {"field": "x", "value": "x"}} if true`);
    const p = join(dir, "all.rego");
    writeFileSync(p, file.bytes);
    expect(replay([native(0, "fs.read", { path: "a", data_class: "internal" }, { policy: p })], { policies: new Map([[sha, file]]) }).counts).toEqual(counts(1));
  });
});

describe("S108 COL-12 is all or nothing", () => {
  const foreign = (i: number): DecisionDraft => ({ ...allowed(i), source: "agentcore-dogwood" });
  test("S108 one row that is not matched, in any trace, fails the packet, and the classes add up", () => {
    const r = replay([], { traces: [{ file: "a.jsonl", sealed: true, decisions: seal([allowed(0), refused(1)]) }, { file: "b.jsonl", sealed: true, decisions: seal([allowed(0), foreign(1), without(allowed(2), "query"), { ...allowed(3), effect: "escalate" }]) }] });
    expect(r.counts).toEqual(counts(3, 1, 1, 1));
    expect(Object.values(r.counts).reduce((a, b) => a + b, 0)).toBe(r.total);
    expect(r.traces.map((t) => t.total)).toEqual([2, 4]);
    expect(r.state).toBe("not-satisfied");
  });

  test("S108 a foreign row is never run, even when it carries a native row's digests and input", () => {
    const opa = counted("foreign");
    const rows = [foreign(0), foreign(1)];
    const r = withOpa(opa.bin, () => replay(rows));
    expect(r.counts).toEqual(counts(0, 0, 0, 2));
    expect(r.evaluations).toBe(0);
    expect(opa.launches()).toEqual([]);
  });

  test("S108 no decisions, an empty trace beside a good one, or a trace with no head is not-satisfied", () => {
    const ok = { file: "a.jsonl", sealed: true, decisions: seal([allowed(0)]) };
    expect(replay([], { traces: [ok] }).state).toBe("satisfied");
    for (const traces of [[], [{ ...ok, decisions: [] }], [ok, { file: "b.jsonl", sealed: true, decisions: [] }], [{ ...ok, sealed: false }]]) expect(replay([], { traces }).state).toBe("not-satisfied");
  });

  test("S108 a signed packet whose head commitment is gone passes custody and fails replay", () => {
    const stage = join(dir, "headless-stage");
    cpSync(good, stage, { recursive: true });
    for (const f of ["manifest.json", "manifest.sigstore.json", "trace/s.jsonl.head.json"]) rmSync(join(stage, f));
    const b = join(dir, "headless");
    createBundle(stage, b);
    sign(join(b, "manifest.json"), join(b, "manifest.sigstore.json"));
    expect(verify(b).code).toBe(0);
    const r = verify(b, ["--replay"]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("s.jsonl has no head commitment");
  });
});

describe("S109 the result is reported outside the bundle", () => {
  test("S109 COL-12 sits beside COL-08 and COL-09 with the manifest digest, the engine and the counts", () => {
    const out = join(dir, "report");
    const r = verifyBundle({ dir: good, pubkey: keys.pub, out, replay: true });
    expect(r.ok).toBe(true);
    const ar = JSON.parse(readFileSync(join(out, "verification-results.json"), "utf8"));
    expect(ar["assessment-results"].results[0].findings.map((f: { title: string }) => f.title.split(":")[0])).toEqual(["COL-08", "COL-09", "COL-12"]);
    const item = readdirSync(join(out, "evidence")).map((f) => JSON.parse(readFileSync(join(out, "evidence", f), "utf8"))).find((e) => e.kind === "verdict-replay");
    expect(item.payload).toMatchObject({ manifest_sha256: sha256Hex(readFileSync(join(good, "manifest.json"))), status: "ran", state: "satisfied", total: 2, counts: counts(2), evaluations: 2, opa_version: r.replay!.opa_version, traces: [{ file: "s.jsonl", sealed: true, total: 2, counts: counts(2) }] });
    expect(r.replay!.opa_version).toMatch(/^\d+\.\d+/);
  });

  test("S109 a report path inside the bundle is refused before anything is read or written, a symlink to it included", () => {
    const link = join(dir, "link-to-good");
    symlinkSync(good, link);
    const files = readdirSync(good, { recursive: true }).length;
    for (const out of [join(good, "vr"), good, join(link, "vr")]) for (const more of [[], ["--replay"]]) {
      const r = verify(good, ["--out", out, ...more]);
      expect(r.code).toBe(1);
      expect(r.err).toContain("refusing to write the report inside the bundle");
    }
    expect(readdirSync(good, { recursive: true }).length).toBe(files);
  });

  test("S109 a link to a path not yet created inside the bundle is refused too, for verify, view and through a second link", () => {
    const b = join(dir, "dangling");
    cpSync(good, b, { recursive: true });
    const files = readdirSync(b, { recursive: true }).length;
    const page = join(dir, "page.html");
    const hop = join(dir, "hop.html");
    const folder = join(dir, "vr-link");
    const loop = join(dir, "loop");
    symlinkSync(join(b, "new.html"), page);
    symlinkSync("page.html", hop);
    symlinkSync(join(b, "vr"), folder);
    symlinkSync(loop, loop);
    for (const out of [page, hop]) {
      const r = spawnSync("bun", [CLI, "view", b, "--pubkey", keys.pub, "--out", out], { encoding: "utf8" });
      expect({ out, code: r.status, refused: r.stderr.includes("refusing to write inside the bundle") }).toEqual({ out, code: 1, refused: true });
    }
    for (const out of [folder, join(folder, "deeper")]) expect(verify(b, ["--out", out]).err).toContain("refusing to write the report inside the bundle");
    expect(verify(b, ["--out", loop]).code).toBe(1);
    expect(readdirSync(b, { recursive: true }).length).toBe(files);
    // A dangling link that leads elsewhere is still a fine place to write.
    symlinkSync(join(dir, "elsewhere.html"), join(dir, "ok.html"));
    expect(outInsideBundle(b, join(dir, "ok.html"))).toBe(false);
  });

  test("S109 `..` after a link is followed the way a write follows it, in the path given and in a link's target", () => {
    const b = join(dir, "dotdot");
    cpSync(good, b, { recursive: true });
    const files = readdirSync(b, { recursive: true }).length;
    symlinkSync(join(b, "trace"), join(dir, "into"));
    symlinkSync("into/../new.html", join(dir, "sneaky.html"));
    for (const out of [join(dir, "sneaky.html"), `${dir}/into/../new.html`]) {
      const r = spawnSync("bun", [CLI, "view", b, "--pubkey", keys.pub, "--out", out], { encoding: "utf8" });
      expect({ out, code: r.status, refused: r.stderr.includes("refusing to write inside the bundle") }).toEqual({ out, code: 1, refused: true });
    }
    expect(verify(b, ["--out", `${dir}/into/../vr`]).code).toBe(1);
    expect(readdirSync(b, { recursive: true }).length).toBe(files);
  });

  test("S109 the catalog says what agreement does not establish", () => {
    const c = loadCatalog().controls.find((x) => x.id === "COL-12")!;
    expect([c.phase, c.check]).toEqual(["verify", "verdicts-replay"]);
    expect(c.intent).toContain("establishes no fact about whether an input was true, whether a verdict was enforced, or whether a call executed");
    expect(c.framework_refs.map((f) => f.ref)).toEqual(["AU-10", "CM-3", "policy_bundle_hash (evidence claim set, v0.1.4)"]);
  });
});
