/**
 * D62 / F21: actor fields and harness-reported outcomes (S111 to S117).
 * Each test name starts with its claim id so the probe can select it.
 * Needs opa and cosign on the path, as the hook tests do.
 */
import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { verifyBundle } from "../packages/bundle/verify.ts";
import { generateKeyPair, offlineSigningConfig, signBlobWithKey } from "../packages/bundle/sign.ts";
import { recordSignaturePath } from "../packages/gate/server.ts";
import { isPostToolEvent, outcomePathFor, recordOutcome, runHook, sealSession, tracePathFor } from "../packages/hook/index.ts";
import { canonicalSha256 } from "../packages/schema/canonical.ts";
import { buildRecord, loadDeclaration } from "../packages/schema/record.ts";
import { redactValue } from "../packages/normalize/decision.ts";
import { sealOutcome } from "../packages/normalize/outcome.ts";
import { ESCALATION_OUTCOME, HARNESS_REPORTED, buildNarrative } from "../packages/report/narrative.ts";
import { readOutcomes, verifyOutcomeSnapshot } from "../packages/trace/outcome.ts";
import { readTrace } from "../packages/trace/trace.ts";

const ROOT = resolve(import.meta.dir, "..");
const CLI = join(ROOT, "packages/cli/main.ts");
const FIX = join(ROOT, "packages/fixtures");
const dir = mkdtempSync(join(tmpdir(), "colophon-outcome-"));

function signedRecord(): { recordPath: string; pub: string; key: string } {
  const keys = generateKeyPair(join(dir, "keys"), "test");
  const record = buildRecord(loadDeclaration(join(FIX, "declarations", "claude-coder.yaml")));
  const recordPath = join(dir, "claude-coder.record.json");
  writeFileSync(recordPath, JSON.stringify(record, null, 2) + "\n");
  signBlobWithKey({ blob: recordPath, key: keys.key, password: "test", out: recordSignaturePath(recordPath), signingConfig: offlineSigningConfig(join(dir, "keys")) });
  return { recordPath, pub: keys.pub, key: keys.key };
}

const material = signedRecord();
const signer = { mode: "key" as const, key: material.key, pub: material.pub, password: "test", signingConfig: offlineSigningConfig(join(dir, "keys")) };

function pre(session: string, tool: string, input: Record<string, unknown>, extra: Record<string, unknown> = {}): string {
  return JSON.stringify({ session_id: session, cwd: "/work/acme-web", hook_event_name: "PreToolUse", tool_name: tool, tool_input: input, ...extra });
}
function post(session: string, tool: string, id: string, extra: Record<string, unknown> = {}, failure = false): string {
  return JSON.stringify({ session_id: session, cwd: "/work/acme-web", hook_event_name: failure ? "PostToolUseFailure" : "PostToolUse", tool_name: tool, tool_use_id: id, tool_input: {}, ...extra });
}
function hook(session: string, raw: string) {
  return runHook(raw, { recordPath: material.recordPath, pubkeyPath: material.pub, traceDir: join(dir, session) });
}
function report(session: string, raw: string) {
  return recordOutcome(raw, { traceDir: join(dir, session) });
}
const token = ["gh", "p_", "Q", "a".repeat(20)].join("");

describe("S111 allow correlates and keeps the actor the harness supplied", () => {
  test("S111 matched_allow preserves agent_id and parent_agent_id and does not invent them from session_id", () => {
    const session = "s111";
    const decided = hook(session, pre(session, "Read", { file_path: "/work/acme-web/src/a.ts" }, { tool_use_id: "tu-allow", agent_id: "agent-child", parent_agent_id: "agent-parent" }));
    expect(decided.output.hookSpecificOutput.permissionDecision).toBe("allow");
    const d = readTrace(tracePathFor(join(dir, session), session))[0]!;
    expect(d.agent_id).toBe("agent-child");
    expect(d.parent_agent_id).toBe("agent-parent");
    expect(d.tool_use_id).toBe("tu-allow");
    expect(d.principal).toBeUndefined();
    expect(d.agent_id).not.toBe(session);
    expect(d.reasons.some((r) => r.field === "claude.tool_use_id" && r.value === "tu-allow")).toBe(true);
    const r = report(session, post(session, "Read", "tu-allow", { agent_id: "agent-child", parent_agent_id: "agent-parent", tool_response: { ok: true } }));
    expect(r.outcome?.correlation_status).toBe("matched_allow");
    expect(r.outcome?.status).toBe("reported_ok");
    expect(r.outcome?.decision_sha256).toBe(d.this_sha256);
    expect(r.outcome?.agent_id).toBe("agent-child");
    expect(r.outcome?.parent_agent_id).toBe("agent-parent");
    expect(r.outcome?.session_id).toBe(session);
    expect(r.outcome?.agent_id).not.toBe(session);
  });
});

describe("S112 a failure after an allow is reported_error", () => {
  test("S112 PostToolUseFailure is reported_error and still matched_allow", () => {
    const session = "s112";
    hook(session, pre(session, "Read", { file_path: "/work/acme-web/src/a.ts" }, { tool_use_id: "tu-fail" }));
    const r = report(session, post(session, "Read", "tu-fail", { error: "boom" }, true));
    expect(r.outcome?.event).toBe("post_tool_use_failure");
    expect(r.outcome?.status).toBe("reported_error");
    expect(r.outcome?.correlation_status).toBe("matched_allow");
    expect(readFileSync(outcomePathFor(join(dir, session), session), "utf8")).not.toContain("boom");
  });
});

describe("S113 escalate is not approval", () => {
  test("S113 matched_escalate is the harness's report, not proof a human saw or approved anything", () => {
    const session = "s113";
    const decided = hook(session, pre(session, "Bash", { command: "ls" }, { tool_use_id: "tu-ask" }));
    expect(decided.output.hookSpecificOutput.permissionDecision).toBe("ask");
    const r = report(session, post(session, "Bash", "tu-ask", { tool_response: { exit: 0 } }));
    expect(r.outcome?.correlation_status).toBe("matched_escalate");
    const md = buildNarrative({ source: "colophon-hook", sessionId: session, record: null, task: "ask", decisions: readTrace(tracePathFor(join(dir, session), session)), results: [], traceOk: true, verifyCommand: "-", outcomes: readOutcomes(outcomePathFor(join(dir, session), session)) });
    expect(md).toContain(ESCALATION_OUTCOME);
    expect(md).toContain(HARNESS_REPORTED);
    expect(md).toContain("not proof that a human saw or approved anything");
    expect(md).not.toMatch(/human was asked/);
  });
});

describe("S114 a run after a deny is an anomaly", () => {
  test("S114 PostToolUse after a deny is bypass_after_deny", () => {
    const session = "s114";
    const decided = hook(session, pre(session, "Write", { file_path: "/etc/passwd" }, { tool_use_id: "tu-deny" }));
    expect(decided.verdict.effect).toBe("deny");
    const r = report(session, post(session, "Write", "tu-deny", { tool_response: { wrote: false } }));
    expect(r.outcome?.correlation_status).toBe("bypass_after_deny");
    expect(r.outcome?.decision_sha256).toBe(readTrace(tracePathFor(join(dir, session), session))[0]!.this_sha256);
  });
});

describe("S115 an unmediated report is named, and a post event is not a deny", () => {
  test("S115 PostToolUse with no PreToolUse is orphaned_unmediated and cites no Decision", () => {
    const session = "s115";
    const r = report(session, post(session, "Read", "tu-orphan", { tool_response: { ok: true } }));
    expect(r.outcome?.correlation_status).toBe("orphaned_unmediated");
    expect(r.outcome?.decision_sha256).toBeUndefined();
    expect(existsSync(tracePathFor(join(dir, session), session))).toBe(false);
  });

  test("S115 colophon hook on a PostToolUse event prints {} and appends no Decision", () => {
    const session = "s115b";
    const traceDir = join(dir, session);
    const event = post(session, "Read", "tu-post", { tool_response: { ok: true } });
    expect(isPostToolEvent(event)).toBe(true);
    const ran = spawnSync(process.execPath, [CLI, "hook", "--record", material.recordPath, "--pubkey", material.pub, "--trace-dir", traceDir], { input: event, encoding: "utf8" });
    expect(ran.status).toBe(0);
    expect(ran.stdout.trim()).toBe("{}");
    expect(existsSync(tracePathFor(traceDir, session))).toBe(false);
    expect(readOutcomes(outcomePathFor(traceDir, session))[0]?.correlation_status).toBe("orphaned_unmediated");
    const bad = spawnSync(process.execPath, [CLI, "hook", "outcome", "--trace-dir", traceDir, "--nope", "x"], { input: event, encoding: "utf8" });
    expect(bad.status).toBe(1);
    expect(bad.stderr).toContain("unknown flag");
  });
});

describe("S116 credentials are redacted before they are hashed or stored", () => {
  test("S116 tool output is redacted before hashing and the raw value is not stored", () => {
    const session = "s116";
    hook(session, pre(session, "Read", { file_path: "/work/acme-web/src/a.ts" }, { tool_use_id: "tu-secret" }));
    const body = { stdout: `use ${token}` };
    const r = report(session, post(session, "Read", "tu-secret", { tool_response: body }));
    expect(r.outcome?.output_sha256).toBe(canonicalSha256(redactValue(body)));
    expect(r.outcome?.output_sha256).not.toBe(canonicalSha256(body));
    const file = readFileSync(outcomePathFor(join(dir, session), session), "utf8");
    expect(file).not.toContain(token);
  });

  test("S116 a credential-shaped agent_id is redacted on the Decision, and COL-10 refuses one that survived", () => {
    const session = "s116b";
    hook(session, pre(session, "Read", { file_path: "/work/acme-web/src/a.ts" }, { tool_use_id: "tu-actor", agent_id: token }));
    const trace = tracePathFor(join(dir, session), session);
    const d = readTrace(trace)[0]!;
    expect(d.agent_id).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(JSON.stringify(d)).not.toContain(token);
    const raw = readFileSync(trace, "utf8").replace(d.agent_id!, token);
    writeFileSync(trace, raw);
    expect(() => sealSession({ sessionId: session, traceDir: join(dir, session), recordPath: material.recordPath, pubkeyPath: material.pub, outRoot: join(dir, "leak"), signer })).toThrow(/COL-10 not-satisfied/);
  }, 60_000);
});

describe("S117 verify the outcome chain, and do not replay it", () => {
  test("S117 a lying back-reference fails; an honest anomaly does not", () => {
    const session = "s117-lie";
    const traceDir = join(dir, session);
    hook(session, pre(session, "Write", { file_path: "/etc/passwd" }, { tool_use_id: "tu-lie" }));
    report(session, post(session, "Write", "tu-lie", { tool_response: { wrote: false } }));
    const decisions = readTrace(tracePathFor(traceDir, session));
    const honest = readOutcomes(outcomePathFor(traceDir, session));
    const ok = verifyOutcomeSnapshot({ trace: honest.map((o) => JSON.stringify(o)).join("\n") + "\n", head: readFileSync(outcomePathFor(traceDir, session) + ".head.json", "utf8") }, decisions);
    expect(ok.ok).toBe(true);
    if (ok.ok) expect(ok.anomalies.some((a) => a.includes("bypass_after_deny"))).toBe(true);
    const lie = sealOutcome({ ...honest[0]!, correlation_status: "matched_allow" }, null);
    const bad = verifyOutcomeSnapshot({ trace: JSON.stringify(lie) + "\n", head: null }, decisions);
    expect(bad.ok).toBe(false);
    if (!bad.ok) expect(bad.reason).toContain("does not agree");
  });

  test("S117 bundle verify reports anomalies, checks the chain, and --replay counts only Decisions", () => {
    const session = "s117";
    const traceDir = join(dir, session);
    hook(session, pre(session, "Read", { file_path: "/work/acme-web/src/a.ts" }, { tool_use_id: "tu-ok", agent_id: "agent-a", parent_agent_id: "agent-b" }));
    hook(session, pre(session, "Write", { file_path: "/etc/passwd" }, { tool_use_id: "tu-no" }));
    report(session, post(session, "Read", "tu-ok", { tool_response: { ok: true }, agent_id: "agent-a" }));
    report(session, post(session, "Write", "tu-no", { tool_response: { wrote: true } }));
    report(session, post(session, "Bash", "tu-missing", { tool_response: { ran: true } }));
    const p = sealSession({ sessionId: session, traceDir, recordPath: material.recordPath, pubkeyPath: material.pub, outRoot: join(dir, "out"), name: session, signer });
    const v = verifyBundle({ dir: p.bundleDir, pubkey: material.pub, replay: true });
    expect(v.ok).toBe(true);
    expect(v.lines.some((l) => l.startsWith("outcome:") && l.includes("harness-reported outcomes") && l.includes("chain intact"))).toBe(true);
    expect(v.lines.some((l) => l.includes("outcome anomaly:") && l.includes("bypass_after_deny"))).toBe(true);
    expect(v.lines.some((l) => l.includes("outcome anomaly:") && l.includes("orphaned_unmediated"))).toBe(true);
    expect(v.replay?.total).toBe(2);
    const counts = v.replay!.counts;
    expect(counts.matched + counts.diverged + counts.unavailable + counts.foreign + counts.error).toBe(2);
    expect(v.replay?.state).toBe("satisfied");
    const narrative = readFileSync(join(p.bundleDir, "report", "narrative.md"), "utf8");
    expect(narrative).toContain(HARNESS_REPORTED);
    expect(narrative).toContain("bypass_after_deny");
    expect(narrative).toContain("orphaned_unmediated");
    expect(narrative).toContain("agent_id=agent-a");
  }, 60_000);

  test("S117 a packet with no outcomes file prints no outcome line, and a broken outcome chain is not signed", () => {
    const none = "s117-none";
    const noneDir = join(dir, none);
    hook(none, pre(none, "Read", { file_path: "/work/acme-web/src/a.ts" }, { tool_use_id: "tu-only" }));
    const p = sealSession({ sessionId: none, traceDir: noneDir, recordPath: material.recordPath, pubkeyPath: material.pub, outRoot: join(dir, "out"), name: none, signer });
    const v = verifyBundle({ dir: p.bundleDir, pubkey: material.pub });
    expect(v.ok).toBe(true);
    expect(v.lines.some((l) => l.startsWith("outcome"))).toBe(false);
    expect(existsSync(join(p.bundleDir, "outcomes"))).toBe(false);
    const broken = "s117-broken";
    const brokenDir = join(dir, broken);
    hook(broken, pre(broken, "Read", { file_path: "/work/acme-web/src/a.ts" }, { tool_use_id: "tu-break" }));
    report(broken, post(broken, "Read", "tu-break", { tool_response: { ok: true } }));
    const file = outcomePathFor(brokenDir, broken);
    writeFileSync(file, readFileSync(file, "utf8").replace('"prev_sha256":null', '"prev_sha256":"' + "ab".repeat(32) + '"'));
    expect(() => sealSession({ sessionId: broken, traceDir: brokenDir, recordPath: material.recordPath, pubkeyPath: material.pub, outRoot: join(dir, "out-bad"), signer })).toThrow(/outcomes/);
  }, 60_000);
});
