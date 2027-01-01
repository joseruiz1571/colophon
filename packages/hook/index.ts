/**
 * Colophon as a Claude Code PreToolUse hook: the reference verdict path
 * (gate.rego through OPA) over a second transport. One process per tool call:
 * read the event on stdin, bind the Record (hash, signature, lint), decide,
 * append one chained Decision to <trace-dir>/<session_id>.jsonl, print the
 * hook JSON. A PostToolUse or PostToolUseFailure event does not decide
 * anything: the tool already ran. It appends a harness-reported outcome to
 * <trace-dir>/<session_id>.outcomes.jsonl (D62) and prints `{}`. `seal` turns
 * the trace, and that file when it exists, into a packet at session end.
 *
 * The hook never rewrites tool input (no updatedInput): custody, not editing.
 * Fail closed: a malformed event, an unverifiable Record, or an OPA failure
 * is a deny, appended to the trace whenever a session id is known.
 *
 * Contract (Claude Code hooks reference, read 2026-09-16): stdin JSON carries
 * session_id, cwd, hook_event_name, tool_name, tool_input; stdout JSON is
 * {hookSpecificOutput: {hookEventName, permissionDecision: allow|deny|ask,
 * permissionDecisionReason}} with exit 0; the deny reason is shown to Claude.
 */
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { basename, isAbsolute, join, relative, resolve } from "node:path";
import { buildPacket, type PacketOutput, type Signer } from "../cli/packet.ts";
import { decideBound, failClosedDeny, selfTest, type Verdict } from "../gate/eval.ts";
import { canonicalPath } from "../gate/paths.ts";
import { replayFields } from "../gate/projection.ts";
import { bindRecord, recordSignaturePath, type KeylessIdentity } from "../gate/server.ts";
import { argsSha256, actorFrom, bindingReasons, redactArgs, type Effect, type Reason } from "../normalize/decision.ts";
import { outputSha256, reportedStatus, type Outcome } from "../normalize/outcome.ts";
import { canonicalSha256 } from "../schema/canonical.ts";
import type { ColophonRecord, Declaration } from "../schema/record.ts";
import { parseTrace, readTracePair, TraceWriter, withTraceLock } from "../trace/trace.ts";
import { OutcomeWriter, parseOutcomes, readOutcomePair, verifyOutcomeSnapshot } from "../trace/outcome.ts";


export const SOURCE = "colophon-hook";

export type HookEvent = {
  session_id?: string;
  cwd?: string;
  hook_event_name?: string;
  tool_name?: string;
  tool_input?: Record<string, unknown>;
  tool_use_id?: string;
  agent_id?: string;
  parent_agent_id?: string;
  principal?: string;
  grant_ref?: string;
  permission_mode?: string;
};

export type PermissionDecision = "allow" | "deny" | "ask";

export type HookOutput = {
  hookSpecificOutput: { hookEventName: "PreToolUse"; permissionDecision: PermissionDecision; permissionDecisionReason: string };
};

/**
 * Claude Code tool name \u2192 declared tool name. A naming contract like
 * pep.tool_name_prefix (D29): it maps names, it never decides. Unknown names
 * are lower-cased into the Declaration's grammar and left to the gate, which
 * refuses anything not declared.
 */
export const TOOL_MAP: Record<string, string> = {
  Read: "fs.read",
  Glob: "fs.read",
  Grep: "fs.read",
  Write: "fs.write",
  Edit: "fs.write",
  MultiEdit: "fs.write",
  NotebookEdit: "fs.write",
  Bash: "shell.exec",
  WebFetch: "net.fetch",
  WebSearch: "net.search",
};

function segment(s: string): string {
  const t = s.toLowerCase().replace(/[^a-z0-9_]/g, "_").replace(/^[^a-z]+/, "");
  return t.length > 0 ? t : "unnamed";
}

export function declaredToolName(claudeTool: string): string {
  const mapped = TOOL_MAP[claudeTool];
  if (mapped) return mapped;
  if (claudeTool.startsWith("mcp__")) return claudeTool.split("__").filter((p) => p.length > 0).map(segment).join(".");
  return segment(claudeTool);
}

/**
 * A path inside `cwd` becomes cwd-relative (`src/index.ts`) so a Declaration's
 * sandbox can be written once and signed for any machine; a path outside stays
 * absolute, which no relative write_paths prefix admits. Resolved first, so
 * `src/../../etc` lands outside, and symlinks are followed (dangling ones too),
 * so a link inside the sandbox that points outside lands outside (S61).
 */
export function portablePath(cwd: string | undefined, p: string): string {
  if (!cwd) return p;
  return canonicalPath(cwd, p);
}

export type MappedCall = { name: string; arguments: Record<string, unknown>; context: Reason[] };

function str(v: unknown): string | undefined {
  return typeof v === "string" && v.length > 0 ? v : undefined;
}

const FS_TOOLS = new Set(["Read", "Glob", "Grep", "Write", "Edit", "MultiEdit", "NotebookEdit"]);

/** Project the Claude Code call onto the arguments the gate's rules read; keep full-input fidelity as a hash in context. */
export function mapCall(e: HookEvent, defaults: Declaration["defaults"]): MappedCall {
  const tool = e.tool_name ?? "unknown";
  const input = e.tool_input && typeof e.tool_input === "object" && !Array.isArray(e.tool_input) ? e.tool_input : {};
  const name = declaredToolName(tool);
  let args: Record<string, unknown>;
  if (FS_TOOLS.has(tool)) {
    const raw = str(input["file_path"]) ?? str(input["notebook_path"]) ?? str(input["path"]) ?? e.cwd ?? ".";
    args = { path: portablePath(e.cwd, raw) };
    if (str(input["pattern"])) args["pattern"] = input["pattern"];
  } else if (tool === "Bash") args = { command: input["command"] ?? "" };
  else if (tool === "WebFetch") args = { url: input["url"] ?? "" };
  else if (tool === "WebSearch") args = { query: input["query"] ?? "" };
  else args = { ...input };

  const context: Reason[] = [
    { field: "claude.tool_name", value: tool, role: "context" },
    { field: "claude.tool_input_sha256", value: canonicalSha256(input), role: "context" },
  ];
  if (e.cwd) context.push({ field: "claude.cwd", value: e.cwd, role: "context" });
  if (e.tool_use_id) context.push({ field: "claude.tool_use_id", value: e.tool_use_id, role: "context" });
  if (args["data_class"] === undefined && defaults?.data_class) {
    // The operator's blanket label, not the agent's: recorded as such (D4, D32).
    args["data_class"] = defaults.data_class;
    context.push({ field: "defaults.data_class", value: defaults.data_class, role: "context" });
  }
  return { name, arguments: args, context };
}

const PERMISSION: Record<Effect, PermissionDecision> = { allow: "allow", deny: "deny", escalate: "ask" };

/** `[RULE-ID] field: value; \u2026` so the existing claude-hook adapter can replay a hook log and recover the same rule id. */
export function reasonText(v: Verdict): string {
  const [first, ...rest] = v.rule_ids;
  const bounds = bindingReasons(v).map((r) => `${r.field}: ${JSON.stringify(r.value)}`).join("; ");
  return `[${first ?? "COL-GATE-DEFAULT-DENY"}] ${bounds}${rest.length ? ` (also ${rest.join(", ")})` : ""}`;
}

export function toOutput(v: Verdict): HookOutput {
  return { hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: PERMISSION[v.effect], permissionDecisionReason: reasonText(v) } };
}

export function safeSessionId(id: string): string {
  return id.replace(/[^A-Za-z0-9._-]/g, "_");
}

export function tracePathFor(traceDir: string, sessionId: string): string {
  return join(traceDir, `${safeSessionId(sessionId)}.jsonl`);
}

/** Harness-reported outcomes for one session. Not a Decision trace. Absent until the first PostToolUse event. */
export function outcomePathFor(traceDir: string, sessionId: string): string {
  return join(traceDir, `${safeSessionId(sessionId)}.outcomes.jsonl`);
}

const POST_EVENTS = new Set(["PostToolUse", "PostToolUseFailure"]);

/** True when stdin is a post-tool event. Those must not become a PreToolUse deny. */
export function isPostToolEvent(raw: string): boolean {
  try {
    const v = JSON.parse(raw) as { hook_event_name?: unknown };
    return typeof v?.hook_event_name === "string" && POST_EVENTS.has(v.hook_event_name);
  } catch {
    return false;
  }
}

export function selftestPathFor(traceDir: string, sessionId: string): string {
  return join(traceDir, `${safeSessionId(sessionId)}.selftest.json`);
}

/**
 * `keyless` names the certificate identity and issuer the Record's keyless
 * signature must carry (CI, S80). Without it, and without `pubkeyPath`,
 * `bindRecord` falls back to the COLOPHON_CERT_IDENTITY_REGEXP and
 * COLOPHON_OIDC_ISSUER environment, as before.
 *
 * `failWith`: a caller that routes the event (the plugin) and could not find a
 * Record for it hands its error here, so it becomes the same fail-closed deny,
 * appended to the trace, as any other failure in front of the gate.
 */
export type HookRunOptions = { recordPath: string; pubkeyPath?: string; keyless?: KeylessIdentity; traceDir: string; policyPath?: string; now?: () => Date; /** A problem found before the call (an unusable command line): the call is denied with it. */ startupProblem?: string; failWith?: string };

export type HookRunResult = { output: HookOutput; verdict: Verdict; sessionId: string | null; tracePath: string | null; tool: string };

/** One PreToolUse event \u2192 one decision. Never throws; every failure is a deny. */
export function runHook(raw: string, o: HookRunOptions): HookRunResult {
  const now = o.now ?? (() => new Date());
  let event: HookEvent | null = null;
  try {
    const parsed: unknown = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) event = parsed as HookEvent;
  } catch {
    event = null;
  }
  const sessionId = str(event?.session_id) ?? null;
  const tool = str(event?.tool_name) ?? "unknown";
  const tracePath = sessionId && o.traceDir ? tracePathFor(o.traceDir, sessionId) : null;

  try {
    if (!event || event.hook_event_name !== "PreToolUse" || !sessionId || !str(event.tool_name)) {
      throw new Error("malformed PreToolUse event: need hook_event_name=PreToolUse, session_id, tool_name");
    }
    if (o.failWith) throw new Error(o.failWith);
    if (o.startupProblem) throw new Error(`hook misconfigured: ${o.startupProblem}`);
    const record: ColophonRecord = o.keyless ? bindRecord(o.recordPath, o.pubkeyPath, o.keyless) : bindRecord(o.recordPath, o.pubkeyPath);
    mkdirSync(o.traceDir, { recursive: true });
    const trace = new TraceWriter(tracePath!);
    if (trace.length === 0) {
      // First call of the session: prove fail-closed on this machine, now (COL-02 evidence).
      const st = selfTest(record);
      if (!st.ok) throw new Error(`fail-closed self-test failed: ${JSON.stringify(st)}`);
      writeFileSync(selftestPathFor(o.traceDir, sessionId), JSON.stringify({ record_sha256: record.canonical_sha256, ...st }, null, 2) + "\n");
    }
    const call = mapCall(event, record.declaration.defaults);
    // One instant, taken before OPA runs: the policy judges the review date at it and the Decision records it (S100).
    const context = { session_id: sessionId, call_index: trace.length, as_of: now().toISOString() };
    const asked = { name: call.name, arguments: call.arguments };
    const { verdict, policy_sha256: policyHash, evaluated } = decideBound(record, asked, context, o.policyPath, true);
    trace.append({
      source: SOURCE,
      effect: verdict.effect,
      rule_ids: verdict.rule_ids,
      reasons: [...verdict.reasons, ...call.context],
      tool: call.name,
      args_sha256: argsSha256(call.arguments),
      args_redacted: redactArgs(call.arguments),
      session_id: sessionId,
      call_index: context.call_index,
      record_sha256: record.canonical_sha256,
      ...(policyHash ? { policy_sha256: policyHash } : {}),
      ...(evaluated ? replayFields(asked, context) : {}),
      ...actorFrom(event),
      ts: now().toISOString(),
    });
    return { output: toOutput(verdict), verdict, sessionId, tracePath, tool: call.name };
  } catch (e) {
    const verdict = failClosedDeny((e as Error).message ?? String(e));
    const name = declaredToolName(tool);
    if (sessionId && tracePath) {
      try {
        mkdirSync(o.traceDir, { recursive: true });
        const trace = new TraceWriter(tracePath);
        const input = event?.tool_input ?? {};
        trace.append({
          source: SOURCE,
          effect: verdict.effect,
          rule_ids: verdict.rule_ids,
          reasons: [...verdict.reasons, { field: "claude.tool_name", value: tool, role: "context" }],
          tool: name,
          args_sha256: argsSha256(input),
          args_redacted: redactArgs(input),
          session_id: sessionId,
          call_index: trace.length,
          ...(event ? actorFrom(event) : {}),
          ts: now().toISOString(),
        });
      } catch {
        // The trace itself is unusable; the deny still goes out.
      }
    }
    return { output: toOutput(verdict), verdict, sessionId, tracePath, tool: name };
  }
}

export type SealOptions = { sessionId: string; traceDir: string; recordPath: string; pubkeyPath?: string; keyless?: KeylessIdentity; outRoot: string; signer: Signer; name?: string };

export type RecordedOutcome = { outcome: Outcome | null; note: string };

function reportedBody(body: Record<string, unknown>): unknown {
  if ("tool_response" in body && body["tool_response"] !== undefined) return body["tool_response"];
  if ("error" in body && body["error"] !== undefined) return body["error"];
  return null;
}

/**
 * One PostToolUse or PostToolUseFailure event \u2192 one harness-reported outcome.
 * Never a Decision, and never a deny: the tool already ran. A missing session,
 * a missing trace directory, or a chain that will not verify records nothing
 * and says so. session_id is stored as session_id only.
 */
export function recordOutcome(raw: string, o: { traceDir: string; now?: () => Date }): RecordedOutcome {
  const now = o.now ?? (() => new Date());
  let body: Record<string, unknown> | null = null;
  try {
    const parsed: unknown = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) body = parsed as Record<string, unknown>;
  } catch {
    body = null;
  }
  const eventName = typeof body?.["hook_event_name"] === "string" ? body["hook_event_name"] : undefined;
  if (!body || eventName === undefined || !POST_EVENTS.has(eventName)) return { outcome: null, note: "not a PostToolUse or PostToolUseFailure event; nothing recorded" };
  const sessionId = str(body["session_id"]) ?? null;
  if (!sessionId) return { outcome: null, note: "no session id; harness-reported outcome not recorded" };
  if (!o.traceDir) return { outcome: null, note: "no trace directory; harness-reported outcome not recorded" };
  const toolName = str(body["tool_name"]) ?? "unknown";
  try {
    mkdirSync(o.traceDir, { recursive: true });
    const writer = new OutcomeWriter(outcomePathFor(o.traceDir, sessionId), tracePathFor(o.traceDir, sessionId));
    const outcome = writer.append({
      event: eventName === "PostToolUseFailure" ? "post_tool_use_failure" : "post_tool_use",
      tool: declaredToolName(toolName),
      ...actorFrom(body),
      status: reportedStatus(eventName, { error: body["error"], tool_response: "tool_response" in body ? body["tool_response"] : undefined }),
      output_sha256: outputSha256(reportedBody(body)),
      session_id: sessionId,
      ts: now().toISOString(),
    });
    return { outcome, note: `${outcome.correlation_status} ${outcome.tool} ${outcome.status}` };
  } catch (e) {
    return { outcome: null, note: `harness-reported outcome not recorded: ${(e as Error).message}` };
  }
}

/** Session end: the hook's trace \u2192 assessed, signed, verified packet. Throws on any failure; prints nothing. */
export function sealSession(o: SealOptions): PacketOutput {
  const tracePath = tracePathFor(o.traceDir, o.sessionId);
  if (!existsSync(tracePath)) throw new Error(`no trace for session ${o.sessionId} under ${o.traceDir} (${basename(tracePath)} missing)`);
  const record = o.keyless ? bindRecord(o.recordPath, o.pubkeyPath, o.keyless) : bindRecord(o.recordPath, o.pubkeyPath);
  // One snapshot for the counts below and for the packet: a call or a report that lands while this runs is in neither.
  const outcomesFile = outcomePathFor(o.traceDir, o.sessionId);
  const held = withTraceLock(tracePath, () => {
    const trace = readTracePair(tracePath);
    const outcomes = existsSync(outcomesFile) ? withTraceLock(outcomesFile, () => readOutcomePair(outcomesFile)) : null;
    return { trace, outcomes };
  });
  const decisions = parseTrace(held.trace.trace);
  if (held.outcomes) {
    const check = verifyOutcomeSnapshot(held.outcomes, decisions);
    if (!check.ok) throw new Error(`refusing to seal session ${o.sessionId}: outcomes ${check.reason}`);
  }
  const counts = { allow: 0, deny: 0, escalate: 0 };
  for (const d of decisions) counts[d.effect]++;
  const reported = held.outcomes ? parseOutcomes(held.outcomes.trace).length : 0;
  const task = [
    `Claude Code session ${o.sessionId}: ${decisions.length} PreToolUse decisions by the Colophon hook (the PEP) against Record ${record.declaration.name}`,
    `(${counts.allow} allowed, ${counts.deny} refused, ${counts.escalate} escalated as ask).`,
    "Verdicts came from gate.rego through OPA on every call; the hook rewrote no tool input. For an ask, the hook recorded an escalation; the packet does not show that the human saw the question or what the human chose.",
    reported > 0 ? `${reported} harness-reported outcome${reported === 1 ? "" : "s"} in a separate chain: the harness's own report, not an independent witness.` : "",
  ].filter((s) => s.length > 0).join(" ");
  const selftest = selftestPathFor(o.traceDir, o.sessionId);
  return buildPacket({
    name: o.name ?? safeSessionId(o.sessionId),
    source: SOURCE,
    sessionId: o.sessionId,
    task,
    outRoot: o.outRoot,
    tracePath,
    snapshot: held.trace,
    ...(held.outcomes ? { outcomes: { fileName: `${safeSessionId(o.sessionId)}.outcomes.jsonl`, ...held.outcomes } } : {}),
    record: { path: o.recordPath, sigPath: recordSignaturePath(o.recordPath), record },
    selftestPath: existsSync(selftest) ? selftest : undefined,
    signer: o.signer,
  });
}

/** POSIX single-quoting, only where a word needs it, so plain paths print exactly as before (S47). */
export function shellWord(w: string): string {
  return /^[A-Za-z0-9_@%+=:,./-]+$/.test(w) ? w : `'${w.replace(/'/g, `'\\''`)}'`;
}

/**
 * The `.claude/settings.json` fragment a human pastes. Machine paths are
 * absolute on purpose: this is config, not a packet. Give `pubkeyPath` for a
 * key-signed Record, or `keyless` for one signed keyless in CI (S80); the
 * identity is written into the command, so the hook does not depend on what
 * environment Claude Code passes it. `bun` pins the runtime by absolute path
 * where another tool may put a different Bun first on PATH (CI).
 */
export function settingsSnippet(o: { cli: string; recordPath: string; pubkeyPath?: string; keyless?: KeylessIdentity; traceDir: string; bun?: string }): Record<string, unknown> {
  const material = o.keyless ? ["--certificate-identity-regexp", o.keyless.certIdentityRegexp, "--oidc-issuer", o.keyless.oidcIssuer] : o.pubkeyPath ? ["--pubkey", resolve(o.pubkeyPath)] : [];
  if (material.length === 0) throw new Error("hook settings needs --pubkey or a keyless identity (--certificate-identity-regexp and --oidc-issuer)");
  const command = [o.bun ?? "bun", resolve(o.cli), "hook", "--record", resolve(o.recordPath), ...material, "--trace-dir", resolve(o.traceDir)].map(shellWord).join(" ");
  const hook = { type: "command", command, timeout: 30 };
  // Post-tool events use the same command. `hook` reads hook_event_name and does not decide them (D62).
  return {
    hooks: {
      PreToolUse: [{ matcher: "", hooks: [hook] }],
      PostToolUse: [{ matcher: "", hooks: [{ ...hook }] }],
      PostToolUseFailure: [{ matcher: "", hooks: [{ ...hook }] }],
    },
  };
}
