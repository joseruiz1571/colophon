/**
 * Verdict replay (COL-12, D60): run the policy text staged in the packet over
 * the inputs its Decisions recorded, and compare. It runs only after every
 * custody check passed, on what those checks read, and it uses nothing
 * installed here but the OPA binary and the capabilities file.
 *
 * Every Decision lands in exactly one class. Only `matched` counts toward
 * COL-12. This file compares recorded values with recomputed ones; it names no
 * effect (S11).
 */
import type { ControlState } from "../catalog/checks.ts";
import { shapeOk, type Verdict } from "../gate/eval.ts";
import { GATE_QUERY, POLICY_OPERANDS, PROJECTION_VERSION } from "../gate/projection.ts";
import type { Decision, Reason } from "../normalize/decision.ts";
import { IsolatedOpa, type ReplayLimits } from "../policy/isolated.ts";
import { canonicalize } from "../schema/canonical.ts";
import type { ColophonRecord } from "../schema/record.ts";

export const ROW_CLASSES = ["matched", "diverged", "unavailable", "foreign", "error"] as const;
export type RowClass = (typeof ROW_CLASSES)[number];
export type RowCounts = Record<RowClass, number>;
type Row = { class: RowClass; reason?: string; detail?: string };

export type ReplayTrace = { file: string; sealed: boolean; decisions: Decision[] };
export type StagedPolicyFile = { path: string; sha256: string; bytes: Uint8Array };
export type ReplayInput = {
  custody: boolean;
  traces: ReplayTrace[];
  /** Verified bundled Records by canonical_sha256. */
  records: Map<string, ColophonRecord>;
  /** Files under policy/ by the SHA-256 of their bytes. */
  policies: Map<string, StagedPolicyFile>;
  limits?: ReplayLimits;
};
export type TraceReplay = { file: string; sealed: boolean; total: number; counts: RowCounts; reasons: Record<string, number> };
export type ReplayOutcome = {
  status: "blocked" | "ran";
  state: ControlState;
  rationale: string;
  lines: string[];
  total: number;
  counts: RowCounts;
  traces: TraceReplay[];
  /** Times the policy was run. */
  evaluations: number;
  /** This verifier's OPA; null when nothing was run. */
  opa_version: string | null;
  recorded_opa_versions: string[];
};

/** The reasons each Colophon PEP appends after the policy's own. Dropped before comparing, from the end only and only with role context. */
const PROFILES: Record<string, { transport: ReadonlySet<string>; canonicalizesPath: boolean }> = {
  "colophon-gate": { transport: new Set(["path.canonical"]), canonicalizesPath: true },
  "colophon-hook": { transport: new Set(["claude.tool_name", "claude.tool_input_sha256", "claude.cwd", "claude.tool_use_id", "defaults.data_class"]), canonicalizesPath: false },
};

const SHOWN_PER_TRACE = 5;
const noCounts = (): RowCounts => ({ matched: 0, diverged: 0, unavailable: 0, foreign: 0, error: 0 });

export type Binding = [rule_id: string | null, field: string | null, role: string | null];

/** What the policy said, in its order: rule and field stay paired by position and duplicates are kept. */
export function bindings(rule_ids: string[], reasons: Reason[]): Binding[] {
  return Array.from({ length: Math.max(rule_ids.length, reasons.length) }, (_, i) => {
    const r = reasons[i];
    return [rule_ids[i] ?? null, r ? r.field : null, r ? (r.role ?? "binding") : null];
  });
}

function policyReasons(reasons: Reason[], transport: ReadonlySet<string>): Reason[] {
  let end = reasons.length;
  while (end > 0 && reasons[end - 1]!.role === "context" && transport.has(reasons[end - 1]!.field)) end--;
  return reasons.slice(0, end);
}

/**
 * True when a lost argument could have moved the verdict: it is one projection
 * 1 names, or the staged text names it. A policy that walks every argument
 * without naming any is not caught by this.
 */
function bearsOnPolicy(pointer: string, policy: string): boolean {
  const key = /^\/call\/arguments\/([^/]+)/.exec(pointer)?.[1]?.replace(/~1/g, "/").replace(/~0/g, "~");
  if (key === undefined || POLICY_OPERANDS.has(key)) return true;
  return [`.${key}`, `"${key}"`, `\`${key}\``].some((s) => policy.includes(s));
}

/** A row whose own fields do not describe the input it says was evaluated has not been reproduced, whatever the policy answers. */
function disagreement(d: Decision, input: NonNullable<Decision["evaluated_input"]>, canonicalizesPath: boolean): string | null {
  if (input.call.name !== d.tool) return "tool";
  if (input.context.session_id !== d.session_id) return "session_id";
  if (input.context.call_index !== d.call_index) return "call_index";
  if (input.context.as_of !== d.as_of) return "as_of";
  const evaluated = { ...input.call.arguments };
  const recorded = { ...d.args_redacted };
  if (canonicalizesPath && evaluated["path"] !== recorded["path"]) {
    const noted = d.reasons.find((r) => r.field === "path.canonical" && r.role === "context")?.value;
    if (noted !== evaluated["path"]) return "path";
    delete evaluated["path"];
    delete recorded["path"];
  }
  return canonicalize(evaluated) === canonicalize(recorded) ? null : "arguments";
}

const show = (v: Pick<Verdict, "effect">, b: Binding[]) => `${v.effect} ${JSON.stringify(b.map(([rule, field]) => `${rule} (${field})`))}`;

function replayRow(d: Decision, o: ReplayInput, opa: IsolatedOpa): Row {
  const profile = Object.hasOwn(PROFILES, d.source) ? PROFILES[d.source]! : undefined;
  if (!profile) return { class: "foreign" };
  const input = d.evaluated_input;
  if (!input && d.rule_ids.includes("COL-GATE-OPA-ERROR")) return { class: "unavailable", reason: "never-evaluated" };
  if (!input || !d.as_of || !d.projection_version || !d.query || !d.opa_version || !d.policy_sha256 || !d.record_sha256) return { class: "unavailable", reason: "legacy-incomplete" };
  if (d.projection_version !== PROJECTION_VERSION || d.query !== GATE_QUERY) return { class: "unavailable", reason: "unknown-projection" };
  const policy = o.policies.get(d.policy_sha256);
  const record = o.records.get(d.record_sha256);
  const nowMs = Date.parse(d.as_of);
  if (!policy || !record || Number.isNaN(nowMs)) return { class: "unavailable", reason: "unbound" };
  const text = Buffer.from(policy.bytes).toString("utf8");
  if ((d.redaction_loss ?? []).some((l) => bearsOnPolicy(l.path, text))) return { class: "unavailable", reason: "lossy-redacted" };
  const off = disagreement(d, input, profile.canonicalizesPath);
  if (off) return { class: "diverged", reason: "inconsistent-row", detail: `the row's ${off} is not the one in its evaluated input` };
  let again: unknown;
  try {
    again = opa.evaluate(policy, { record, call: input.call, context: input.context }, GATE_QUERY, BigInt(nowMs) * 1_000_000n);
    if (!shapeOk(again)) throw new Error("the policy returned a malformed verdict");
  } catch (e) {
    return { class: "error", reason: "engine", detail: (e as Error).message };
  }
  const was = bindings(d.rule_ids, policyReasons(d.reasons, profile.transport));
  const now = bindings(again.rule_ids, again.reasons);
  if (d.effect === again.effect && canonicalize(was) === canonicalize(now)) return { class: "matched" };
  return { class: "diverged", reason: "verdict", detail: `recorded ${show(d, was)}, the staged policy gives ${show(again, now)}` };
}

const tally = (c: RowCounts) => ROW_CLASSES.map((k) => `${c[k]} ${k}`).join(", ");

export function replayVerdicts(o: ReplayInput): ReplayOutcome {
  const counts = noCounts();
  const lines: string[] = [];
  const traces: TraceReplay[] = [];
  const recorded = [...new Set(o.traces.flatMap((t) => t.decisions.map((d) => d.opa_version)).filter((v): v is string => typeof v === "string"))].sort();
  if (!o.custody) {
    const rationale = "blocked: custody did not verify, so the policy was not run.";
    return { status: "blocked", state: "not-satisfied", rationale, lines: [`replay: COL-12 not-satisfied; ${rationale}`], total: 0, counts, traces, evaluations: 0, opa_version: null, recorded_opa_versions: [] };
  }
  const opa = new IsolatedOpa(o.limits);
  try {
    for (const t of o.traces) {
      const here = noCounts();
      const reasons: Record<string, number> = {};
      const notes: string[] = [];
      t.decisions.forEach((d, i) => {
        const row = replayRow(d, o, opa);
        here[row.class]++;
        counts[row.class]++;
        if (!row.reason) return;
        const label = `${row.class} (${row.reason})`;
        reasons[label] = (reasons[label] ?? 0) + 1;
        notes.push(`replay: ${t.file} line ${i + 1} ${JSON.stringify(d.tool)}: ${label}${row.detail ? `: ${row.detail}` : ""}`);
      });
      traces.push({ file: t.file, sealed: t.sealed, total: t.decisions.length, counts: here, reasons });
      lines.push(`replay: ${t.file}: ${here.matched}/${t.decisions.length} matched (${tally(here)})${t.sealed ? "" : ", NO head commitment"}`);
      lines.push(...notes.slice(0, SHOWN_PER_TRACE));
      if (notes.length > SHOWN_PER_TRACE) lines.push(`replay: ${t.file}: ${notes.length - SHOWN_PER_TRACE} more not shown (${Object.entries(reasons).map(([k, n]) => `${n} ${k}`).join(", ")})`);
    }
    const total = o.traces.reduce((n, t) => n + t.decisions.length, 0);
    if (ROW_CLASSES.reduce((n, k) => n + counts[k], 0) !== total) throw new Error("replay did not classify every decision");
    const problems = [
      ...(total === 0 ? ["the packet holds no decisions, so nothing was exercised"] : []),
      ...traces.filter((t) => t.total === 0 && total > 0).map((t) => `${t.file} is empty`),
      ...traces.filter((t) => !t.sealed).map((t) => `${t.file} has no head commitment`),
      ...(counts.matched === total ? [] : [`${total - counts.matched} of ${total} decisions were not reproduced (${tally(counts)})`]),
    ];
    const state: ControlState = problems.length === 0 ? "satisfied" : "not-satisfied";
    const engine = opa.version ? `OPA ${opa.version}, recorded with ${recorded.join(", ")}` : "the policy was not run";
    const rationale = problems.length === 0 ? `${total} of ${total} recorded verdicts agree with the staged policy over the recorded inputs (${engine}). This says nothing about whether the inputs were true or the verdicts were enforced.` : `${problems.join("; ")} (${engine}).`;
    lines.push(`replay: COL-12 ${state}; ${rationale}`);
    return { status: "ran", state, rationale, lines, total, counts, traces, evaluations: opa.evaluations, opa_version: opa.version ?? null, recorded_opa_versions: recorded };
  } finally {
    opa.close();
  }
}
