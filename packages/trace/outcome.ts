/**
 * Harness-reported outcomes in their own append-only file. A Decision trace
 * stays a Decision trace (every line of it validates as a Decision). The
 * Decision lock is taken first, then this file's lock, so two reporters cannot
 * share a predecessor and a Decision cannot land between the correlation and
 * the append.
 */
import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { checkOutcomeSeal, correlateOutcome, outcomeBackrefError, sealOutcome, type Outcome, type OutcomeDraft } from "../normalize/outcome.ts";
import { actorFrom, redactActorFields, type Decision } from "../normalize/decision.ts";
import { formatErrors, validateOutcome } from "../schema/validate.ts";
import { headPath, readTrace, withTraceLock } from "./trace.ts";

/** Running commitment for an outcome file. Same job as a trace head, own version so a Decision head cannot be mistaken for one. */
export type OutcomeHead = { outcome_head_version: "0.1.0"; lines: number; last_sha256: string | null; sealed_at: string };

export type OutcomeSnapshot = { trace: string; head: string | null };

export type OutcomeVerification =
  | { ok: true; lines: number; schema: "ok"; chain: "ok"; sealed: boolean; anomalies: string[] }
  | { ok: false; lines: number; line: number; reason: string };

const jsonLines = (text: string): string[] => text.split("\n").filter((l) => l.trim().length > 0);

export function parseOutcomes(text: string): Outcome[] {
  return jsonLines(text).map((l) => JSON.parse(l) as Outcome);
}

export function readOutcomes(path: string): Outcome[] {
  return parseOutcomes(readFileSync(path, "utf8"));
}

export function readOutcomeHead(path: string): OutcomeHead | null {
  const hp = headPath(path);
  if (!existsSync(hp)) return null;
  try {
    return JSON.parse(readFileSync(hp, "utf8")) as OutcomeHead;
  } catch {
    return null;
  }
}

/** No lock. The caller holds it, or is only reading a file that is not being written. */
export function readOutcomePair(path: string): OutcomeSnapshot {
  if (!existsSync(path)) throw new Error(`no outcomes at ${path}`);
  return { trace: readFileSync(path, "utf8"), head: existsSync(headPath(path)) ? readFileSync(headPath(path), "utf8") : null };
}

/**
 * Chain, seals, and (when Decisions are supplied) decision_sha256 back-references.
 * Anomalies are named and are not failures: a harness can report a run after a
 * deny, or a run nothing mediated, and the record of that report is intact.
 * A broken link or a back-reference that does not cite the Decision it names is a failure.
 */
export function verifyOutcomeSnapshot(s: OutcomeSnapshot, decisions: readonly Decision[] | null): OutcomeVerification {
  const raw = jsonLines(s.trace);
  const outcomes: Outcome[] = [];
  let prev: Outcome | null = null;
  for (let i = 0; i < raw.length; i++) {
    const n = i + 1;
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw[i]!);
    } catch {
      return { ok: false, lines: raw.length, line: n, reason: `line ${n}: not valid JSON` };
    }
    const v = validateOutcome(parsed);
    if (!v.ok) return { ok: false, lines: raw.length, line: n, reason: `line ${n}: schema: ${formatErrors(v)}` };
    const o = parsed as Outcome;
    const seal = checkOutcomeSeal(o);
    if (seal) return { ok: false, lines: raw.length, line: n, reason: `line ${n}: ${seal}` };
    const expectedPrev = prev ? prev.this_sha256 : null;
    if (o.prev_sha256 !== expectedPrev) {
      return { ok: false, lines: raw.length, line: n, reason: `line ${n}: prev_sha256 ${o.prev_sha256} does not link to line ${n - 1} (${expectedPrev})` };
    }
    if (decisions) {
      const back = outcomeBackrefError(o, decisions, n);
      if (back) return { ok: false, lines: raw.length, line: n, reason: back };
    }
    outcomes.push(o);
    prev = o;
  }
  const anomalies = outcomes.flatMap((o, i) => (o.correlation_status === "bypass_after_deny" || o.correlation_status === "orphaned_unmediated" ? [`line ${i + 1}: ${o.correlation_status} on ${o.tool}${o.tool_use_id ? ` (${o.tool_use_id})` : ""}`] : []));
  if (s.head !== null) {
    let head: OutcomeHead;
    try {
      head = JSON.parse(s.head) as OutcomeHead;
    } catch {
      return { ok: false, lines: raw.length, line: raw.length, reason: "the head commitment is not valid JSON" };
    }
    if (head.outcome_head_version !== "0.1.0") return { ok: false, lines: raw.length, line: raw.length, reason: "the head commitment is not an outcome head" };
    if (head.lines !== raw.length) return { ok: false, lines: raw.length, line: raw.length, reason: `seal says ${head.lines} lines, outcomes have ${raw.length} (truncated or extended after sealing)` };
    const last = prev ? prev.this_sha256 : null;
    if (head.last_sha256 !== last) return { ok: false, lines: raw.length, line: raw.length, reason: `seal last_sha256 ${head.last_sha256} does not match final line ${last}` };
    return { ok: true, lines: raw.length, schema: "ok", chain: "ok", sealed: true, anomalies };
  }
  return { ok: true, lines: raw.length, schema: "ok", chain: "ok", sealed: false, anomalies };
}

/**
 * Read under the Decision lock, then this file's lock, so the two files are
 * one instant. `decisionPath` is the session's Decision trace, locked first
 * whether or not it exists yet.
 */
export function snapshotOutcomes(path: string, decisionPath: string): OutcomeSnapshot {
  if (!existsSync(path)) throw new Error(`no outcomes at ${path}`);
  return withTraceLock(decisionPath, () => withTraceLock(path, () => readOutcomePair(path)));
}

export class OutcomeWriter {
  private last: Outcome | null = null;
  private count = 0;

  constructor(
    public readonly path: string,
    /** The session's Decision trace. Locked first so correlation sees a stable chain. */
    public readonly decisionPath: string,
  ) {
    mkdirSync(dirname(path), { recursive: true });
    withTraceLock(decisionPath, () => {
      withTraceLock(path, () => {
        if (existsSync(path)) {
          const v = verifyOutcomeSnapshot(readOutcomePair(path), null);
          if (!v.ok) throw new Error(`refusing to append to an outcome file that does not verify: ${v.reason}`);
        }
        this.reload();
      });
    });
  }

  private reload(): void {
    if (!existsSync(this.path)) {
      this.last = null;
      this.count = 0;
      return;
    }
    const lines = readFileSync(this.path, "utf8").split("\n").filter((l) => l.trim().length > 0);
    this.count = lines.length;
    this.last = lines.length > 0 ? (JSON.parse(lines[lines.length - 1]!) as Outcome) : null;
  }

  private writeHead(now: Date): OutcomeHead {
    const head: OutcomeHead = { outcome_head_version: "0.1.0", lines: this.count, last_sha256: this.last?.this_sha256 ?? null, sealed_at: now.toISOString() };
    const hp = headPath(this.path);
    const tmp = `${hp}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify(head, null, 2) + "\n");
    renameSync(tmp, hp);
    return head;
  }

  /**
   * Correlate against the Decisions on disk and append one sealed outcome.
   * `correlation_status` and `decision_sha256` on the input are ignored:
   * they are computed here, from the redacted tool_use_id, so a caller cannot
   * store a status the Decisions do not support.
   */
  append(input: Omit<OutcomeDraft, "record_kind" | "correlation_status" | "decision_sha256">): Outcome {
    return withTraceLock(this.decisionPath, () =>
      withTraceLock(this.path, () => {
        this.reload();
        const decisions = existsSync(this.decisionPath) ? readTrace(this.decisionPath) : [];
        // The Decision stored the redacted id. Correlate on that form, which is also what sealOutcome writes.
        const redactedId = redactActorFields(actorFrom(input)).tool_use_id;
        const linked = correlateOutcome(decisions, redactedId);
        const sealed = sealOutcome({ ...input, ...linked, record_kind: "outcome" }, this.last);
        appendFileSync(this.path, JSON.stringify(sealed) + "\n");
        this.last = sealed;
        this.count += 1;
        this.writeHead(new Date());
        return sealed;
      }),
    );
  }
}
