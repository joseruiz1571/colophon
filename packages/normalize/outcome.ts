/**
 * A harness-reported outcome: what the harness says happened after a tool
 * call. It is not a Decision and not an independent witness (D62). The chain
 * lives in its own file so a Decision trace stays a Decision trace.
 */
import { hashWithout } from "../schema/canonical.ts";
import { canonicalSha256 } from "../schema/canonical.ts";
import { formatErrors, validateOutcome } from "../schema/validate.ts";
import { actorFrom, redactActorFields, redactValue, type ActorFields, type Decision, type Effect } from "./decision.ts";

export type OutcomeEvent = "post_tool_use" | "post_tool_use_failure";
export type OutcomeStatus = "reported_ok" | "reported_error" | "unknown";
export type CorrelationStatus = "matched_allow" | "matched_escalate" | "bypass_after_deny" | "orphaned_unmediated";

export type Outcome = ActorFields & {
  record_kind: "outcome";
  event: OutcomeEvent;
  tool: string;
  tool_use_id?: string;
  decision_sha256?: string;
  status: OutcomeStatus;
  output_sha256: string;
  correlation_status: CorrelationStatus;
  session_id?: string;
  ts: string;
  prev_sha256: string | null;
  this_sha256: string;
};

export type OutcomeDraft = Omit<Outcome, "this_sha256" | "prev_sha256">;

/** Effect of the Decision a correlation claims to cite. Naming the effect here would be a verdict; this only classifies a recorded one. */
const CORRELATION_OF: Record<Effect, CorrelationStatus> = {
  allow: "matched_allow",
  deny: "bypass_after_deny",
  escalate: "matched_escalate",
};

export function isAnomaly(status: CorrelationStatus): boolean {
  return status === "bypass_after_deny" || status === "orphaned_unmediated";
}

/** The tool-use id a Decision carries, top-level or as the hook's context reason. */
export function decisionToolUseId(d: Decision): string | undefined {
  if (typeof d.tool_use_id === "string" && d.tool_use_id.length > 0) return d.tool_use_id;
  for (const r of d.reasons) {
    if (r.role === "context" && r.field === "claude.tool_use_id" && typeof r.value === "string" && r.value.length > 0) return r.value;
  }
  return undefined;
}

/**
 * Correlate one reported tool use to the Decisions already in the session.
 * The last Decision with that tool_use_id wins. No id, or no match, is
 * orphaned_unmediated and carries no decision_sha256.
 */
export function correlateOutcome(decisions: readonly Decision[], toolUseId: string | undefined): { correlation_status: CorrelationStatus; decision_sha256?: string } {
  if (!toolUseId) return { correlation_status: "orphaned_unmediated" };
  const matches = decisions.filter((d) => decisionToolUseId(d) === toolUseId);
  const d = matches.at(-1);
  if (!d) return { correlation_status: "orphaned_unmediated" };
  return { correlation_status: CORRELATION_OF[d.effect], decision_sha256: d.this_sha256 };
}

/** SHA-256 of the canonical form of the redacted output. The raw value is not retained. */
export function outputSha256(output: unknown): string {
  return canonicalSha256(redactValue(output));
}

/**
 * What the harness said about success. PostToolUseFailure is reported_error.
 * PostToolUse is reported_ok, unless the success event carries an error and
 * no tool response, which is reported as unknown rather than guessed.
 */
export function reportedStatus(eventName: string | undefined, body: { error?: unknown; tool_response?: unknown }): OutcomeStatus {
  if (eventName === "PostToolUseFailure") return "reported_error";
  if (eventName === "PostToolUse") {
    if (body.error !== undefined && body.tool_response === undefined) return "unknown";
    return "reported_ok";
  }
  return "unknown";
}

export function sealOutcome(draft: OutcomeDraft, prev: Outcome | null): Outcome {
  const actors = redactActorFields(actorFrom(draft));
  const unsealed: Omit<Outcome, "this_sha256"> = {
    record_kind: "outcome",
    event: draft.event,
    tool: draft.tool,
    ...(actors.tool_use_id ? { tool_use_id: actors.tool_use_id } : {}),
    ...(draft.decision_sha256 ? { decision_sha256: draft.decision_sha256 } : {}),
    status: draft.status,
    output_sha256: draft.output_sha256,
    correlation_status: draft.correlation_status,
    ...(actors.agent_id ? { agent_id: actors.agent_id } : {}),
    ...(actors.parent_agent_id ? { parent_agent_id: actors.parent_agent_id } : {}),
    ...(actors.principal ? { principal: actors.principal } : {}),
    ...(actors.grant_ref ? { grant_ref: actors.grant_ref } : {}),
    ...(draft.session_id ? { session_id: draft.session_id } : {}),
    ts: draft.ts,
    prev_sha256: prev ? prev.this_sha256 : null,
  };
  const outcome: Outcome = { ...unsealed, this_sha256: canonicalSha256(unsealed) };
  const v = validateOutcome(outcome);
  if (!v.ok) throw new Error(`outcome invalid: ${formatErrors(v)}`);
  return outcome;
}

export function checkOutcomeSeal(outcome: Outcome): string | null {
  const computed = hashWithout(outcome as unknown as Record<string, unknown>, "this_sha256");
  return computed === outcome.this_sha256 ? null : `this_sha256 mismatch: recorded ${outcome.this_sha256}, computed ${computed}`;
}

/** Why this outcome's decision_sha256 does not match the Decisions, or null when it does. */
export function outcomeBackrefError(o: Outcome, decisions: readonly Decision[], line: number): string | null {
  const id = o.tool_use_id;
  const matches = id ? decisions.filter((d) => decisionToolUseId(d) === id) : [];
  if (o.correlation_status === "orphaned_unmediated") {
    if (o.decision_sha256) return `line ${line}: orphaned_unmediated carries a decision_sha256`;
    if (matches.length > 0) return `line ${line}: orphaned_unmediated but a Decision matches tool_use_id ${id}`;
    return null;
  }
  if (!o.decision_sha256) return `line ${line}: ${o.correlation_status} has no decision_sha256`;
  const d = decisions.find((x) => x.this_sha256 === o.decision_sha256);
  if (!d) return `line ${line}: decision_sha256 ${o.decision_sha256} matches no Decision in the trace`;
  if (CORRELATION_OF[d.effect] !== o.correlation_status) return `line ${line}: correlation_status ${o.correlation_status} does not agree with the referenced Decision`;
  if (!id || decisionToolUseId(d) !== id) return `line ${line}: tool_use_id ${id ?? "absent"} is not the referenced Decision's tool_use_id`;
  return null;
}
