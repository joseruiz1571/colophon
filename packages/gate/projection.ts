/**
 * What a native Decision records about its own evaluation, so a verifier can
 * ask the same policy the same question later (COL-12, D60). The input is the
 * one OPA received: the canonical path in the gate, the projected arguments in
 * the hook. It is redacted like `args_redacted`, and every place where the
 * redacted copy differs from what OPA saw is listed in `redaction_loss`, so a
 * replay never mistakes a commitment for the value it stands for.
 */
import { redactArgs, redactionLoss, type Decision } from "../normalize/decision.ts";
import { opaVersion } from "../policy/opa.ts";
import type { Call, CallContext } from "./eval.ts";

/** The one query a gate verdict comes from. Replay runs this constant, never a query string a packet supplies. */
export const GATE_QUERY = "data.colophon.gate.decision";
export const PROJECTION_VERSION = "1";

/** The arguments gate.rego reads. Projection 1 means these, plus the call's name and context. */
export const POLICY_OPERANDS: ReadonlySet<string> = new Set(["path", "to", "url", "scopes", "data_class"]);

export type ReplayFields = Pick<Decision, "as_of" | "evaluated_input" | "projection_version" | "opa_version" | "query" | "redaction_loss">;

/** Only for a call OPA answered: a fail-closed deny has no evaluation to describe. */
export function replayFields(call: Call, context: Required<CallContext>): ReplayFields {
  const loss = redactionLoss(call.arguments, "/call/arguments");
  const version = opaVersion();
  return {
    as_of: context.as_of,
    evaluated_input: { call: { name: call.name, arguments: redactArgs(call.arguments) }, context: { session_id: context.session_id, call_index: context.call_index, as_of: context.as_of } },
    projection_version: PROJECTION_VERSION,
    ...(version ? { opa_version: version } : {}),
    query: GATE_QUERY,
    ...(loss.length > 0 ? { redaction_loss: loss } : {}),
  };
}
