/**
 * The PEP-agnostic Decision. Every adapter — the reference gate, a Claude Code
 * hook log, a CloudTrail export — emits exactly this shape, so one catalog can
 * assess any of them.
 */
import { canonicalSha256, canonicalize, hashWithout, sha256Hex } from "../schema/canonical.ts";
import { formatErrors, validateDecision } from "../schema/validate.ts";

export type Effect = "allow" | "deny" | "escalate";

/**
 * A reason names a field and the value the PEP saw there. `role` says what
 * the reason is for: `binding` (default) is the Record or policy field that
 * bounded the decision; `explanation` is the PEP's own reason text; `context`
 * is provenance (principal, request id, evaluation flags) that never bound
 * anything. The narrative renders only binding reasons as bounds.
 */
export type ReasonRole = "binding" | "explanation" | "context";
export type Reason = { field: string; value: unknown; role?: ReasonRole };

export type Decision = {
  source: "colophon-gate" | "claude-hook" | "aws-config" | "agentcore-dogwood" | string;
  effect: Effect;
  rule_ids: string[];
  reasons: Reason[];
  tool: string;
  args_sha256: string;
  args_redacted?: Record<string, unknown>;
  session_id?: string;
  call_index?: number;
  record_sha256?: string;
  /** SHA-256 of the bytes of the policy file that produced this verdict (a Colophon PEP: gate.rego). Optional like record_sha256; a foreign PEP binds its policies on the Record's pep.policies instead. */
  policy_sha256?: string;
  /** UTC instant taken before the policy engine was called and given to it as `context.as_of`. `ts` is when the Decision was written. */
  as_of?: string;
  /** The policy input OPA received, without the Record (record_sha256 names it), redacted like args_redacted. */
  evaluated_input?: EvaluatedInput;
  projection_version?: string;
  opa_version?: string;
  query?: string;
  /** Every place evaluated_input differs from what OPA received. Absent when it is verbatim. */
  redaction_loss?: RedactionLoss[];
  /**
   * Copied from hook input only when the harness supplied them. Absent means
   * unknown. session_id is never written into these (D62).
   */
  agent_id?: string;
  parent_agent_id?: string;
  principal?: string;
  grant_ref?: string;
  tool_use_id?: string;
  ts: string;
  prev_sha256: string | null;
  this_sha256: string;
};

export type EvaluatedInput = { call: { name: string; arguments: Record<string, unknown> }; context: { session_id: string; call_index: number; as_of: string } };
/** `path` is a JSON Pointer into evaluated_input. */
export type RedactionLoss = { path: string; kind: "credential" | "truncated" };

export type DecisionDraft = Omit<Decision, "this_sha256" | "prev_sha256">;

export function bindingReasons(d: Pick<Decision, "reasons">): Reason[] {
  return d.reasons.filter((r) => !r.role || r.role === "binding");
}
export function explanationReasons(d: Pick<Decision, "reasons">): Reason[] {
  return d.reasons.filter((r) => r.role === "explanation");
}
export function contextReasons(d: Pick<Decision, "reasons">): Reason[] {
  return d.reasons.filter((r) => r.role === "context");
}

const SECRET_KEY = /(token|secret|password|passwd|credential|api[_-]?key|private[_-]?key|authorization|cookie)/i;
/** A whole value that starts like a credential is committed in full. */
const SECRET_VALUE = /^(ghp_|gho_|github_pat_|sk-|xox[bpa]-|AKIA|-----BEGIN )/;
/**
 * The one credential shape both redaction and control COL-10 use. Redaction
 * commits every match inside a string; COL-10 scans the sealed view for any
 * survivor. Sharing the pattern is what keeps "redacted" and "checked" the
 * same claim. It is a list of known shapes: a credential in a shape that is
 * not listed passes both, which is how the Hugging Face shapes came to be
 * added (S65, D39). The two Hugging Face prefixes need 30 or more characters
 * after them so that `hf_hub_download` and its kind stay readable.
 */
export const CREDENTIAL_PATTERN = /(ghp_[A-Za-z0-9]{10,}|gho_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|sk-[A-Za-z0-9]{10,}|xox[bpa]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|hf_[A-Za-z0-9]{30,}|api_org_[A-Za-z0-9]{30,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/;
const CREDENTIAL_PATTERN_G = new RegExp(CREDENTIAL_PATTERN.source, "g");
/** Keys the policy reads. Never truncated, so re-evaluation sees exactly what the gate saw. */
const POLICY_KEYS = new Set(["path", "to", "url", "scopes", "data_class", "repo", "org"]);
const MAX_STRING = 200;

function clip(k: string, v: string): string {
  if (POLICY_KEYS.has(k) || v.length <= MAX_STRING) return v;
  return v.slice(0, MAX_STRING) + ` [+${v.length - MAX_STRING} chars]`;
}

/**
 * Redact one string: a value that is a credential in full becomes one
 * commitment; a PEM block anywhere commits the whole string (the header is
 * only the start of the secret); otherwise every embedded credential-shaped
 * substring becomes its own commitment and the surrounding text survives, so
 * a Bash command keeps its shape while its token does not.
 */
export function redactString(v: string): string {
  if (SECRET_VALUE.test(v) || /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(v)) return commit(v);
  return v.replace(CREDENTIAL_PATTERN_G, (m) => commit(m));
}

/** One value with no property name of its own (an array element, or a structured reason value), redacted at every depth. */
function redactElement(v: unknown): unknown {
  return redactValue(v);
}

/** Replace secret-looking values with a commitment (sha256:<hex>) so the packet can prove which value was seen without holding it; truncate long strings. Never throws. */
export function redactArgs(args: unknown): Record<string, unknown> {
  if (args === null || typeof args !== "object" || Array.isArray(args)) return {};
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(args as Record<string, unknown>)) {
    if (SECRET_KEY.test(k)) out[k] = commit(v);
    else if (typeof v === "string") out[k] = clip(k, redactString(v));
    else out[k] = redactElement(v);
  }
  return out;
}

/** Where `redactArgs(args)` does not hold what `args` held, as JSON Pointers under `base`. */
export function redactionLoss(args: Record<string, unknown>, base: string): RedactionLoss[] {
  const out: RedactionLoss[] = [];
  const walk = (key: string, before: unknown, after: unknown, path: string) => {
    if (before !== null && typeof before === "object" && after !== null && typeof after === "object") {
      for (const [k, v] of Object.entries(before)) walk(Array.isArray(before) ? "" : k, v, (after as Record<string, unknown>)[k], `${path}/${k.replace(/~/g, "~0").replace(/\//g, "~1")}`);
    } else if (before !== after) {
      out.push({ path, kind: typeof before === "string" && !SECRET_KEY.test(key) && redactString(before) === before ? "truncated" : "credential" });
    }
  };
  walk("", args, redactArgs(args), base);
  return out;
}

function commit(v: unknown): string {
  return "sha256:" + sha256Hex(typeof v === "string" ? v : canonicalize(v ?? null));
}

/** Any JSON value, redacted the same way arguments are. Objects keep policy-bearing keys untruncated. */
export function redactValue(v: unknown): unknown {
  if (typeof v === "string") return redactString(v);
  if (Array.isArray(v)) return v.map(redactValue);
  if (v !== null && typeof v === "object") return redactArgs(v);
  return v;
}

export const ACTOR_KEYS = ["agent_id", "parent_agent_id", "principal", "grant_ref", "tool_use_id"] as const;
export type ActorKey = (typeof ACTOR_KEYS)[number];
export type ActorFields = Partial<Record<ActorKey, string>>;

/**
 * Actor fields the caller actually supplied, as non-empty strings. Keys that
 * are missing, empty, or not strings are omitted. session_id is not a key
 * here, so it cannot be copied into agent_id or principal.
 */
export function actorFrom(input: Partial<Record<ActorKey, unknown>>): ActorFields {
  const out: ActorFields = {};
  for (const k of ACTOR_KEYS) {
    const v = input[k];
    if (typeof v === "string" && v.length > 0) out[k] = v;
  }
  return out;
}

/** Redact actor strings in place of the raw value. Empty results are omitted. */
export function redactActorFields<T extends ActorFields>(draft: T): T {
  const out = { ...draft };
  for (const k of ACTOR_KEYS) {
    const v = out[k];
    if (typeof v !== "string" || v.length === 0) {
      delete out[k];
      continue;
    }
    const redacted = redactString(v);
    if (redacted.length === 0) delete out[k];
    else out[k] = redacted;
  }
  return out;
}

export function argsSha256(args: unknown): string {
  return canonicalSha256(args ?? {});
}

/** Reason values are redacted at the seal, whatever adapter produced them: a reason that quotes an argument must not carry what the argument's redacted view does not. */
function redactReasons(reasons: Reason[]): Reason[] {
  return reasons.map((r) => (r.value === undefined ? r : { ...r, value: redactElement(r.value) }));
}

/** Chain a draft onto `prev` (null for the first decision) and seal it with this_sha256. */
export function sealDecision(draft: DecisionDraft, prev: Decision | null): Decision {
  const unsealed = { ...redactActorFields(draft), reasons: redactReasons(draft.reasons), prev_sha256: prev ? prev.this_sha256 : null };
  const decision: Decision = { ...unsealed, this_sha256: canonicalSha256(unsealed) };
  const v = validateDecision(decision);
  if (!v.ok) throw new Error(`decision invalid: ${formatErrors(v)}`);
  return decision;
}

/** Recompute this_sha256; null when intact, otherwise the mismatch. */
export function checkSeal(decision: Decision): string | null {
  const computed = hashWithout(decision as unknown as Record<string, unknown>, "this_sha256");
  return computed === decision.this_sha256 ? null : `this_sha256 mismatch: recorded ${decision.this_sha256}, computed ${computed}`;
}
