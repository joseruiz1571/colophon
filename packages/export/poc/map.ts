/**
 * Decision stream → the claim names of the Proof-of-Control evidence claim set
 * (ov-poc-standard, schema/poc-evidence.schema.json at commit 54a7bc6). Output
 * speaker only: it restates what a verified packet holds and decides nothing.
 *
 * The result is not an evidence token of that standard. A token is signed per
 * step and has no null claims; this file is unsigned, and says null, with the
 * reason, wherever Colophon holds nothing that means what the claim means.
 *
 * Mapping (D63), and where the meaning differs from the standard's:
 *   step_index               position in the trace, per session (the standard: per agent)
 *   chain_head               this_sha256, over the whole Decision and its predecessor
 *                            (the standard: previous head, snapshot and verdict)
 *   canonical_snapshot_hash  evaluated_input, which names the Record by hash apart from it
 *   alg                      the packet's one signature, never one over the claim
 */
import type { Decision } from "../../normalize/decision.ts";
import type { Outcome } from "../../normalize/outcome.ts";
import { canonicalSha256 } from "../../schema/canonical.ts";

export const POC_FORMAT = "colophon-poc-claims/0.1.0";
export const POC_STANDARD = "https://github.com/LFDT-ProofOfControl/ov-poc-standard schema/poc-evidence.schema.json at 54a7bc6 (Working Draft v0.1)";

/** An algorithm-tagged digest, the form the standard requires. */
export type Digest = `sha-256:${string}`;
export const tagged = (hex: string): Digest => `sha-256:${hex}`;

/** Every claim the standard requires of a token. null is always explained in `not_claimed`. */
export type PocClaims = {
  agent_id: string | null;
  initiating_user: string | null;
  agbom_digest: null;
  interception_point: "PRE_CALL_TOOL_INVOCATION" | null;
  step_index: number;
  chain_head: Digest;
  merkle_root: null;
  tree_size: null;
  policy_bundle_hash: Digest | null;
  target_resource: string | null;
  canonical_snapshot_hash: Digest | null;
  path_summary_hash: null;
  verdict: string;
  alg: string | null;
  /** A per-step token signature. Colophon signs the packet once. */
  signature: null;
};

export type OutcomeSummary = { event: string; status: string; correlation_status: string; output_sha256: Digest; outcome_sha256: Digest; ts: string };

export type PocEntry = {
  poc_claims: PocClaims;
  /** One reason per null claim, and none for a claim that is not null. */
  not_claimed: Record<string, string>;
  /** Where the claim came from, so a reader can go back to the packet. */
  colophon: { session_id: string | null; trace: string; source: string; tool: string; rule_ids: string[]; ts: string; args_sha256: Digest; record_sha256: Digest | null };
  /** What the harness said happened afterwards. Empty means no report, not that nothing ran. */
  harness_reported_outcomes: OutcomeSummary[];
};

export type PocDocument = {
  format: typeof POC_FORMAT;
  claim_names_from: typeof POC_STANDARD;
  generator: string;
  disclosure: { tier: "Tier 2, Self-Declared"; tier_scope: string; proof_of_control: false; proves: string[]; does_not_prove: string[] };
  packet: { manifest_sha256: Digest; root_sha256: Digest; created_at: string; signature: { alg: string | null; covers: "manifest.json"; signer: Record<string, string> } };
  claims: PocEntry[];
  /** Reports that match no Decision. They have no claim to sit under. */
  unmatched_outcomes: (OutcomeSummary & { tool: string })[];
};

/** Claims Colophon makes for no Decision. */
const NEVER: Record<string, string> = {
  agbom_digest: "Colophon records no bill of materials for the agent.",
  merkle_root: "The trace is a linear hash chain, not a Merkle tree, so there is no root and no inclusion proof.",
  tree_size: "There is no Merkle tree.",
  path_summary_hash: "The policy judges each call alone and keeps no summary of earlier ones.",
  signature: "Decisions are not signed one by one. One signature covers the packet's manifest.",
};

/** The PEPs that write their Decision before the call goes on. A foreign capture does not say when its decision was made. */
const NATIVE = new Set(["colophon-gate", "colophon-hook"]);

/** Arguments that name the thing a call addresses. A command or a scope list does not. */
const RESOURCE_KEYS = ["path", "url", "to", "repo", "org", "file_path", "bucketName", "roleName"];

function targetResource(d: Decision): string | null {
  const args = d.evaluated_input?.call.arguments ?? d.args_redacted ?? {};
  for (const k of RESOURCE_KEYS) {
    const v = args[k];
    if (typeof v === "string" && v.length > 0) return v;
  }
  return null;
}

/** The digest of what the policy was shown, or why there is none. A redacted view is not what the policy was shown. */
function snapshot(d: Decision): { hash: Digest } | { missing: string } {
  if (!d.evaluated_input) return { missing: "The Decision does not record the input its policy evaluated." };
  if (d.redaction_loss?.length) return { missing: `The recorded input was redacted at ${d.redaction_loss.map((l) => l.path).join(", ")}, so its digest would not be the digest of what the policy evaluated.` };
  return { hash: tagged(canonicalSha256(d.evaluated_input)) };
}

export function summarizeOutcome(o: Outcome): OutcomeSummary {
  return { event: o.event, status: o.status, correlation_status: o.correlation_status, output_sha256: tagged(o.output_sha256), outcome_sha256: tagged(o.this_sha256), ts: o.ts };
}

export type EntryContext = { trace: string; alg: string | null; outcomes: readonly Outcome[] };

export function pocEntry(d: Decision, step: number, c: EntryContext): PocEntry {
  const snap = snapshot(d);
  const poc_claims: PocClaims = {
    agent_id: d.agent_id ?? null,
    initiating_user: d.principal ?? null,
    agbom_digest: null,
    interception_point: NATIVE.has(d.source) ? "PRE_CALL_TOOL_INVOCATION" : null,
    step_index: step,
    chain_head: tagged(d.this_sha256),
    merkle_root: null,
    tree_size: null,
    policy_bundle_hash: d.policy_sha256 ? tagged(d.policy_sha256) : null,
    target_resource: targetResource(d),
    canonical_snapshot_hash: "hash" in snap ? snap.hash : null,
    path_summary_hash: null,
    verdict: d.effect.toUpperCase(),
    alg: c.alg,
    signature: null,
  };
  const why: Record<string, string> = {
    ...NEVER,
    agent_id: "The harness supplied none. session_id groups calls and does not identify an agent.",
    initiating_user: "The harness supplied no principal.",
    interception_point: `The decision came from ${d.source}. Its capture does not say where in the lifecycle it was made.`,
    policy_bundle_hash: "The Decision names no policy text by hash.",
    target_resource: "No recorded argument names a resource.",
    alg: "The packet's signing key is of a kind the standard's list does not name.",
    ...("missing" in snap ? { canonical_snapshot_hash: snap.missing } : {}),
  };
  const not_claimed = Object.fromEntries(Object.entries(poc_claims).filter(([, v]) => v === null).map(([k]) => [k, why[k]!]));
  return {
    poc_claims,
    not_claimed,
    colophon: { session_id: d.session_id ?? null, trace: c.trace, source: d.source, tool: d.tool, rule_ids: d.rule_ids, ts: d.ts, args_sha256: tagged(d.args_sha256), record_sha256: d.record_sha256 ? tagged(d.record_sha256) : null },
    harness_reported_outcomes: c.outcomes.filter((o) => o.decision_sha256 === d.this_sha256).map(summarizeOutcome),
  };
}

/** The header every export carries. Tiers are the register in docs/proof-of-control.md §2.1, not a new grade. */
export const DISCLOSURE: PocDocument["disclosure"] = {
  tier: "Tier 2, Self-Declared",
  tier_scope: "The tier is for custody of the packet: its bytes, its signature and its hash chain (PC-1 to PC-3 in docs/proof-of-control.md). That the trace is complete, and that the named policy decided each call, rest on the operator alone and are Tier 1 there (PC-4, PC-5).",
  proof_of_control: false,
  proves: [
    "When this file was written, the packet named here verified: its manifest signature, every file hash, every hash chain and every policy hash its Decisions carry.",
    "These Decisions appear in the packet in this signed order, with these verdicts and digests.",
    "A null claim is one the packet does not support, with the reason beside it.",
  ],
  does_not_prove: [
    "Anything by itself. This file is unsigned; the packet is the evidence, so verify the packet and export again.",
    "That it is a Proof-of-Control evidence token, or that Colophon meets Tier 3 or 4. Claims the standard requires are null here.",
    "That every action the agent took reached the enforcement point, or that the calls happened in this order or at these times.",
    "That an allowed call ran, that a refused one did not, or that a harness-reported outcome is true.",
    "Who the agent or the principal was. Those fields are the harness's own words and are not authenticated.",
    "That the policy was the right policy.",
  ],
};
