/**
 * S83, S84, S86: the shape of the GitHub Action and the two workflows that
 * use it, read as YAML. Prints one `key: value` line per check; exits 1 if any
 * check fails. A check on the shape, not a run: the run is action-selftest.yml
 * in CI.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import YAML from "yaml";

const ROOT = resolve(import.meta.dir, "..");
const read = (p: string) => YAML.parse(readFileSync(resolve(ROOT, p), "utf8")) as Record<string, any>;
const action = read("action/action.yml");
const example = read("examples/github-action/colophon-agent.yml");
const selftest = read(".github/workflows/action-selftest.yml");
const ci = read(".github/workflows/ci.yml");

let failed = 0;
function check(key: string, value: string | number, ok: boolean): void {
  console.log(`${key}: ${value}${ok ? "" : "  <-- FAIL"}`);
  if (!ok) failed++;
}

type Step = { uses?: string; run?: string; if?: string; id?: string; with?: Record<string, string> };
const steps = action.runs.steps as Step[];
const allJobs = (wf: Record<string, any>) => Object.entries(wf.jobs as Record<string, { permissions?: Record<string, string>; steps: Step[] }>);

// S83 · the action
check("action-using", action.runs.using, action.runs.using === "composite");
const modes = ["declare", "hook", "collect", "seal"].filter((m) => steps.some((s) => (s.if ?? "").includes(`'${m}'`)));
check("action-steps", modes.join(","), modes.length === 4);
const thirdParty = [...steps, ...allJobs(example).flatMap(([, j]) => j.steps), ...allJobs(selftest).flatMap(([, j]) => j.steps)]
  .map((s) => s.uses)
  .filter((u): u is string => typeof u === "string" && !u.startsWith("./") && !u.startsWith("joseruiz1571/colophon/"));
const pinned = thirdParty.filter((u) => /@[0-9a-f]{40}$/.test(u));
check("third-party-pinned", `${pinned.length}/${thirdParty.length}`, pinned.length === thirdParty.length && thirdParty.length >= 10);
// Inputs and event fields reach scripts only through env, never by expression expansion inside a script.
const runExpr = steps.filter((s) => typeof s.run === "string" && s.run.includes("${{")).length;
check("run-expressions", runExpr, runExpr === 0);
const want = { bun: ci.env.BUN_VERSION, opa: ci.env.OPA_VERSION, cosign: ci.env.COSIGN_VERSION };
const got = {
  bun: steps.find((s) => s.uses?.startsWith("oven-sh/setup-bun@"))?.with?.["bun-version"],
  opa: steps.find((s) => s.uses?.startsWith("open-policy-agent/setup-opa@"))?.with?.["version"],
  cosign: steps.find((s) => s.uses?.startsWith("sigstore/cosign-installer@"))?.with?.["cosign-release"],
};
check("tools-match-ci", `bun ${got.bun}, opa ${got.opa}, cosign ${got.cosign}`, got.bun === want.bun && got.opa === want.opa && got.cosign === want.cosign);
const verifyRuns = steps.filter((s) => (s.run ?? "").includes("cosign verify-blob")).map((s) => s.run!);
check("no-tlog-bypass", verifyRuns.filter((r) => r.includes("insecure-ignore-tlog")).length, verifyRuns.length >= 1 && verifyRuns.every((r) => !r.includes("insecure-ignore-tlog")));

// S84 · the example workflow, and S86 · the self-test: the agent's job may not request the signing token.
function jobShape(name: string, wf: Record<string, any>): void {
  const jobs = allJobs(wf);
  const stepOf = (j: { steps: Step[] }) => j.steps.find((s) => (/\/action@(main|v\d+\.\d+\.\d+)$/.test(s.uses ?? "") || s.uses === "./action") && ["declare", "hook", "collect", "seal"].includes(s.with?.["step"] ?? ""))?.with?.["step"];
  const byStep = (m: string) => jobs.filter(([, j]) => j.steps.some((s) => s.with?.["step"] === m));
  const idToken = (m: string) => byStep(m).map(([, j]) => j.permissions?.["id-token"] ?? "none");
  check(`${name}-declare-id-token`, idToken("declare").join(","), idToken("declare").join(",") === "write");
  check(`${name}-seal-id-token`, idToken("seal").join(","), idToken("seal").join(",") === "write");
  check(`${name}-agent-id-token`, idToken("hook").join(","), idToken("hook").join(",") === "none" && wf.permissions?.["id-token"] === undefined);
  const agent = byStep("hook")[0]?.[1];
  const collect = agent?.steps.find((s) => s.with?.["step"] === "collect");
  check(`${name}-collect-always`, collect?.if ?? "none", (collect?.if ?? "").includes("always()"));
  check(`${name}-jobs`, jobs.map(([, j]) => stepOf(j) ?? "-").join(","), jobs.length === 3);
}
jobShape("example", example);
const usesSettings = allJobs(example).some(([, j]) => j.steps.some((s) => /steps\.[A-Za-z0-9_-]+\.outputs\.settings/.test(s.with?.["settings"] ?? "")));
check("example-agent-gets-settings", usesSettings ? "yes" : "no", usesSettings);
const declareRef = allJobs(example).flatMap(([, j]) => j.steps).find((s) => s.uses?.startsWith("actions/checkout@") && s.with?.["ref"])?.with?.["ref"] ?? "";
check("example-declares-from-base", declareRef, declareRef.includes("pull_request.base.sha"));
jobShape("selftest", selftest);
const st = allJobs(selftest).flatMap(([, j]) => j.steps).map((s) => s.run ?? "");
check("selftest-asserts-no-oidc", st.some((r) => r.includes('test -z "${ACTIONS_ID_TOKEN_REQUEST_URL:-}"')) ? "yes" : "no", st.some((r) => r.includes('test -z "${ACTIONS_ID_TOKEN_REQUEST_URL:-}"')));
const stranger = st.find((r) => r.includes("cosign verify-blob")) ?? "";
check("selftest-stranger-verify", stranger.includes("insecure-ignore-tlog") ? "bypasses tlog" : stranger ? "tlog checked" : "missing", !!stranger && !stranger.includes("insecure-ignore-tlog"));
check("selftest-decisions", st.some((r) => r.includes("allow,allow,allow,ask,deny,deny,deny,deny")) ? "asserted" : "missing", st.some((r) => r.includes("allow,allow,allow,ask,deny,deny,deny,deny")));

console.log(`failed: ${failed}`);
process.exit(failed === 0 ? 0 : 1);
