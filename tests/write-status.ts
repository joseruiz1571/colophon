/**
 * Writes STATUS.md from out/probes.json (the last fresh-clone probe run) and
 * SPEC.md (claim text). A claim is `done` only when its probe passed in that
 * run; overrides below downgrade claims whose probe passes statically but
 * whose full meaning has not been exercised.
 */
import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

const ROOT = resolve(import.meta.dir, "..");
// The tool versions of the machine that writes this file, which is the machine that ran the probes.
const version = (cmd: string, args: string[], re: RegExp): string => re.exec(spawnSync(cmd, args, { encoding: "utf8" }).stdout ?? "")?.[1] ?? "?";
const machine = [
  `Bun ${Bun.version}`,
  `OPA ${version("opa", ["version"], /^Version: (\S+)/m)}`,
  `Cosign ${version("cosign", ["version"], /GitVersion:\s+(\S+)/)}`,
  version("jq", ["--version"], /^(jq-\S+)/).replace("jq-", "jq "),
  `gitleaks ${version("gitleaks", ["version"], /^(\S+)/)}`,
  { darwin: "macOS", linux: "Linux" }[process.platform as string] ?? process.platform,
].join(", ");
const probes = JSON.parse(readFileSync(resolve(ROOT, "out/probes.json"), "utf8")) as { head: string; ran_at: string; results: { id: string; pass: boolean; ms: number; detail: string }[] };
const spec = readFileSync(resolve(ROOT, "SPEC.md"), "utf8");
const claims = new Map<string, string>();
for (const line of spec.split("\n")) {
  const m = /^\| (S\d+|A\d+) \| (.+?) \| `/.exec(line);
  if (m) claims.set(m[1]!, m[2]!);
}
const PARTIAL: Record<string, string> = {};
// Why a probe failed in the run this file is written from, when the cause is the machine and not the code. Cleared on the next run that passes.
const FAILED: Record<string, string> = {
  S58: "the machine that ran it could not reach Sigstore's trust root (its network proxy refused tuf-repo-cdn.sigstore.dev), so the release packet was not verified there. CI runs this probe with the network.",
  A3: "gitleaks was not installed on the machine that ran it, so the tree was not scanned there. CI runs gitleaks 8.30.1 on every pull request.",
};
const NOTES: Record<string, string> = {
  S80: "Offline against tests/fake-cosign-keyless.sh (D43): proves the plumbing, not the cryptography. The real keyless seal is S86's CI run.",
  S81: "Offline against tests/fake-cosign-keyless.sh (D43). In CI, with real cosign, eight keyless binds took about two seconds (S86's first run).",
  S82: "The comment body. Values from a packet pass an allow-list before they reach Markdown; a packet that did not verify contributes its bundle name only.",
  S86: "Statically probed here. The real run passed first time on GitHub: https://github.com/joseruiz1571/colophon/actions/runs/47685389404 (2026-12-06, PR #16): Record and packet signed keyless by the workflow, the fixture's eight verdicts as expected, the packet verified by cosign verify-blob alone with the transparency log checked, and the summary comment posted.",
  S87: "Not yet installed into a live Claude Code session from the build machine. `claude plugin validate .` (Claude Code 2.1.337) passed with one warning, a missing listing icon, and `claude --plugin-dir . plugin details colophon` lists SessionStart, PreToolUse and SessionEnd, plus PostToolUse and PostToolUseFailure (D62).",
  S111: "Not exercised inside a live Claude Code session. The events are Claude Code's documented PostToolUse input, piped through the hook. An outcome is the harness's report, not an independent witness (D62).",
  S118: "Checked claim by claim against the standard's vendored schema. The file as a whole is not a valid evidence token of that standard, and says so (D63).",
  S123: "The log is an offline stand-in (`tests/fake-cosign-rekor.sh`). A live Rekor entry from a local key has not been made; it would be public and permanent. `bundle verify --anchor` was run once by hand against the published v0.2.0 packet, which has a real entry (D63).",
  S89: "Exercised by piping Claude Code's documented PreToolUse input through the wrapper with the same command line plugin/hooks.json registers, one process per call; not yet inside a live Claude Code session (D53).",
  S66: "The replay is probed and the document states what the probe checks. The readings of the two sources in docs/outside-cases.md were written by the coding agent; the operator read them on 2026-11-22 and asked for no changes (D40). The checker still cannot tell whether a reading is right (D39).",
  S65: "Found by replaying the Together AI incident shape through the hook (D39). The pattern is a list of known shapes; a credential in an unlisted shape still passes redaction and COL-10.",
  S59: "Every cited requirement resolves at its stated level and every row names a file, section, probe, control or verifier line. The grades were written by the coding agent; the operator read them on 2026-11-22 and asked for no changes (D38). The checker still cannot tell whether a grade is right (D35).",
  S58: "Network, by exception (SPEC §2, D35, D37): downloads the latest release's packet, verifies it with `cosign verify-blob` alone against the pinned workflow identity and issuer, then runs `bundle verify` on the same bytes. First proven against v0.1.0 (tag on 951047b, 2026-11-20); a later release that fails to verify fails this probe.",
  S37: "CI ran green on the first push: https://github.com/joseruiz1571/colophon/actions/runs/34505148818 (2026-09-10). The keyless demo signed four bundles against the public Sigstore instance and `bundle verify` passed with the pinned certificate identity and issuer; the fresh-clone probe suite passed in full inside CI (40 claims at the time; the count above is current). Actions are pinned to commit SHAs.",
  S32: "Fixture-only by design: interface + fixture reader, no SDK, no live client. A live provider is out of scope and is not claimed.",
  S31: "Foreign PEP: three of eight assess-phase controls are not-satisfied because no Record is bound; this is the honest shape of \"their gate, your packet\".",
  S38: "AuthorizeAction fixture replay. Colophon does not reimplement Dogwood. APPLICATION_LOGS capture ingest is S40. No CloudWatch/EventBridge SDK client. aws-config remains a separate CloudTrail/IAM adapter.",
  S39: "Finding export is club interop on the Decision stream, not a CloudTrail collector. SCF control IDs are not emitted. Dual-emit of CloudTrail is deferred.",
  S40: "Phase 4 is captured APPLICATION_LOGS JSONL ingest, not a live CloudWatch collector. Session id is sidecar/CLI metadata — AgentCore Gateway logs do not carry it. ENFORCE + AWS_IAM named principal. No AWS SDK.",
  S49: "Statement files are the get-policy text with the account id masked and the IAM principal generalized (the D28 rule applied to policy text); the hash is over the redacted bytes and the narrative says so. Not claimed: byte identity with what AWS enforced, or a re-run of Cedar/Dogwood.",
  S50: "COL-11 reads not-satisfied on the claude-hook, aws-config, and AuthorizeAction-fixture packets by design: nothing binds their verdicts to a policy text, and the catalog says so rather than passing vacuously. Verify-time re-evaluation against the bundled policy is deferred (D33).",
  S60: "Both canonical-form vectors, vendored byte-identical from the standard at commit 54a7bc6. The standard's fourteen evidence-token vectors are a different claim set and are not run (D35).",
  S44: "Exercised by piping the events fixture through the `hook` command one process per call, as Claude Code does; the stdin/stdout contract is from the Claude Code hooks reference (2026-09-16). Not yet exercised inside a live Claude Code session from the build machine, which cannot nest a `claude` process; docs/claude-code.md is the recipe. About half a second per call.",
};
// "S1–S67, S80–S92": the claim ids in runs, so a gap in the numbering is not read as claims.
const spans = (p: string): string => {
  const n = probes.results.map((r) => new RegExp(`^${p}(\\d+)$`).exec(r.id)?.[1]).filter((x): x is string => x !== undefined).map(Number).sort((a, b) => a - b);
  const out: string[] = [];
  for (let i = 0; i < n.length; ) {
    let j = i;
    while (j + 1 < n.length && n[j + 1] === n[j]! + 1) j++;
    out.push(i === j ? `${p}${n[i]}` : `${p}${n[i]}–${p}${n[j]}`);
    i = j + 1;
  }
  return out.join(", ");
};
const short = (s: string) => (s.length > 150 ? s.slice(0, 147) + "…" : s);
const rows = probes.results.map((r) => {
  const status = !r.pass ? "not-started" : PARTIAL[r.id] ? "partial" : "done";
  const note = !r.pass ? `probe failed in the last run${FAILED[r.id] ? `: ${FAILED[r.id]}` : ""}` : PARTIAL[r.id] ?? NOTES[r.id] ?? "";
  return `| ${r.id} | ${short(claims.get(r.id) ?? "")} | ${status} | \`bun tests/probes.ts\` ${r.id} at ${probes.head}, ${(r.ms / 1000).toFixed(1)}s | ${note} |`;
});
const done = rows.filter((r) => r.includes("| done |")).length;
const partial = rows.filter((r) => r.includes("| partial |")).length;
const out = `# STATUS

Probe run: \`bun tests/probes.ts\` at HEAD \`${probes.head}\`, ${probes.ran_at}, from a fresh \`git clone\` into a temp directory with \`bun install --frozen-lockfile\`. ${machine} (CI pins Bun 1.4.0, OPA 1.19.1, Cosign v3.1.3). Results file: \`out/probes.json\` (gitignored; regenerate with the command above). This file is generated from that run and committed afterwards, so the HEAD it cites is the commit immediately before the one that adds it; rerunning the probes at the STATUS commit itself is how a reader confirms nothing moved.

A row is \`done\` only if its probe passed in that run. \`partial\` means the probe passed but the claim's full meaning was not exercised, with the reason stated. \`not-started\` means the probe failed or did not run.

**${done} done · ${partial} partial · ${rows.length - done - partial} not-started** of ${rows.length} claims (${spans("S")}, ${spans("A")}). S58 reads the latest public release over the network, the one probe that does (SPEC F13, D35, D37).

Not claimed anywhere in this repository: a live CloudWatch/EventBridge collector, an OWASP contribution, in-toto co-authorship, any certification.

| # | claim | status | probe run | note |
|---|---|---|---|---|
${rows.join("\n")}

## What "done" means here

- Fresh clone: \`bun run demo\` exits 0 and writes a Cosign 3 bundle (\`manifest.sigstore.json\`) per packet — S16, S29.
- Tamper one trace byte → \`trace verify\` names the line — S14; tamper, add, or remove a bundle file → \`bundle verify\` names the file — S28.
- Missing signature → \`bundle verify\` exits 1 — S29; signing failure → demo exits 1 with no \`SIGNATURE:\` line — S19.
- Four distinct deny rule ids in the evidence-reader trace, a fifth on the notifier — S17.
- Verdicts only from Rego: a one-line policy edit flips a decision with zero \`.ts\` changes — S9; OPA failure denies — S10.
- STATUS matches probes: this file is generated from the probe run it cites (\`tests/write-status.ts\`).
- DECISIONS has no fictional operator — S35.
`;
writeFileSync(resolve(ROOT, "STATUS.md"), out);
console.log(`STATUS.md: ${done} done, ${partial} partial, ${rows.length - done - partial} not-started at ${probes.head}`);
