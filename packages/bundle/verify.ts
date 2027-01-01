/**
 * Stranger's verification: directory + public key (or certificate identity).
 *   1. manifest: every listed file present with matching hash; nothing extra.
 *   2. signature: manifest.sigstore.json verifies over manifest.json.
 *   3. OSCAL walk: each observation's relevant-evidence → back-matter resource
 *      → rlink href → file listed in manifest with matching SHA-256.
 *   4. evidence: each file's id, sha256 and name are the hash of its payload.
 *   5. trace chains re-verify; Record and policy bindings are counted per trace.
 * Fails closed: no key and no identity means no verification, exit 1.
 * With --replay, all of that runs first on a private copy of the bundle; only if
 * it passes is the staged policy run over the recorded inputs (COL-12).
 * With --anchor, the manifest signature must also be in the transparency log (D63).
 * With --out, writes a second OSCAL AR for the verify-phase controls.
 */
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, relative } from "node:path";
import { policySetHash, verifyPhaseControls, type ControlResult } from "../catalog/checks.ts";
import { EvidenceStore, type EvidenceItem } from "../evidence/store.ts";
import { buildAssessmentResults, validateOscal } from "../report/oscal.ts";
import { headPath, readTrace, verifyTrace } from "../trace/trace.ts";
import { verifyOutcomeSnapshot } from "../trace/outcome.ts";
import { loadRecord, verifyRecordHashes, type ColophonRecord } from "../schema/record.ts";
import { sha256Hex } from "../schema/canonical.ts";
import type { ReplayLimits } from "../policy/isolated.ts";
import { checkManifest, hashFile, listFiles, MANIFEST, outInsideBundle, SIGNATURE, type Manifest } from "./manifest.ts";
import { replayVerdicts, type ReplayOutcome, type ReplayTrace, type StagedPolicyFile } from "./replay.ts";
import { logEntryOf, SignError, verifyBlob } from "./sign.ts";

export type VerifyBundleOptions = {
  dir: string;
  pubkey?: string;
  certIdentityRegexp?: string;
  oidcIssuer?: string;
  out?: string;
  /** Also require a verified transparency-log entry for the manifest signature. Records are signed offline; the manifest covers their bytes. */
  anchor?: boolean;
  /** Also run the staged policy over the recorded inputs (COL-12). Off, OPA is never launched. */
  replay?: boolean;
  replayLimits?: ReplayLimits;
};

/** `ok` is the whole answer: custody, and replay when it was asked for. `failures` are never replay results, so the two stay apart. */
export type VerifyOutcome = { ok: boolean; replay?: ReplayOutcome; lines: string[]; failures: string[]; rlinks: { resolved: number; unresolved: number } };

function walkOscal(dir: string, manifest: Manifest, lines: string[], failures: string[]): { resolved: number; unresolved: number } {
  const arPath = join(dir, "report", "assessment-results.json");
  if (!existsSync(arPath)) {
    failures.push(`report/assessment-results.json missing`);
    return { resolved: 0, unresolved: 0 };
  }
  const doc = JSON.parse(readFileSync(arPath, "utf8")) as { "assessment-results": { results: { observations?: { uuid: string; "relevant-evidence"?: { href: string }[] }[]; findings?: { "related-observations"?: { "observation-uuid": string }[] }[] }[]; "back-matter"?: { resources?: { uuid: string; rlinks?: { href: string; hashes?: { algorithm: string; value: string }[] }[] }[] } } };
  const v = validateOscal(doc);
  if (!v.ok) failures.push(`assessment-results.json fails OSCAL schema: ${v.errors[0]}`);
  const byPath = new Map(manifest.files.map((f) => [f.path, f]));
  const resources = new Map((doc["assessment-results"]["back-matter"]?.resources ?? []).map((r) => [r.uuid, r]));
  const observations = new Map<string, { uuid: string; "relevant-evidence"?: { href: string }[] }>();
  let resolved = 0;
  let unresolved = 0;
  for (const result of doc["assessment-results"].results) {
    for (const o of result.observations ?? []) observations.set(o.uuid, o);
    for (const f of result.findings ?? []) {
      for (const ro of f["related-observations"] ?? []) {
        if (!observations.has(ro["observation-uuid"])) {
          unresolved++;
          failures.push(`finding cites observation ${ro["observation-uuid"]} which does not exist`);
        }
      }
    }
    for (const o of result.observations ?? []) {
      for (const ev of o["relevant-evidence"] ?? []) {
        const uuid = ev.href.startsWith("#") ? ev.href.slice(1) : null;
        const res = uuid ? resources.get(uuid) : undefined;
        if (!res) {
          unresolved++;
          failures.push(`observation ${o.uuid} cites ${ev.href} which is not a back-matter resource`);
          continue;
        }
        for (const rl of res.rlinks ?? []) {
          const entry = byPath.get(rl.href);
          const stated = rl.hashes?.find((h) => h.algorithm === "SHA-256")?.value;
          if (!entry) {
            unresolved++;
            failures.push(`resource ${res.uuid} rlink ${rl.href} is not in the manifest`);
          } else if (!stated || stated !== entry.sha256) {
            unresolved++;
            failures.push(`resource ${res.uuid} rlink ${rl.href}: OSCAL hash ${stated ?? "missing"} != manifest ${entry.sha256}`);
          } else {
            resolved++;
          }
        }
      }
    }
  }
  lines.push(`oscal: schema ${v.ok ? "ok" : "INVALID"}; rlinks: ${resolved} resolved, unresolved: ${unresolved}`);
  return { resolved, unresolved };
}

/**
 * The manifest hashes an evidence file's bytes. It does not say the id inside is
 * the hash of the payload inside, which is what a citation by id relies on, so
 * every item is recomputed on the way in.
 */
function checkEvidence(dir: string, lines: string[], failures: string[]): void {
  const evidenceDir = join(dir, "evidence");
  const files = existsSync(evidenceDir) ? listFiles(evidenceDir) : [];
  const imported = new EvidenceStore();
  let ok = 0;
  for (const f of files) {
    try {
      const item = imported.add(JSON.parse(readFileSync(join(evidenceDir, f), "utf8")) as EvidenceItem);
      if (basename(f) !== `${item.id}.json`) throw new Error(`file name is not its payload hash ${item.id}`);
      ok++;
    } catch (e) {
      failures.push(`evidence: ${f}: ${(e as Error).message}`);
    }
  }
  lines.push(`evidence: ${ok}/${files.length} payload ids recompute`);
}

/** A private copy of every file the bundle holds, so custody and replay read the same bytes whatever happens to the original meanwhile. */
export function copyBundle(from: string, to: string): void {
  for (const f of listFiles(from)) {
    mkdirSync(dirname(join(to, f)), { recursive: true });
    writeFileSync(join(to, f), readFileSync(join(from, f)), { mode: 0o600 });
  }
}

export function verifyBundle(o: VerifyBundleOptions): VerifyOutcome {
  const refuse = (why: string): VerifyOutcome => ({ ok: false, lines: [], failures: [why], rlinks: { resolved: 0, unresolved: 0 } });
  if (!existsSync(o.dir)) return refuse(`bundle directory not found: ${o.dir}`);
  if (o.out && outInsideBundle(o.dir, o.out)) return refuse(`${o.out}: refusing to write the report inside the bundle; an unlisted file would break its manifest`);
  if (!o.replay) return verifyAt(o, o.dir);
  const copy = mkdtempSync(join(tmpdir(), "colophon-verify-"));
  try {
    copyBundle(o.dir, copy);
    return verifyAt(o, copy);
  } finally {
    rmSync(copy, { recursive: true, force: true });
  }
}

/** `dir` is what is read; `o.dir` is only the name the report gives it. */
function verifyAt(o: VerifyBundleOptions, dir: string): VerifyOutcome {
  const lines: string[] = [];
  const failures: string[] = [];
  const results: ControlResult[] = [];
  const controls = verifyPhaseControls();
  const manifestControl = controls.find((c) => c.check === "manifest-complete")!;
  const sigControl = controls.find((c) => c.check === "signature-verifies")!;
  const store = new EvidenceStore();

  // 1. manifest
  const mc = checkManifest(dir);
  const manifestFile = join(dir, MANIFEST);
  const manifestEvidence = existsSync(manifestFile) ? store.put("bundle-verify", "manifest", { path: MANIFEST, ...hashFile(manifestFile), files: listFiles(dir).length }) : null;
  if (mc.ok) {
    lines.push(`manifest: ok (${mc.files} files)`);
    results.push({ control: manifestControl, state: "satisfied", rationale: `${mc.files} files listed; every hash and size matches; no unlisted files; root_sha256 recomputes.`, cited: manifestEvidence ? [manifestEvidence.id] : [] });
  } else {
    failures.push(`manifest: ${mc.file}: ${mc.reason}`);
    results.push({ control: manifestControl, state: "not-satisfied", rationale: `${mc.file}: ${mc.reason}`, cited: manifestEvidence ? [manifestEvidence.id] : [] });
  }

  // 2. signature (fail closed when no verification material was presented)
  const sigFile = join(dir, SIGNATURE);
  let sigEvidenceId: string | undefined;
  if (existsSync(sigFile)) sigEvidenceId = store.put("bundle-verify", "signature", { path: SIGNATURE, ...hashFile(sigFile) }).id;
  if (!o.pubkey && !(o.certIdentityRegexp && o.oidcIssuer)) {
    failures.push(`signature: no public key (--pubkey) or certificate identity (--certificate-identity-regexp + --oidc-issuer) given; refusing to treat the bundle as verified`);
    results.push({ control: sigControl, state: "not-satisfied", rationale: "No verification material presented.", cited: sigEvidenceId ? [sigEvidenceId] : [] });
  } else if (!existsSync(sigFile)) {
    failures.push(`signature: ${SIGNATURE} missing`);
    results.push({ control: sigControl, state: "not-satisfied", rationale: `${SIGNATURE} is missing from the bundle.`, cited: [] });
  } else {
    try {
      const signed = { blob: manifestFile, bundle: sigFile, anchor: o.anchor === true };
      if (o.pubkey) verifyBlob({ ...signed, pubkey: o.pubkey });
      else verifyBlob({ ...signed, certIdentityRegexp: o.certIdentityRegexp!, oidcIssuer: o.oidcIssuer! });
      lines.push(`signature: ok (${SIGNATURE} verifies over ${MANIFEST}${o.pubkey ? ` with ${o.pubkey}` : " keyless"})`);
      let logged = "";
      if (o.anchor) {
        const entry = logEntryOf(sigFile)!;
        logged = ` The signature is in the transparency log (entry ${entry.logIndex}${entry.integratedAt ? `, ${entry.integratedAt}` : ""}).`;
        lines.push(`anchor: ok (transparency-log entry ${entry.logIndex}${entry.integratedAt ? `, logged ${entry.integratedAt}` : ", no log time stated"}; it covers ${MANIFEST}, not the time of any call)`);
      }
      results.push({ control: sigControl, state: "satisfied", rationale: `cosign verify-blob succeeded over ${MANIFEST} using ${o.pubkey ? "the presented public key" : `certificate identity ${o.certIdentityRegexp} issued by ${o.oidcIssuer}`}.${logged}`, cited: sigEvidenceId ? [sigEvidenceId] : [] });
    } catch (e) {
      const msg = e instanceof SignError ? e.message : String(e);
      failures.push(`signature: ${msg}`);
      results.push({ control: sigControl, state: "not-satisfied", rationale: msg, cited: sigEvidenceId ? [sigEvidenceId] : [] });
    }
  }

  // 3. OSCAL walk (only meaningful when the manifest parsed)
  let rlinks = { resolved: 0, unresolved: 0 };
  if (existsSync(manifestFile)) {
    try {
      const manifest = JSON.parse(readFileSync(manifestFile, "utf8")) as Manifest;
      rlinks = walkOscal(dir, manifest, lines, failures);
    } catch (e) {
      failures.push(`oscal walk failed: ${(e as Error).message}`);
    }
  }

  // 3b. evidence ids recompute from their payloads
  checkEvidence(dir, lines, failures);

  // 4. bundled records: hashes, signature (with the presented key/identity), and the trace's record_sha256 binding
  const recordsDir = join(dir, "records");
  const recordHashes = new Set<string>();
  const verifiedRecords: { file: string; rec: ColophonRecord }[] = [];
  if (existsSync(recordsDir)) {
    for (const f of listFiles(recordsDir).filter((p) => p.endsWith(".record.json"))) {
      const rp = join(recordsDir, f);
      try {
        const rec = loadRecord(rp);
        const problem = verifyRecordHashes(rec);
        if (problem) {
          failures.push(`record: ${f}: ${problem}`);
          continue;
        }
        const rsig = rp.replace(/\.record\.json$/, ".record.sigstore.json");
        if (!existsSync(rsig)) {
          failures.push(`record: ${f}: signature ${relative(dir, rsig)} missing`);
          continue;
        }
        if (o.pubkey) verifyBlob({ blob: rp, bundle: rsig, pubkey: o.pubkey });
        else if (o.certIdentityRegexp && o.oidcIssuer) verifyBlob({ blob: rp, bundle: rsig, certIdentityRegexp: o.certIdentityRegexp, oidcIssuer: o.oidcIssuer });
        else throw new SignError("no verification material for the record signature");
        recordHashes.add(rec.canonical_sha256);
        verifiedRecords.push({ file: f, rec });
        lines.push(`record: ${f} ok (hashes recompute, signature verifies)`);
      } catch (e) {
        failures.push(`record: ${f}: ${(e as Error).message}`);
      }
    }
  }

  // 5. traces: chain, head, and (for gate traces) binding to a bundled record
  const traceDir = join(dir, "trace");
  const replayable: ReplayTrace[] = [];
  if (existsSync(traceDir)) {
    for (const f of listFiles(traceDir).filter((p) => p.endsWith(".jsonl"))) {
      const tv = verifyTrace(join(traceDir, f));
      if (!tv.ok) {
        failures.push(`trace: ${f}: ${tv.reason}`);
        continue;
      }
      // Counted over every decision: a line that carries no record_sha256 shows as the gap between the two numbers.
      const decisions = readTrace(join(traceDir, f));
      replayable.push({ file: f, sealed: tv.sealed, decisions });
      const bound = decisions.filter((d) => d.record_sha256 && recordHashes.has(d.record_sha256));
      const stray = decisions.filter((d) => d.record_sha256 && !recordHashes.has(d.record_sha256));
      if (stray.length > 0) failures.push(`trace: ${f}: ${bound.length}/${decisions.length} decisions bound to verified record; ${stray.length} carry record_sha256 ${stray[0]!.record_sha256} which is not a verified bundled record`);
      else lines.push(`trace: ${f} ok (${tv.lines} decisions, chain intact${tv.sealed ? ", head commitment matches" : ", NO head commitment"}, ${bound.length}/${decisions.length} decisions bound to verified record)`);
    }
  }

  // 5a. Harness-reported outcomes, only when the packet has the directory.
  //     A packet sealed before outcomes existed has no such directory and this
  //     prints nothing. Anomalies are reported; they do not fail verification.
  //     A broken chain or a decision_sha256 that does not cite the Decision it
  //     names does fail. Replay below never sees these lines: they are not Decisions.
  const outcomesDir = join(dir, "outcomes");
  if (existsSync(outcomesDir)) {
    const cited = replayable.flatMap((t) => t.decisions);
    for (const f of listFiles(outcomesDir).filter((p) => p.endsWith(".jsonl"))) {
      try {
        const hp = join(outcomesDir, headPath(f));
        const ov = verifyOutcomeSnapshot({ trace: readFileSync(join(outcomesDir, f), "utf8"), head: existsSync(hp) ? readFileSync(hp, "utf8") : null }, cited);
        if (!ov.ok) {
          failures.push(`outcome: ${f}: ${ov.reason}`);
          continue;
        }
        lines.push(`outcome: ${f} ok (${ov.lines} harness-reported outcomes, chain intact${ov.sealed ? ", head commitment matches" : ", NO head commitment"})`);
        for (const a of ov.anomalies) lines.push(`outcome anomaly: ${f}: ${a}`);
      } catch (e) {
        failures.push(`outcome: ${f}: ${(e as Error).message}`);
      }
    }
  }

  // 5b. policy binding: every policy_sha256 a decision carries, and every
  //     policy a bundled Record declares, must be a file under policy/ with
  //     that exact hash. Reported on its own line so a swapped policy fails on
  //     the binding, not only on the manifest.
  const policyDir = join(dir, "policy");
  const staged = new Map<string, string>();
  const policyFiles = new Map<string, StagedPolicyFile>();
  if (existsSync(policyDir)) {
    for (const f of listFiles(policyDir)) {
      const bytes = readFileSync(join(policyDir, f));
      const sha256 = sha256Hex(bytes);
      staged.set(sha256, `policy/${f}`);
      policyFiles.set(sha256, { path: `policy/${f}`, sha256, bytes });
    }
  }
  if (existsSync(traceDir)) {
    for (const f of listFiles(traceDir).filter((p) => p.endsWith(".jsonl"))) {
      let decisions;
      try {
        decisions = readTrace(join(traceDir, f));
      } catch {
        continue; // already reported by the trace check above
      }
      const carried = [...new Set(decisions.map((d) => d.policy_sha256).filter((h): h is string => typeof h === "string"))];
      if (carried.length === 0) {
        // Nothing names the policy: said out loud, never silent (COL-11 in the AR carries the finding). A foreign PEP's decisions never carry one.
        lines.push(`policy: ${f}: 0/${decisions.length} decisions bound to a staged policy by policy_sha256 (see COL-11 in the assessment results)`);
        continue;
      }
      const missing = carried.filter((h) => !staged.has(h));
      if (missing.length > 0) failures.push(`policy: ${f}: ${decisions.filter((d) => d.policy_sha256 && !missing.includes(d.policy_sha256)).length}/${decisions.length} decisions bound to a staged policy; ${decisions.filter((d) => missing.includes(d.policy_sha256!)).length} carry policy_sha256 ${missing[0]!} which matches no file under policy/ (binding broken${staged.size ? `; staged: ${[...staged.values()].join(", ")}` : "; nothing staged"})`);
      else lines.push(`policy: ${f}: ${decisions.filter((d) => d.policy_sha256).length}/${decisions.length} decisions bound to ${carried.map((h) => `${staged.get(h)} (sha256 ${h.slice(0, 12)}…)`).join(", ")}`);
    }
  }
  for (const { file, rec } of verifiedRecords) {
    const declared = rec.declaration.pep?.policies ?? [];
    if (declared.length === 0) continue;
    const bad = declared.filter((p) => staged.get(p.sha256) === undefined);
    if (bad.length > 0) {
      failures.push(`policy: ${file} declares ${bad.map((p) => `${p.id} (sha256 ${p.sha256.slice(0, 12)}…)`).join(", ")} but no file under policy/ has that hash (binding broken)`);
      continue;
    }
    const setHash = rec.declaration.pep?.policy_set_hash;
    if (setHash && setHash !== policySetHash(declared.map((p) => p.sha256))) {
      failures.push(`policy: ${file}: pep.policy_set_hash ${setHash.slice(0, 12)}… does not recompute from the declared policy hashes`);
      continue;
    }
    lines.push(`policy: ${file}: ${declared.length} declared policies staged with matching hashes (${declared.map((p) => p.id).join(", ")})${setHash ? "; policy_set_hash recomputes" : ""}`);
  }

  // 6. replay, only on request and only over what the checks above passed
  let replay: ReplayOutcome | undefined;
  if (o.replay) {
    replay = replayVerdicts({ custody: failures.length === 0, traces: replayable, records: new Map(verifiedRecords.map(({ rec }) => [rec.canonical_sha256, rec])), policies: policyFiles, ...(o.replayLimits ? { limits: o.replayLimits } : {}) });
    lines.push(...replay.lines);
    const { lines: _shown, rationale, ...facts } = replay;
    const item = store.put("bundle-verify", "verdict-replay", { manifest_sha256: existsSync(manifestFile) ? hashFile(manifestFile).sha256 : null, ...facts });
    results.push({ control: controls.find((c) => c.check === "verdicts-replay")!, state: replay.state, rationale, cited: [item.id, ...(manifestEvidence ? [manifestEvidence.id] : [])] });
  }

  // 7. verification AR outside the bundle
  if (o.out) {
    mkdirSync(o.out, { recursive: true });
    const now = new Date().toISOString();
    store.writeTo(join(o.out, "evidence"));
    const doc = buildAssessmentResults({
      title: `Colophon verification of ${o.dir}`,
      description: `Verify-phase controls evaluated over the signed bundle at ${o.dir}. Written outside the bundle because a bundle cannot attest to its own signature.`,
      source: "bundle-verify",
      sessionId: `verify:${relative(process.cwd(), o.dir) || o.dir}`,
      results,
      store,
      evidenceDir: "evidence",
      extraResources: [],
      start: now,
      end: now,
    });
    const v = validateOscal(doc);
    if (!v.ok) failures.push(`verification-results.json fails OSCAL schema: ${v.errors.join("; ")}`);
    else writeFileSync(join(o.out, "verification-results.json"), JSON.stringify(doc, null, 2) + "\n");
    lines.push(`verification AR: ${join(o.out, "verification-results.json")} (${results.map((r) => `${r.control.id}=${r.state}`).join(", ")})`);
  }

  return { ok: failures.length === 0 && (!replay || replay.state === "satisfied"), ...(replay ? { replay } : {}), lines, failures, rlinks };
}
