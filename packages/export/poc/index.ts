/**
 * `colophon export poc`: verify a packet, then restate its Decisions under the
 * Proof-of-Control claim names, in a file beside it (D63). Fails closed: with
 * no key or identity, or any custody failure, nothing is written. The bundle
 * is copied first, so what was verified is what is read, and it is never
 * written to. The output holds no clock reading: the same packet and signer
 * give the same bytes.
 */
import { createPublicKey, X509Certificate, type KeyObject } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { hashFile, listFiles, MANIFEST, outInsideBundle, SIGNATURE, type Manifest } from "../../bundle/manifest.ts";
import { copyBundle, verifyBundle } from "../../bundle/verify.ts";
import type { Outcome } from "../../normalize/outcome.ts";
import { sha256Hex } from "../../schema/canonical.ts";
import { readOutcomes } from "../../trace/outcome.ts";
import { headPath, readTrace } from "../../trace/trace.ts";
import { DISCLOSURE, POC_FORMAT, POC_STANDARD, pocEntry, summarizeOutcome, tagged, type PocDocument, type PocEntry } from "./map.ts";

export * from "./map.ts";

export type PocExportOptions = { dir: string; out: string; pubkey?: string; certIdentityRegexp?: string; oidcIssuer?: string };
export type PocExport = { ok: true; doc: PocDocument } | { ok: false; failures: string[] };

const VERSION = (JSON.parse(readFileSync(join(import.meta.dir, "../../../package.json"), "utf8")) as { version: string }).version;

/** The standard's name for what this key signs with, or null when its list has none. */
function algOf(key: KeyObject): string | null {
  if (key.asymmetricKeyType === "ed25519") return "EdDSA";
  return key.asymmetricKeyType === "ec" && key.asymmetricKeyDetails?.namedCurve === "prime256v1" ? "ES256" : null;
}

/** The key that signed: the one presented, or the one in the certificate the signature carries. */
function signerOf(o: PocExportOptions, signature: string): { alg: string | null; signer: Record<string, string> } {
  if (o.pubkey) {
    const key = createPublicKey(readFileSync(o.pubkey));
    return { alg: algOf(key), signer: { public_key_sha256: tagged(sha256Hex(key.export({ type: "spki", format: "der" }))) } };
  }
  const bundle = JSON.parse(readFileSync(signature, "utf8")) as { verificationMaterial?: { certificate?: { rawBytes?: string } } };
  const raw = bundle.verificationMaterial?.certificate?.rawBytes;
  return { alg: raw ? algOf(new X509Certificate(Buffer.from(raw, "base64")).publicKey) : null, signer: { certificate_identity_regexp: o.certIdentityRegexp!, oidc_issuer: o.oidcIssuer! } };
}

const jsonl = (dir: string): string[] => (existsSync(dir) ? listFiles(dir).filter((f) => f.endsWith(".jsonl")) : []);

/** `dir` has verified. */
function project(o: PocExportOptions, dir: string): PocExport {
  const traces = jsonl(join(dir, "trace"));
  // The verifier accepts a packet with no trace, or a trace with no head. There is nothing to claim from one, and no end to the chain in the other.
  const open = traces.find((f) => !existsSync(join(dir, "trace", headPath(f))));
  if (open) return { ok: false, failures: [`trace: ${open}: no head commitment, so a cut-off end would not show`] };
  const manifest = JSON.parse(readFileSync(join(dir, MANIFEST), "utf8")) as Manifest;
  const { alg, signer } = signerOf(o, join(dir, SIGNATURE));
  const outcomes: Outcome[] = jsonl(join(dir, "outcomes")).flatMap((f) => readOutcomes(join(dir, "outcomes", f)));
  const claims: PocEntry[] = traces.flatMap((f) => readTrace(join(dir, "trace", f)).map((d, step) => pocEntry(d, step, { trace: `trace/${f}`, alg, outcomes })));
  if (claims.length === 0) return { ok: false, failures: ["the packet holds no Decisions; there is nothing to claim"] };
  return {
    ok: true,
    doc: {
      format: POC_FORMAT,
      claim_names_from: POC_STANDARD,
      generator: `colophon ${VERSION}`,
      disclosure: DISCLOSURE,
      packet: { manifest_sha256: tagged(hashFile(join(dir, MANIFEST)).sha256), root_sha256: tagged(manifest.root_sha256), created_at: manifest.created_at, signature: { alg, covers: MANIFEST, signer } },
      claims,
      unmatched_outcomes: outcomes.filter((x) => !x.decision_sha256).map((x) => ({ tool: x.tool, ...summarizeOutcome(x) })),
    },
  };
}

export function exportPoc(o: PocExportOptions): PocExport {
  if (!existsSync(o.dir)) return { ok: false, failures: [`bundle directory not found: ${o.dir}`] };
  if (outInsideBundle(o.dir, o.out)) return { ok: false, failures: [`${o.out}: refusing to write inside the bundle; an unlisted file would break its manifest`] };
  const copy = mkdtempSync(join(tmpdir(), "colophon-poc-"));
  try {
    copyBundle(o.dir, copy);
    const v = verifyBundle({ dir: copy, pubkey: o.pubkey, certIdentityRegexp: o.certIdentityRegexp, oidcIssuer: o.oidcIssuer });
    if (!v.ok) return { ok: false, failures: v.failures };
    const r = project(o, copy);
    if (!r.ok) return r;
    // Moved into place, so a hard link at `out` to a file in the bundle is replaced and not written through.
    mkdirSync(dirname(o.out), { recursive: true });
    const tmp = `${o.out}.${process.pid}.tmp`;
    try {
      writeFileSync(tmp, JSON.stringify(r.doc, null, 2) + "\n");
      renameSync(tmp, o.out);
    } finally {
      rmSync(tmp, { force: true });
    }
    return r;
  } finally {
    rmSync(copy, { recursive: true, force: true });
  }
}
