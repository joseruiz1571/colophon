/**
 * Colophon as a Claude Code plugin: the hook and seal of packages/hook, wired
 * by one install. One entry point per Claude Code hook event:
 *
 *   start  (SessionStart)  make sure this machine has a key pair, sign the
 *                          Declaration in force for this project as a Record,
 *                          pin it to the session, and seal any earlier
 *                          session whose packet is missing or stale.
 *   hook     (PreToolUse)            bind the session's pinned Record and decide the
 *                                    call through gate.rego (runHook, unchanged).
 *   outcome  (PostToolUse,           record a harness-reported outcome. The tool
 *             PostToolUseFailure)    already ran; this never emits a deny.
 *   seal     (SessionEnd)            seal the session's trace into a signed, verified
 *                                    packet with a view.html beside it.
 *
 * Everything lives under one state folder: Claude Code's per-plugin data
 * folder (CLAUDE_PLUGIN_DATA), else COLOPHON_HOME, else ~/.colophon. Nothing
 * is written into the user's project.
 *
 * Which Declaration: COLOPHON_DECLARATION (a path, relative to the session's
 * working directory), else <cwd>/.colophon/declaration.yaml, else the bundled
 * starter (plugin/declarations/starter.yaml) copied once per project into the
 * state folder with a fresh id and a review date 90 days out. To leave the
 * starter, `colophon init --out .colophon/declaration.yaml` drafts the
 * project's own; the plugin never runs init itself, because it signs what it
 * finds and an init draft is unsigned intent until the operator reads it (D52).
 *
 * This module routes and stores. It decides nothing: every verdict still
 * comes from gate.rego through runHook, and every failure it meets in front
 * of a tool call becomes runHook's fail-closed deny.
 */
import { createHash, randomUUID } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, renameSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, isAbsolute, join, resolve } from "node:path";
import YAML from "yaml";
import { generateKeyPair, offlineSigningConfig, signBlobWithKey, verifyBlob } from "../bundle/sign.ts";
import { recordSignaturePath } from "../gate/server.ts";
import { outcomePathFor, recordOutcome, runHook, safeSessionId, sealSession, tracePathFor, type HookOutput } from "../hook/index.ts";
import { readOutcomeHead } from "../trace/outcome.ts";
import { buildRecord, loadDeclaration, type ColophonRecord } from "../schema/record.ts";
import { headPath, type TraceHead } from "../trace/trace.ts";
import { buildViewModel, renderView } from "../view/index.ts";

export const PLUGIN_ROOT = resolve(import.meta.dir, "../..");
export const STARTER_PATH = join(PLUGIN_ROOT, "plugin", "declarations", "starter.yaml");
export const PROJECT_DECLARATION = join(".colophon", "declaration.yaml");
export const STARTER_REVIEW_DAYS = 90;
/** A session whose trace has not moved for this long is presumed over and may be sealed by a later session's start. */
export const CATCH_UP_IDLE_MS = 10 * 60 * 1000;

type Env = Record<string, string | undefined>;

export type Keys = { key: string; pub: string; password: string; origin: "generated" | "env" };

export type DeclarationSource = { path: string; origin: "env" | "project" | "starter" };

export type Pin = {
  pin_version: "0.1.0";
  session_id: string;
  cwd: string;
  project: string;
  declaration: { path: string; origin: DeclarationSource["origin"]; sha256: string };
  record: string;
  record_sha256: string;
  pubkey: string;
  trace_dir: string;
  packet_root: string;
  pinned_at: string;
};

export type SealMarker = {
  session_id: string;
  last_sha256: string | null;
  lines: number;
  bundle: string;
  view: string;
  sealed_at: string;
  /** Present only when the sealed packet included harness-reported outcomes. */
  outcomes_last_sha256?: string | null;
  outcomes_lines?: number;
};

/** The one folder the plugin writes to. */
export function stateRoot(env: Env = process.env): string {
  const data = env["CLAUDE_PLUGIN_DATA"];
  if (data && data.length > 0 && !data.includes("${")) return resolve(data);
  const home = env["COLOPHON_HOME"];
  if (home && home.length > 0) return resolve(home);
  return join(homedir(), ".colophon");
}

function sha256(bytes: string | Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

/** `<basename>-<12 hex of the real path>`: readable, and two checkouts with the same name do not share a trace folder. */
export function projectSlug(cwd: string): string {
  let real = resolve(cwd);
  try {
    real = realpathSync(cwd);
  } catch {
    // A working directory that cannot be resolved keeps its literal path.
  }
  const name = basename(real).toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "") || "project";
  return `${name}-${sha256(real).slice(0, 12)}`;
}

/** Write through a temp file and rename, so a concurrent reader never sees half a file. */
function writeAtomic(path: string, text: string, mode?: number): void {
  mkdirSync(resolve(path, ".."), { recursive: true });
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, text, mode === undefined ? undefined : { mode });
  renameSync(tmp, path);
}

/**
 * The signing key. A key the operator brings (COLOPHON_KEY + COLOPHON_PUBKEY,
 * password in COLOPHON_KEY_PASSWORD) wins. Otherwise one key pair per machine
 * under <state>/keys, generated on first use with an empty password and the
 * private key readable by this user only (D51).
 */
export function ensureKeys(root: string, env: Env = process.env): Keys {
  const key = env["COLOPHON_KEY"];
  const pub = env["COLOPHON_PUBKEY"];
  if (key || pub) {
    if (!key || !pub) throw new Error("COLOPHON_KEY and COLOPHON_PUBKEY must be set together");
    if (!existsSync(key)) throw new Error(`COLOPHON_KEY ${key} not found`);
    if (!existsSync(pub)) throw new Error(`COLOPHON_PUBKEY ${pub} not found`);
    return { key: resolve(key), pub: resolve(pub), password: env["COLOPHON_KEY_PASSWORD"] ?? "", origin: "env" };
  }
  const dir = join(root, "keys");
  const k = join(dir, "cosign.key");
  const p = join(dir, "cosign.pub");
  if (!existsSync(k) || !existsSync(p)) {
    if (existsSync(k) !== existsSync(p)) throw new Error(`half a key pair in ${dir}: remove it, or restore the missing file`);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    generateKeyPair(dir, "");
  }
  chmodSync(k, 0o600);
  return { key: k, pub: p, password: "", origin: "generated" };
}

function addDays(d: Date, days: number): string {
  return new Date(d.getTime() + days * 86_400_000).toISOString().slice(0, 10);
}

/** Which Declaration is in force for this working directory, creating the per-project starter copy if that is the answer. */
export function resolveDeclaration(cwd: string, root: string, env: Env = process.env, now: Date = new Date()): DeclarationSource {
  const fromEnv = env["COLOPHON_DECLARATION"];
  if (fromEnv) {
    const p = isAbsolute(fromEnv) ? fromEnv : resolve(cwd, fromEnv);
    if (!existsSync(p)) throw new Error(`COLOPHON_DECLARATION ${p} not found`);
    return { path: p, origin: "env" };
  }
  const project = join(cwd, PROJECT_DECLARATION);
  if (existsSync(project)) return { path: project, origin: "project" };
  // No project Declaration: the starter. `colophon init` writes the project path above; the plugin never runs it (D52).
  const copy = join(root, "projects", projectSlug(cwd), "declaration.yaml");
  if (!existsSync(copy)) {
    const text = readFileSync(STARTER_PATH, "utf8");
    const doc = YAML.parseDocument(text);
    doc.set("id", randomUUID());
    doc.set("review_due", addDays(now, STARTER_REVIEW_DAYS));
    const header = `# Copied from the Colophon plugin's starter Declaration on ${now.toISOString().slice(0, 10)} for ${resolve(cwd)}.\n# Edit this file, or put your own at ${PROJECT_DECLARATION} in the project; the next session signs what it finds.\n`;
    writeAtomic(copy, header + doc.toString());
  }
  return { path: copy, origin: "starter" };
}

/**
 * The signed Record for a Declaration, built and signed once per (Declaration
 * bytes, public key) and reused after that. A cached Record whose signature no
 * longer verifies is rebuilt and signed again.
 */
export function ensureRecord(decl: DeclarationSource, keys: Keys, root: string): { path: string; record: ColophonRecord; declarationSha256: string } {
  const bytes = readFileSync(decl.path);
  const declarationSha256 = sha256(bytes);
  const declaration = loadDeclaration(decl.path);
  const dir = join(root, "records", sha256(Buffer.concat([bytes, readFileSync(keys.pub)])).slice(0, 16));
  const path = join(dir, `${declaration.name}.record.json`);
  const sig = recordSignaturePath(path);
  if (existsSync(path) && existsSync(sig)) {
    try {
      verifyBlob({ blob: path, bundle: sig, pubkey: keys.pub });
      return { path, record: JSON.parse(readFileSync(path, "utf8")) as ColophonRecord, declarationSha256 };
    } catch {
      // Fall through and sign again.
    }
  }
  mkdirSync(dir, { recursive: true });
  const record = buildRecord(declaration);
  writeAtomic(path, JSON.stringify(record, null, 2) + "\n");
  signBlobWithKey({ blob: path, key: keys.key, password: keys.password, out: sig, signingConfig: offlineSigningConfig(join(root, "keys")) });
  return { path, record, declarationSha256 };
}

export function pinPath(root: string, sessionId: string): string {
  return join(root, "sessions", `${safeSessionId(sessionId)}.json`);
}

export function readPin(root: string, sessionId: string): Pin | null {
  const p = pinPath(root, sessionId);
  if (!existsSync(p)) return null;
  return JSON.parse(readFileSync(p, "utf8")) as Pin;
}

export function packetRootFor(root: string, project: string, env: Env = process.env): string {
  const override = env["COLOPHON_PACKET_DIR"];
  return override ? resolve(override) : join(root, "projects", project, "packets");
}

/**
 * The session's pin: which Record it binds, where its trace goes. Written once,
 * at the first of SessionStart or the first tool call, and never moved after
 * that, so a Declaration edited mid-session does not change the session's rules.
 */
export function ensurePin(root: string, sessionId: string, cwd: string, env: Env = process.env, now: Date = new Date()): Pin {
  const existing = readPin(root, sessionId);
  if (existing) return existing;
  const keys = ensureKeys(root, env);
  const decl = resolveDeclaration(cwd, root, env, now);
  const rec = ensureRecord(decl, keys, root);
  const project = projectSlug(cwd);
  const pin: Pin = {
    pin_version: "0.1.0",
    session_id: sessionId,
    cwd: resolve(cwd),
    project,
    declaration: { path: decl.path, origin: decl.origin, sha256: rec.declarationSha256 },
    record: rec.path,
    record_sha256: rec.record.canonical_sha256,
    pubkey: keys.pub,
    trace_dir: join(root, "projects", project, "trace"),
    packet_root: packetRootFor(root, project, env),
    pinned_at: now.toISOString(),
  };
  writeAtomic(pinPath(root, sessionId), JSON.stringify(pin, null, 2) + "\n");
  return pin;
}

type EventFields = { session_id?: unknown; cwd?: unknown; source?: unknown; reason?: unknown };

function parseEvent(raw: string): EventFields {
  try {
    const v: unknown = JSON.parse(raw);
    return v && typeof v === "object" && !Array.isArray(v) ? (v as EventFields) : {};
  } catch {
    return {};
  }
}

function text(v: unknown): string | undefined {
  return typeof v === "string" && v.length > 0 ? v : undefined;
}

/**
 * PreToolUse. Routing only: find (or make) the session's pin, then hand the
 * event to runHook. A failure to produce a pin is handed to runHook as well,
 * which turns it into the same fail-closed deny, appended to the trace.
 */
export function pluginHook(raw: string, env: Env = process.env): HookOutput {
  const root = stateRoot(env);
  const e = parseEvent(raw);
  const sessionId = text(e.session_id);
  const cwd = text(e.cwd) ?? process.cwd();
  let pin: Pin | null = null;
  let failWith: string | undefined;
  try {
    if (sessionId) pin = ensurePin(root, sessionId, cwd, env);
  } catch (err) {
    failWith = `colophon plugin: no Record for this session: ${(err as Error).message}`;
  }
  const traceDir = pin?.trace_dir ?? join(root, "projects", projectSlug(cwd), "trace");
  const r = runHook(raw, { recordPath: pin?.record ?? join(root, "no-record.record.json"), pubkeyPath: pin?.pubkey, traceDir, failWith });
  return r.output;
}

/** PostToolUse or PostToolUseFailure. Records a harness-reported outcome, or records nothing. Never a PreToolUse deny. */
export function pluginOutcome(raw: string, env: Env = process.env): { body: Record<string, unknown>; note: string } {
  const root = stateRoot(env);
  const e = parseEvent(raw);
  const sessionId = text(e.session_id);
  if (!sessionId) return { body: {}, note: "no session id; harness-reported outcome not recorded" };
  const cwd = text(e.cwd) ?? process.cwd();
  let traceDir: string;
  try {
    traceDir = ensurePin(root, sessionId, cwd, env).trace_dir;
  } catch (err) {
    return { body: {}, note: `harness-reported outcome not recorded: ${(err as Error).message}` };
  }
  const r = recordOutcome(raw, { traceDir });
  return { body: {}, note: r.note };
}

export function markerPath(pin: Pin): string {
  return join(pin.packet_root, safeSessionId(pin.session_id), "sealed.json");
}

function readHead(tracePath: string): TraceHead | null {
  const hp = headPath(tracePath);
  if (!existsSync(hp)) return null;
  try {
    return JSON.parse(readFileSync(hp, "utf8")) as TraceHead;
  } catch {
    return null;
  }
}

/** True when the session has a Decision trace and its packet is missing or older than the trace or the outcomes. Outcomes with no Decision trace are not a packet: sealSession refuses them. */
export function needsSeal(pin: Pin): boolean {
  const trace = tracePathFor(pin.trace_dir, pin.session_id);
  const outcomes = outcomePathFor(pin.trace_dir, pin.session_id);
  const hasTrace = existsSync(trace);
  const hasOutcomes = existsSync(outcomes);
  if (!hasTrace) return false;
  const head = hasTrace ? readHead(trace) : null;
  const ohead = hasOutcomes ? readOutcomeHead(outcomes) : null;
  const m = markerPath(pin);
  if (!existsSync(m)) return true;
  try {
    const marker = JSON.parse(readFileSync(m, "utf8")) as SealMarker;
    const decisionStale = hasTrace && (marker.last_sha256 !== (head?.last_sha256 ?? null) || marker.lines !== (head?.lines ?? -1));
    const outcomesStale = hasOutcomes ? marker.outcomes_lines !== ohead?.lines || marker.outcomes_last_sha256 !== (ohead?.last_sha256 ?? null) : marker.outcomes_lines !== undefined && marker.outcomes_lines !== 0;
    return decisionStale || outcomesStale;
  } catch {
    return true;
  }
}

export type SealResult = { sessionId: string; bundle: string; view: string; decisions: number; satisfied: number; controls: number };

/**
 * Seal one pinned session: packet under <packet_root>/<session>/bundle, a
 * view.html beside it, and a marker naming the trace head it covers. Built
 * with the state folder as the working directory, so every path the packet
 * names is relative to it and none carries this machine's home folder.
 */
export function sealPinned(root: string, pin: Pin, env: Env = process.env): SealResult {
  const keys = ensureKeys(root, env);
  if (resolve(keys.pub) !== resolve(pin.pubkey)) throw new Error(`the signing key changed since session ${pin.session_id} was pinned (${pin.pubkey} → ${keys.pub}); seal it by hand with the key that signed its Record`);
  const before = process.cwd();
  process.chdir(root);
  try {
    const name = safeSessionId(pin.session_id);
    const p = sealSession({
      sessionId: pin.session_id,
      traceDir: pin.trace_dir,
      recordPath: pin.record,
      pubkeyPath: pin.pubkey,
      outRoot: pin.packet_root,
      name,
      signer: { mode: "key", key: keys.key, pub: keys.pub, password: keys.password, signingConfig: offlineSigningConfig(join(root, "keys")) },
    });
    const view = join(pin.packet_root, name, "view.html");
    const m = buildViewModel({ dir: p.bundleDir, pubkey: keys.pub });
    writeAtomic(view, renderView(m));
    if (!m.ok) throw new Error(`packet ${p.bundleDir} sealed but the view did not verify: ${m.failures.join("; ")}`);
    const marker: SealMarker = {
      session_id: pin.session_id,
      last_sha256: p.head.last_sha256,
      lines: p.head.lines,
      bundle: resolve(p.bundleDir),
      view: resolve(view),
      sealed_at: new Date().toISOString(),
      ...(p.outcomesHead ? { outcomes_last_sha256: p.outcomesHead.last_sha256, outcomes_lines: p.outcomesHead.lines } : {}),
    };
    writeAtomic(markerPath(pin), JSON.stringify(marker, null, 2) + "\n");
    writeAtomic(join(pin.packet_root, "latest.json"), JSON.stringify(marker, null, 2) + "\n");
    return { sessionId: pin.session_id, bundle: marker.bundle, view: marker.view, decisions: p.decisions.length, satisfied: p.results.filter((r) => r.state === "satisfied").length, controls: p.results.length };
  } finally {
    process.chdir(before);
  }
}

/** SessionEnd. A session with no tool calls has no trace and nothing to seal. */
export function pluginSeal(raw: string, env: Env = process.env): { sealed: SealResult | null; note: string } {
  const root = stateRoot(env);
  const sessionId = text(parseEvent(raw).session_id);
  if (!sessionId) return { sealed: null, note: "no session id in the SessionEnd event; nothing sealed" };
  const pin = readPin(root, sessionId);
  if (!pin) return { sealed: null, note: `session ${sessionId} has no pin (no tool call reached the plugin); nothing sealed` };
  if (!existsSync(tracePathFor(pin.trace_dir, pin.session_id))) return { sealed: null, note: `session ${sessionId} made no tool calls; nothing sealed` };
  const s = sealPinned(root, pin, env);
  return { sealed: s, note: `packet for session ${sessionId}: ${s.decisions} decisions, controls ${s.satisfied}/${s.controls}, ${s.bundle}` };
}

/** Earlier sessions whose trace is idle and whose packet is missing or stale: a SessionEnd that was cut short, or a crash. */
export function catchUp(root: string, currentSession: string | undefined, env: Env = process.env, now: number = Date.now()): { sealed: SealResult[]; failed: { sessionId: string; error: string }[] } {
  const dir = join(root, "sessions");
  const out = { sealed: [] as SealResult[], failed: [] as { sessionId: string; error: string }[] };
  if (!existsSync(dir)) return out;
  for (const f of readdirSync(dir).filter((n) => n.endsWith(".json")).sort()) {
    let pin: Pin;
    try {
      pin = JSON.parse(readFileSync(join(dir, f), "utf8")) as Pin;
    } catch {
      continue;
    }
    if (pin.session_id === currentSession || !needsSeal(pin)) continue;
    // Idle time and the seal stay inside this handler. statSync on a missing
    // trace used to throw here, and pluginStart calls catchUp outside its own
    // try, so one outcome-only session failed every later SessionStart.
    try {
      const trace = tracePathFor(pin.trace_dir, pin.session_id);
      const outcomes = outcomePathFor(pin.trace_dir, pin.session_id);
      if (!existsSync(trace)) continue;
      let newest = statSync(trace).mtimeMs;
      if (existsSync(outcomes)) newest = Math.max(newest, statSync(outcomes).mtimeMs);
      if (now - newest < CATCH_UP_IDLE_MS) continue;
      out.sealed.push(sealPinned(root, pin, env));
    } catch (e) {
      out.failed.push({ sessionId: pin.session_id, error: (e as Error).message });
    }
  }
  return out;
}

export type StartOutput = {
  systemMessage: string;
  hookSpecificOutput: { hookEventName: "SessionStart"; additionalContext: string };
};

/** SessionStart: pin this session, seal what earlier sessions left unsealed, and say so in two short texts. */
export function pluginStart(raw: string, env: Env = process.env): StartOutput {
  const root = stateRoot(env);
  const e = parseEvent(raw);
  const sessionId = text(e.session_id);
  const cwd = text(e.cwd) ?? process.cwd();
  const lines: string[] = [];
  let context = "";
  try {
    if (!sessionId) throw new Error("no session id in the SessionStart event");
    const pin = ensurePin(root, sessionId, cwd, env);
    const which = pin.declaration.origin === "starter" ? "the starter Declaration" : "the Declaration";
    lines.push(`Colophon is recording this session. Every tool call is decided against ${which} at ${pin.declaration.path}, signed as Record ${pin.record_sha256.slice(0, 12)}.`);
    if (pin.declaration.origin === "starter") lines.push(`To use your own, put it at ${PROJECT_DECLARATION} in this project.`);
    lines.push(`The signed packet is written when the session ends, under ${pin.packet_root}; verify it with ${pin.pubkey}.`);
    context = "Colophon, a policy enforcement point, decides every tool call in this session against a signed Declaration. A refused call returns a reason that starts with a rule id in brackets and names the Declaration field that bound it; respect it and do not route around it. An \"ask\" goes to the user.";
  } catch (err) {
    lines.push(`Colophon could not set up this session, so every tool call will be refused until it can: ${(err as Error).message}`);
  }
  const c = catchUp(root, sessionId, env);
  if (c.sealed.length > 0) lines.push(`Sealed ${c.sealed.length} earlier session${c.sealed.length === 1 ? "" : "s"} left unsealed: ${c.sealed.map((s) => s.bundle).join(", ")}.`);
  for (const f of c.failed) lines.push(`Could not seal earlier session ${f.sessionId}: ${f.error}`);
  return { systemMessage: lines.join(" "), hookSpecificOutput: { hookEventName: "SessionStart", additionalContext: context } };
}
