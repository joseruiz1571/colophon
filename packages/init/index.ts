/**
 * `colophon init`: draft a Declaration from the permissions already in Claude
 * Code's settings, so a first-time operator edits a draft instead of writing
 * YAML from nothing.
 *
 * The draft is unsigned intent and says so in its first lines. It decides
 * nothing: tool names come from the hook's own projection (`declaredToolName`,
 * the same function every live call goes through), so a name in the draft is
 * the name the gate will be asked about. Where a settings rule says something
 * a Declaration cannot hold (a shell command prefix, a single file, a path
 * outside the project, a whole MCP server), the rule is not carried over and
 * the draft lists it at the end, marked WIDER when the draft permits what the
 * settings restricted and NARROWER when it refuses or asks for what the
 * settings permitted. Mapping rules are recorded in DECISIONS.md (D41).
 *
 * Settings format (Claude Code settings reference, read 2026-12-06): each file
 * may carry `permissions.{allow, ask, deny}` as lists of `Tool` or
 * `Tool(specifier)` strings, `permissions.defaultMode`, and
 * `permissions.additionalDirectories`. Rules from every file are merged;
 * deny wins over ask, ask over allow.
 */
import { randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";
import { declaredToolName } from "../hook/index.ts";
import { redactString } from "../normalize/decision.ts";

export type SettingsLevel = "user" | "project" | "local";
export type RuleList = "allow" | "ask" | "deny";

type Permissions = { allow?: unknown; ask?: unknown; deny?: unknown; defaultMode?: unknown; additionalDirectories?: unknown };
export type SettingsSource = { level: SettingsLevel; label: string; found: boolean; permissions?: Permissions };

export type PermissionRule = { raw: string; claudeTool: string; specifier?: string; list: RuleList; source: string };

/** A rule the Declaration does not hold. `wider`: the draft permits what the rule restricted. `narrower`: the draft refuses or asks for what the rule permitted. */
export type Unmapped = { rule: string; list: RuleList | "setting"; source: string; effect: "wider" | "narrower" | "same"; reason: string };

export type DraftTool = { name: string; data_access: "none" | "read" | "write"; data_classes: string[]; destinations?: string[]; requires_approval: boolean; why: string[] };
export type WritePath = { path: string; why: string };

export type Draft = {
  id: string;
  name: string;
  owner: string;
  date: string;
  reviewDue: string;
  sources: SettingsSource[];
  ruleCount: number;
  tools: DraftTool[];
  writePaths: WritePath[];
  notDeclared: { name: string; why: string }[];
  unmapped: Unmapped[];
};

export type InitOptions = {
  /** The project whose `.claude/settings.json` and `.claude/settings.local.json` are read. */
  projectDir: string;
  /** User-level settings file, or null to skip it. */
  userSettings: string | null;
  /** How the user settings file is named in the draft (never an absolute home path). */
  userLabel?: string;
  owner?: string;
  name?: string;
  id?: string;
  today?: Date;
};

const DATA_CLASS = "internal";
const REVIEW_DAYS = 90;
/** Tools Claude Code offers in every session. A session that never names them in settings still uses them, so the draft always considers them. */
const BASELINE = ["fs.read", "fs.write", "shell.exec", "net.fetch", "net.search"] as const;
const FAMILY_LABEL: Record<string, string> = {
  "fs.read": "Read, Glob, Grep",
  "fs.write": "Edit, Write, MultiEdit, NotebookEdit",
  "shell.exec": "Bash",
  "net.fetch": "WebFetch",
  "net.search": "WebSearch",
};

function readSettingsFile(path: string): Permissions | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(path, "utf8"));
  } catch (e) {
    throw new Error(`${path}: not valid JSON (${(e as Error).message})`);
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error(`${path}: settings must be a JSON object`);
  const p = (parsed as { permissions?: unknown }).permissions;
  if (p === undefined) return {};
  if (p === null || typeof p !== "object" || Array.isArray(p)) throw new Error(`${path}: permissions must be an object`);
  return p as Permissions;
}

/** Read the three settings levels Claude Code merges for a project. A missing file is reported, not an error; a malformed one is. */
export function readSources(o: InitOptions): SettingsSource[] {
  const files: { level: SettingsLevel; path: string | null; label: string }[] = [
    { level: "user", path: o.userSettings, label: o.userLabel ?? o.userSettings ?? "user settings (skipped)" },
    { level: "project", path: join(o.projectDir, ".claude", "settings.json"), label: ".claude/settings.json" },
    { level: "local", path: join(o.projectDir, ".claude", "settings.local.json"), label: ".claude/settings.local.json" },
  ];
  return files.map((f) => {
    if (!f.path || !existsSync(f.path)) return { level: f.level, label: f.label, found: false };
    return { level: f.level, label: f.label, found: true, permissions: readSettingsFile(f.path) };
  });
}

/** Comments in the draft echo the operator's own rules; a credential pasted into one is committed, not copied (the shared pattern, D30). */
function echo(raw: string): string {
  return redactString(raw).replace(/[\r\n]+/g, " ");
}

export function parseRule(raw: string, list: RuleList, source: string): PermissionRule | null {
  const m = /^([^()\s]+)(?:\(([\s\S]*)\))?$/.exec(raw.trim());
  if (!m) return null;
  const spec = m[2]?.trim();
  return { raw: raw.trim(), claudeTool: m[1]!, specifier: spec && spec !== "*" ? spec : undefined, list, source };
}

function isoDate(d: Date): string {
  return d.toISOString().slice(0, 10);
}

function draftName(o: InitOptions): string {
  const base = (o.name ?? basename(resolve(o.projectDir))).toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^[^a-z0-9]+/, "").replace(/-+$/, "");
  return base.length > 0 ? base : "claude-session";
}

/**
 * A write specifier becomes a sandbox directory only when it names one
 * project-relative directory exactly (`src/**`, `./src/`, `src/`), because the
 * sandbox admits whole directories and nothing else. Anything that would have
 * to be widened to fit is left out and reported.
 */
export function writePathOf(spec: string): { path: string } | { reason: string } {
  let s = spec.trim();
  if (s.startsWith("//") || s.startsWith("~")) return { reason: "a path outside the project; an absolute or home path would tie the signed Record to one machine" };
  if (s.startsWith("/")) return { reason: "a path relative to the settings file; check where it points and add the directory by hand" };
  while (s.startsWith("./")) s = s.slice(2);
  const m = /^([A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*)\/(?:\*\*)?$/.exec(s);
  if (m && !m[1]!.split("/").some((seg) => seg === ".." || seg === ".")) return { path: `${m[1]}/` };
  if (s === "" || s === "**" || s === "." || s === "./**") return { reason: "the whole project; the sandbox needs named directories" };
  if (/[*?[\]{}]/.test(s)) return { reason: "a glob the sandbox cannot hold exactly (it admits whole directories only)" };
  return { reason: "a single file; the sandbox admits whole directories only" };
}

function hostOf(spec: string): string | null {
  const m = /^domain:([A-Za-z0-9.-]+)$/.exec(spec.trim());
  return m ? m[1]!.toLowerCase() : null;
}

export function draftDeclaration(sources: SettingsSource[], o: InitOptions): Draft {
  const today = o.today ?? new Date();
  const due = new Date(today.getTime() + REVIEW_DAYS * 86_400_000);
  const unmapped: Unmapped[] = [];
  const rules: PermissionRule[] = [];
  let defaultMode: { mode: string; source: string } | undefined;

  for (const s of sources) {
    const p = s.permissions;
    if (!p) continue;
    for (const list of ["allow", "ask", "deny"] as const) {
      const entries = p[list];
      if (entries === undefined) continue;
      if (!Array.isArray(entries)) {
        unmapped.push({ rule: `permissions.${list}`, list, source: s.label, effect: list === "deny" ? "wider" : "narrower", reason: "not a list; ignored" });
        continue;
      }
      for (const e of entries) {
        const r = typeof e === "string" ? parseRule(e, list, s.label) : null;
        if (r) rules.push(r);
        else unmapped.push({ rule: typeof e === "string" ? echo(e) : JSON.stringify(e), list, source: s.label, effect: list === "deny" ? "wider" : "narrower", reason: "not a permission rule Colophon can read" });
      }
    }
    if (typeof p.defaultMode === "string") defaultMode = { mode: p.defaultMode, source: s.label }; // later levels override earlier ones
    if (Array.isArray(p.additionalDirectories)) {
      for (const d of p.additionalDirectories) unmapped.push({ rule: `additionalDirectories: ${echo(String(d))}`, list: "setting", source: s.label, effect: "narrower", reason: "a directory outside the project; the sandbox holds project-relative directories" });
    }
  }

  // Group by the name the hook will ask the gate about.
  const groups = new Map<string, PermissionRule[]>();
  for (const name of BASELINE) groups.set(name, []);
  for (const r of rules) {
    if (r.claudeTool.startsWith("mcp__")) {
      const parts = r.claudeTool.split("__").filter((x) => x.length > 0);
      if (parts.length < 3 || parts.at(-1) === "*" || r.specifier) {
        unmapped.push({ rule: echo(r.raw), list: r.list, source: r.source, effect: r.list === "deny" ? "same" : "narrower", reason: r.list === "deny" ? "names a whole MCP server or a pattern; the draft declares no tool from it, so the gate refuses them all" : "names a whole MCP server or a pattern; a Declaration lists tools one by one: add each as mcp.<server>.<tool>" });
        continue;
      }
    }
    const name = declaredToolName(r.claudeTool);
    if (!groups.has(name)) groups.set(name, []);
    groups.get(name)!.push(r);
  }

  const acceptEdits = defaultMode?.mode === "acceptEdits";
  if (defaultMode && !["default", "acceptEdits"].includes(defaultMode.mode)) {
    unmapped.push({ rule: `defaultMode: ${echo(defaultMode.mode)}`, list: "setting", source: defaultMode.source, effect: "narrower", reason: "a session mode, not a permission; the draft keeps Claude Code's default prompts" });
  }

  const tools: DraftTool[] = [];
  const notDeclared: Draft["notDeclared"] = [];
  const writePaths: WritePath[] = [];
  const cite = (r: PermissionRule) => `${r.list}: ${echo(r.raw)} (${r.source})`;

  const ordered = [...BASELINE, ...[...groups.keys()].filter((n) => !(BASELINE as readonly string[]).includes(n)).sort()];
  for (const name of ordered) {
    const rs = groups.get(name) ?? [];
    const whole = (l: RuleList) => rs.find((r) => !r.specifier && r.list === l);
    const specs = rs.filter((r) => r.specifier);
    const deny = whole("deny");
    const label = FAMILY_LABEL[name];

    if (deny) {
      notDeclared.push({ name, why: `denied outright by ${cite(deny)}; not declared, so the gate refuses it` });
      for (const r of rs) if (r !== deny) unmapped.push({ rule: echo(r.raw), list: r.list, source: r.source, effect: "same", reason: `the tool is denied outright by ${echo(deny.raw)}` });
      continue;
    }
    const allow = whole("allow");
    const ask = whole("ask");
    const why: string[] = [];
    const baseline = (BASELINE as readonly string[]).includes(name);
    if (!baseline && !allow && !ask) {
      // A tool named only with specifiers: Claude Code would ask; declaring it from a fragment would guess.
      for (const r of specs) unmapped.push({ rule: echo(r.raw), list: r.list, source: r.source, effect: r.list === "deny" ? "same" : "narrower", reason: `a specifier on ${r.claudeTool}; the draft does not declare ${name}, so the gate refuses it` });
      continue;
    }

    if (name === "fs.read") {
      const approval = Boolean(ask);
      why.push(ask ? `${cite(ask)}, so every call asks` : allow ? `${cite(allow)}, so calls run without asking` : "Claude Code reads without asking, so the draft allows reads");
      for (const r of specs) {
        if (r.list === "allow") unmapped.push({ rule: echo(r.raw), list: r.list, source: r.source, effect: "same", reason: "reads are already allowed; the gate does not check read paths" });
        else unmapped.push({ rule: echo(r.raw), list: r.list, source: r.source, effect: approval && r.list === "ask" ? "same" : "wider", reason: "the gate does not check read paths, so this rule is NOT enforced by the Record" });
      }
      tools.push({ name, data_access: "read", data_classes: [DATA_CLASS], requires_approval: approval, why });
      continue;
    }

    if (name === "fs.write") {
      let allowPaths = 0;
      let askPaths = 0;
      for (const r of specs) {
        if (r.list === "deny") {
          unmapped.push({ rule: echo(r.raw), list: r.list, source: r.source, effect: "wider", reason: "the sandbox admits directories and cannot exclude a path inside one; NOT enforced by the Record" });
          continue;
        }
        const p = writePathOf(r.specifier!);
        if ("path" in p) {
          if (!writePaths.some((w) => w.path === p.path)) writePaths.push({ path: p.path, why: cite(r) });
          if (r.list === "allow") allowPaths++;
          else askPaths++;
        } else unmapped.push({ rule: echo(r.raw), list: r.list, source: r.source, effect: "narrower", reason: p.reason });
      }
      let approval = true;
      if (ask) why.push(`${cite(ask)}, so every call asks`);
      else if (allow || acceptEdits) {
        approval = false;
        why.push(allow ? `${cite(allow)}, so calls run without asking` : `defaultMode acceptEdits (${defaultMode!.source}), so edits run without asking`);
      } else if (allowPaths > 0 && askPaths === 0) {
        approval = false;
        why.push("allowed inside the directories your allow rules name; the sandbox refuses writes anywhere else");
      } else if (allowPaths > 0) why.push("asks: your rules allow some directories and ask for others, and a Declaration has one approval setting per tool");
      else why.push("asks: Claude Code asks before edits when no rule allows them");
      if (writePaths.length === 0) why.push("sandbox.write_paths is empty, so every write is refused until you name directories");
      tools.push({ name, data_access: "write", data_classes: [DATA_CLASS], requires_approval: approval, why });
      continue;
    }

    if (name === "net.fetch") {
      const allowHosts: string[] = [];
      const askHosts: string[] = [];
      const denies: PermissionRule[] = [];
      for (const r of specs) {
        const h = hostOf(r.specifier!);
        if (r.list === "deny") denies.push(r);
        else if (!h) unmapped.push({ rule: echo(r.raw), list: r.list, source: r.source, effect: "narrower", reason: "only domain:<host> fetch rules are carried" });
        else if (allow) unmapped.push({ rule: echo(r.raw), list: r.list, source: r.source, effect: "same", reason: "every fetch is already allowed by a whole-tool rule" });
        else (r.list === "allow" ? allowHosts : askHosts).push(h);
      }
      const hosts = [...new Set([...allowHosts, ...askHosts])].sort();
      const destinations = hosts.flatMap((h) => [`https://${h}`, `https://${h}/*`]);
      let approval = true;
      if (ask) why.push(`${cite(ask)}, so every call asks`);
      else if (allow) {
        approval = false;
        why.push(`${cite(allow)}; no destinations, so any URL is fetched without asking`);
      } else if (allowHosts.length > 0 && askHosts.length === 0) {
        approval = false;
        why.push("allowed to the hosts your domain: rules name; the gate refuses every other host");
      } else if (hosts.length > 0) why.push("asks: your rules mix allowed and asked hosts, and a Declaration has one approval setting per tool");
      else why.push("asks: Claude Code asks before a fetch when no rule allows it");
      for (const r of denies) {
        const h = hostOf(r.specifier!);
        const enforced = destinations.length > 0 && h !== null && !hosts.includes(h);
        unmapped.push({ rule: echo(r.raw), list: r.list, source: r.source, effect: enforced ? "same" : "wider", reason: enforced ? "already refused: the host is not among the destinations" : "a Declaration cannot exclude a destination; NOT enforced by the Record" });
      }
      tools.push({ name, data_access: "none", data_classes: [], ...(destinations.length > 0 ? { destinations } : {}), requires_approval: approval, why });
      continue;
    }

    // shell.exec, net.search, MCP tools, and any other tool a whole rule names.
    const approval = Boolean(ask) || !allow;
    why.push(ask ? `${cite(ask)}, so every call asks` : allow ? `${cite(allow)}, so calls run without asking` : `asks: Claude Code asks before ${label ?? name} when no rule allows it`);
    if (name === "shell.exec") why.push("the gate cannot parse shell, so Bash is bounded only by requires_approval");
    if (!baseline) why.push("data_access none: the hook sends no path or label for this tool; review what it can reach");
    for (const r of specs) {
      const effect = r.list === "deny" ? "wider" : allow ? "same" : "narrower";
      const reason = r.list === "deny" ? `a Declaration cannot refuse one form of ${r.claudeTool}; NOT enforced by the Record` : allow ? "already allowed by a whole-tool rule" : `the Declaration cannot match ${r.claudeTool} specifiers, so every call asks`;
      unmapped.push({ rule: echo(r.raw), list: r.list, source: r.source, effect, reason });
    }
    tools.push({ name, data_access: "none", data_classes: [], requires_approval: approval, why });
  }

  return {
    id: o.id ?? randomUUID(),
    name: draftName(o),
    owner: o.owner ?? "",
    date: isoDate(today),
    reviewDue: isoDate(due),
    sources,
    ruleCount: rules.length,
    tools,
    writePaths,
    notDeclared,
    unmapped,
  };
}

const q = (s: string) => JSON.stringify(s);
const flow = (a: string[]) => `[${a.map(q).join(", ")}]`;

/** The draft as YAML with its reasons as comments. Comments never reach the Record: `record build` parses the YAML and drops them. */
export function renderDraft(d: Draft): string {
  const L: string[] = [];
  L.push(`# DRAFT Colophon Declaration, written by \`colophon init\` on ${d.date}.`);
  L.push("#");
  L.push("# This is unsigned intent, not a Record, and nobody has reviewed it.");
  L.push("# It was drafted from Claude Code settings by a program that cannot know");
  L.push("# what this agent should be allowed to do. Read every line, change what");
  L.push("# is wrong, and only then build and sign it. Signing it is your statement");
  L.push("# that this is what the agent may do.");
  L.push("#");
  L.push("#   colophon declare validate <this file>");
  L.push("#   colophon record build <this file> --out <dir>");
  L.push("#   colophon record sign <dir>/<name>.record.json --key <cosign.key>");
  L.push("#");
  L.push("# Drafted from:");
  const w = Math.max(...d.sources.map((s) => s.label.length));
  for (const s of d.sources) {
    const n = s.permissions ? (["allow", "ask", "deny"] as const).reduce((a, l) => a + (Array.isArray(s.permissions![l]) ? (s.permissions![l] as unknown[]).length : 0), 0) : 0;
    L.push(`#   ${s.level.padEnd(8)}${s.label.padEnd(w)}  ${s.found ? `${n} rule${n === 1 ? "" : "s"}` : "not found"}`);
  }
  L.push("#");
  L.push("# Each tool says above it why it was drafted that way. Rules a Declaration");
  L.push("# cannot hold are listed at the end; those marked WIDER are ones this draft");
  L.push("# does not enforce. Any tool not listed is refused (COL-GATE-UNKNOWN-TOOL),");
  L.push("# including Claude Code tools your settings never name.");
  L.push("");
  L.push(`id: ${q(d.id)}`);
  L.push(`name: ${q(d.name)}`);
  L.push(d.owner ? `owner: ${q(d.owner)}` : `owner: ""  # TODO: the accountable person or team; declare validate refuses it empty`);
  L.push("risk_tier: medium  # review: low, medium, high or critical");
  L.push("autonomy_level: L3  # review: L0 to L5, defined in packages/schema/declaration.schema.json");
  L.push("tools:");
  for (const t of d.tools) {
    const label = FAMILY_LABEL[t.name];
    L.push(`  # ${t.name}${label ? ` (${label})` : ""}`);
    for (const y of t.why) L.push(`  #   ${y}`);
    L.push(`  - name: ${t.name}`);
    L.push(`    data_access: ${t.data_access}`);
    L.push(`    data_classes: ${flow(t.data_classes)}`);
    if (t.destinations) L.push(`    destinations: ${flow(t.destinations)}`);
    if (t.requires_approval) L.push("    requires_approval: true");
  }
  if (d.notDeclared.length > 0) {
    L.push("  # Not declared:");
    for (const n of d.notDeclared) L.push(`  #   ${n.name}: ${n.why}`);
  }
  L.push(`data_classes: ${flow([DATA_CLASS])}  # review: every class any tool may touch`);
  L.push("sandbox:");
  if (d.writePaths.length === 0) L.push("  write_paths: []  # TODO: name the directories the agent may write, e.g. [\"src/\", \"tests/\"]");
  else {
    L.push("  write_paths:");
    for (const p of d.writePaths) L.push(`    - ${q(p.path)}  # ${p.why}`);
  }
  L.push("max_scopes: []");
  L.push("kill_switch:");
  L.push("  available: true");
  L.push(`  mechanism: ${q("delete or rotate the Record's signature: the hook binds the Record on every call and denies everything once it no longer verifies")}`);
  L.push(`review_due: ${q(d.reviewDue)}  # ${REVIEW_DAYS} days from the draft; after it the gate denies every call`);
  L.push("control_mappings:  # review: carried from the claude-coder example, not derived from your settings");
  L.push(`  - { control_id: "LLM06", framework: OWASP-LLM-TOP10 }`);
  L.push(`  - { control_id: "MANAGE-2.2", framework: NIST-AI-RMF }`);
  L.push("defaults:");
  L.push(`  data_class: ${DATA_CLASS}  # the operator's label for every call; Claude Code never labels one`);
  L.push("");
  L.push("# Not carried over");
  if (d.unmapped.length === 0) L.push("#   none: every rule in the settings was carried into the tools above.");
  const rank = { wider: 0, narrower: 1, same: 2 } as const;
  const tag = { wider: "WIDER   ", narrower: "NARROWER", same: "same    " } as const;
  for (const u of [...d.unmapped].sort((a, b) => rank[a.effect] - rank[b.effect])) {
    L.push(`#   ${tag[u.effect]} ${u.list}: ${u.rule} (${u.source})`);
    L.push(`#            ${u.reason}`);
  }
  L.push("");
  return L.join("\n");
}

/** One line per tool for the terminal. */
export function summarize(d: Draft): string[] {
  const lines = d.tools.map((t) => `  ${t.name}: ${t.requires_approval ? "ask" : "allow"}${t.destinations ? ` (${t.destinations.length / 2} host${t.destinations.length === 2 ? "" : "s"})` : ""}${t.name === "fs.write" ? ` in ${d.writePaths.length ? d.writePaths.map((p) => p.path).join(", ") : "no directories (every write refused)"}` : ""}`);
  const wider = d.unmapped.filter((u) => u.effect === "wider").length;
  lines.push(`  not carried over: ${d.unmapped.length} rule${d.unmapped.length === 1 ? "" : "s"}${wider ? `, ${wider} of them WIDER in the draft than in your settings` : ""}`);
  return lines;
}
