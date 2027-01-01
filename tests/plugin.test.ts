/**
 * Colophon as a Claude Code plugin (SPEC F17). Each test name starts with the
 * claim id it backs. The end-to-end tests run the real wrapper script with
 * Claude Code's hook events on stdin, as Claude Code does, in an empty state
 * folder and a scratch project. cosign and opa must be on the path.
 */
import { describe, expect, setDefaultTimeout, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import YAML from "yaml";
import { verifyBlob } from "../packages/bundle/sign.ts";
import { verifyBundle } from "../packages/bundle/verify.ts";
import { outcomePathFor, tracePathFor } from "../packages/hook/index.ts";
import { catchUp, markerPath, pinPath, projectSlug, readPin, STARTER_PATH, type Pin } from "../packages/plugin/index.ts";
import { readTrace, verifyTrace } from "../packages/trace/trace.ts";
import { validateDeclaration } from "../packages/schema/validate.ts";

// Each test spawns the wrapper, bun, opa and cosign per call; seconds, not milliseconds.
setDefaultTimeout(120_000);

const ROOT = resolve(import.meta.dir, "..");
const WRAPPER = join(ROOT, "plugin", "bin", "colophon-plugin.sh");
const STAMP = join(ROOT, "node_modules", ".colophon-plugin-installed");

type Run = { status: number | null; stdout: string; stderr: string };

function wrapper(mode: string, event: unknown, env: Record<string, string>, pluginRoot = ROOT): Run {
  const r = spawnSync("/bin/sh", [join(pluginRoot, "plugin", "bin", "colophon-plugin.sh"), mode, env["CLAUDE_PLUGIN_DATA"] ?? ""], {
    input: typeof event === "string" ? event : JSON.stringify(event),
    encoding: "utf8",
    env: { ...(process.env as Record<string, string>), CLAUDE_PLUGIN_ROOT: pluginRoot, ...env },
    timeout: 120_000,
  });
  return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

function decisionOf(r: Run): { decision: string; reason: string } {
  const o = JSON.parse(r.stdout.trim()) as { hookSpecificOutput: { permissionDecision: string; permissionDecisionReason: string } };
  return { decision: o.hookSpecificOutput.permissionDecision, reason: o.hookSpecificOutput.permissionDecisionReason };
}

/** A fresh state folder and a scratch project with the usual layout. */
function scratch(): { data: string; project: string; env: Record<string, string> } {
  const base = mkdtempSync(join(tmpdir(), "colophon-plugin-"));
  const data = join(base, "data");
  const project = join(base, "acme-app");
  mkdirSync(join(project, "src"), { recursive: true });
  writeFileSync(join(project, "src", "index.ts"), "export {};\n");
  return { data, project, env: { CLAUDE_PLUGIN_DATA: data } };
}

function ev(session: string, cwd: string, tool: string, input: Record<string, unknown>) {
  return { session_id: session, cwd, hook_event_name: "PreToolUse", tool_name: tool, tool_input: input, tool_use_id: `toolu_${tool}` };
}

/** The dependency stamp the wrapper's hook mode requires: write it the way `start` does, without running an install. */
function ensureStamp(): void {
  if (!existsSync(STAMP)) writeFileSync(STAMP, "test");
}

describe("S87 the plugin is one install", () => {
  test("S87 manifest, marketplace and hooks wire SessionStart, PreToolUse (every tool) and SessionEnd through the wrapper", () => {
    const plugin = JSON.parse(readFileSync(join(ROOT, ".claude-plugin", "plugin.json"), "utf8"));
    const market = JSON.parse(readFileSync(join(ROOT, ".claude-plugin", "marketplace.json"), "utf8"));
    expect(plugin.name).toBe("colophon");
    expect(market.plugins.map((p: { name: string; source: string }) => `${p.name}@${p.source}`)).toEqual(["colophon@./"]);
    const hooks = JSON.parse(readFileSync(join(ROOT, plugin.hooks), "utf8")).hooks;
    expect(Object.keys(hooks).sort()).toEqual(["PostToolUse", "PostToolUseFailure", "PreToolUse", "SessionEnd", "SessionStart"]);
    expect(hooks.PreToolUse[0].matcher).toBe("");
    for (const [event, mode] of [["SessionStart", "start"], ["PreToolUse", "hook"], ["SessionEnd", "seal"]] as const) {
      const h = hooks[event][0].hooks[0];
      expect(h.type).toBe("command");
      expect(h.command).toBe(`sh "\${CLAUDE_PLUGIN_ROOT}/plugin/bin/colophon-plugin.sh" ${mode} "\${CLAUDE_PLUGIN_DATA}"`);
    }
    for (const event of ["PostToolUse", "PostToolUseFailure"] as const) {
      const h = hooks[event][0].hooks[0];
      expect(h.type).toBe("command");
      expect(h.command).toBe(`sh "\${CLAUDE_PLUGIN_ROOT}/plugin/bin/colophon-plugin.sh" outcome "\${CLAUDE_PLUGIN_DATA}"`);
    }
    expect(hooks.PreToolUse[0].hooks[0].timeout).toBe(30);
    // Claude Code gives SessionEnd hooks 1.5 s unless a hook asks for more; sealing needs more.
    expect(hooks.SessionEnd[0].hooks[0].timeout).toBeGreaterThanOrEqual(30);
  });

  test("S87 the starter Declaration is valid and signs clean", () => {
    const decl = YAML.parse(readFileSync(STARTER_PATH, "utf8"));
    expect(validateDeclaration(decl).ok).toBe(true);
    for (const t of ["fs.read", "fs.write", "shell.exec", "net.fetch", "todowrite", "task"]) expect(decl.tools.some((x: { name: string }) => x.name === t)).toBe(true);
    expect(decl.sandbox.write_paths).not.toContain(".colophon/");
  });
});

describe("S88 first session in a project, from nothing", () => {
  test("S88 SessionStart makes a key pair, a starter copy, a signed Record and a pin, and says so", () => {
    ensureStamp();
    const { data, project, env } = scratch();
    const r = wrapper("start", { session_id: "plug-0001", cwd: project, hook_event_name: "SessionStart", source: "startup" }, env);
    expect(r.status).toBe(0);
    const out = JSON.parse(r.stdout.trim());
    expect(out.systemMessage).toContain("Colophon is recording this session");
    expect(out.systemMessage).toContain("starter Declaration");
    expect(out.hookSpecificOutput.hookEventName).toBe("SessionStart");
    expect((statSync(join(data, "keys", "cosign.key")).mode & 0o777).toString(8)).toBe("600");
    const pin = readPin(data, "plug-0001") as Pin;
    expect(pin.declaration.origin).toBe("starter");
    const copy = YAML.parse(readFileSync(pin.declaration.path, "utf8"));
    const starter = YAML.parse(readFileSync(STARTER_PATH, "utf8"));
    expect(copy.id).not.toBe(starter.id);
    const days = (Date.parse(copy.review_due) - Date.now()) / 86_400_000;
    expect(days).toBeGreaterThan(88);
    expect(days).toBeLessThan(91);
    verifyBlob({ blob: pin.record, bundle: pin.record.replace(/\.record\.json$/, ".record.sigstore.json"), pubkey: pin.pubkey });
    // Nothing is written into the project.
    expect(readdirSync(project).sort()).toEqual(["src"]);
  });
});

describe("S89 every tool call is decided against the pinned Record", () => {
  test("S89 the starter's verdicts through the wrapper, one process per call, into a chained trace", () => {
    ensureStamp();
    const { data, project, env } = scratch();
    const s = "plug-0002";
    const calls: [string, Record<string, unknown>, string, string][] = [
      ["Read", { file_path: join(project, "src", "index.ts") }, "allow", "COL-GATE-ALLOW"],
      ["Edit", { file_path: join(project, "src", "index.ts"), old_string: "a", new_string: "b" }, "allow", "COL-GATE-ALLOW"],
      ["Write", { file_path: join(project, "README.md"), content: "x" }, "deny", "COL-GATE-SANDBOX"],
      ["Write", { file_path: join(project, ".colophon", "declaration.yaml"), content: "x" }, "deny", "COL-GATE-SANDBOX"],
      ["Bash", { command: "ls" }, "ask", "COL-GATE-APPROVAL"],
      ["WebFetch", { url: "https://docs.example/a", prompt: "p" }, "ask", "COL-GATE-APPROVAL"],
      ["WebFetch", { url: "http://docs.example/a", prompt: "p" }, "deny", "COL-GATE-DESTINATION"],
      ["TodoWrite", { todos: [] }, "allow", "COL-GATE-ALLOW"],
      ["mcp__crm__export_all", { table: "customers" }, "deny", "COL-GATE-UNKNOWN-TOOL"],
    ];
    const got = calls.map(([tool, input]) => {
      const r = wrapper("hook", ev(s, project, tool, input), env);
      expect(r.status).toBe(0);
      return decisionOf(r);
    });
    expect(got.map((g) => g.decision)).toEqual(calls.map((c) => c[2]));
    for (const [i, g] of got.entries()) expect(g.reason.startsWith(`[${calls[i]![3]}]`)).toBe(true);
    const pin = readPin(data, s) as Pin;
    const trace = tracePathFor(pin.trace_dir, s);
    expect(verifyTrace(trace).ok).toBe(true);
    const d = readTrace(trace);
    expect(d.map((x) => x.rule_ids[0])).toEqual(calls.map((c) => c[3]));
    expect(new Set(d.map((x) => x.record_sha256))).toEqual(new Set([pin.record_sha256]));
    expect(existsSync(join(pin.trace_dir, `${s}.selftest.json`))).toBe(true);
  });

  test("S89 a project Declaration wins over the starter, and a mid-session edit does not move the session's Record", () => {
    ensureStamp();
    const { data, project, env } = scratch();
    mkdirSync(join(project, ".colophon"));
    const decl = YAML.parse(readFileSync(STARTER_PATH, "utf8"));
    decl.name = "acme-app";
    decl.review_due = new Date(Date.now() + 30 * 86_400_000).toISOString().slice(0, 10);
    decl.sandbox.write_paths = ["src/"];
    writeFileSync(join(project, ".colophon", "declaration.yaml"), YAML.stringify(decl));
    expect(decisionOf(wrapper("hook", ev("plug-0003", project, "Write", { file_path: join(project, "src", "a.ts"), content: "x" }), env)).decision).toBe("allow");
    const pin = readPin(data, "plug-0003") as Pin;
    expect(pin.declaration.origin).toBe("project");
    decl.sandbox.write_paths = ["docs/"];
    writeFileSync(join(project, ".colophon", "declaration.yaml"), YAML.stringify(decl));
    expect(decisionOf(wrapper("hook", ev("plug-0003", project, "Write", { file_path: join(project, "src", "b.ts"), content: "x" }), env)).decision).toBe("allow");
    expect((readPin(data, "plug-0003") as Pin).record).toBe(pin.record);
    expect(decisionOf(wrapper("hook", ev("plug-0004", project, "Write", { file_path: join(project, "src", "c.ts"), content: "x" }), env)).decision).toBe("deny");
    expect((readPin(data, "plug-0004") as Pin).record).not.toBe(pin.record);
  });
});

describe("S90 fail closed in front of the gate", () => {
  function fakeRoot(main: string | null, stamp: boolean): string {
    const root = mkdtempSync(join(tmpdir(), "colophon-fakeroot-"));
    mkdirSync(join(root, "plugin", "bin"), { recursive: true });
    cpSync(WRAPPER, join(root, "plugin", "bin", "colophon-plugin.sh"));
    if (main !== null) {
      mkdirSync(join(root, "packages", "cli"), { recursive: true });
      writeFileSync(join(root, "packages", "cli", "main.ts"), main);
    }
    if (stamp) {
      mkdirSync(join(root, "node_modules"), { recursive: true });
      writeFileSync(join(root, "node_modules", ".colophon-plugin-installed"), "x");
    }
    return root;
  }
  const event = ev("plug-fc", "/tmp", "Write", { file_path: "/tmp/x", content: "x" });

  test("S90 no bun, no dependencies, a crash, and an answer that is not a decision each deny", () => {
    const home = mkdtempSync(join(tmpdir(), "colophon-home-"));
    const bare = fakeRoot("", true);
    const noBun = spawnSync("/bin/sh", [join(bare, "plugin", "bin", "colophon-plugin.sh"), "hook", ""], { input: JSON.stringify(event), encoding: "utf8", env: { PATH: "/nonexistent", HOME: home, CLAUDE_PLUGIN_ROOT: bare } });
    expect(noBun.status).toBe(0);
    expect(decisionOf({ status: 0, stdout: noBun.stdout, stderr: "" })).toEqual({ decision: "deny", reason: expect.stringContaining("[COL-GATE-OPA-ERROR] policy: colophon plugin cannot run: bun is not installed") });
    const cases: [string | null, boolean, string][] = [
      ["", false, "dependencies are not installed"],
      ["process.exit(1);", true, "exited without a decision"],
      ["throw new Error('boom');", true, "exited without a decision"],
      ["console.log('ok');", true, "answered without a decision"],
      ["", true, "answered without a decision"],
    ];
    for (const [main, stamp, words] of cases) {
      const root = fakeRoot(main, stamp);
      const r = wrapper("hook", event, { CLAUDE_PLUGIN_DATA: join(root, "data") }, root);
      expect(r.status).toBe(0);
      const d = decisionOf(r);
      expect(d.decision).toBe("deny");
      expect(d.reason).toContain(words);
    }
  });

  test("S90 a session that cannot get a Record is refused by the gate's fail-closed path, and the refusal is traced", () => {
    ensureStamp();
    const { data, project, env } = scratch();
    writeFileSync(join(project, "broken.yaml"), "name: not-a-declaration\n");
    const r = wrapper("hook", ev("plug-0005", project, "Read", { file_path: join(project, "src", "index.ts") }), { ...env, COLOPHON_DECLARATION: "broken.yaml" });
    const d = decisionOf(r);
    expect(d.decision).toBe("deny");
    expect(d.reason).toContain("[COL-GATE-OPA-ERROR]");
    expect(d.reason).toContain("no Record for this session");
    const trace = tracePathFor(join(data, "projects", projectSlug(project), "trace"), "plug-0005");
    const line = readTrace(trace)[0]!;
    expect(line.effect).toBe("deny");
    expect(line.rule_ids).toEqual(["COL-GATE-OPA-ERROR"]);
    expect(existsSync(pinPath(data, "plug-0005"))).toBe(false);
  });
});

describe("S91 SessionEnd seals a packet a stranger can verify", () => {
  test("S91 seal writes a verified packet, a view and a marker, and the packet names no path of this machine's state folder", () => {
    ensureStamp();
    const { data, project, env } = scratch();
    const s = "plug-0006";
    for (const [tool, input] of [["Read", { file_path: join(project, "src", "index.ts") }], ["Write", { file_path: join(project, "README.md"), content: "x" }], ["Bash", { command: "git push" }]] as const) wrapper("hook", ev(s, project, tool, input), env);
    const r = wrapper("seal", { session_id: s, cwd: project, hook_event_name: "SessionEnd", reason: "prompt_input_exit" }, env);
    expect(r.status).toBe(0);
    expect(r.stdout).toMatch(/^SIGNATURE: /m);
    const pin = readPin(data, s) as Pin;
    const marker = JSON.parse(readFileSync(markerPath(pin), "utf8"));
    const v = verifyBundle({ dir: marker.bundle, pubkey: pin.pubkey });
    expect(v.failures).toEqual([]);
    expect(v.ok).toBe(true);
    const cos = spawnSync("cosign", ["verify-blob", "--key", pin.pubkey, "--bundle", join(marker.bundle, "manifest.sigstore.json"), "--insecure-ignore-tlog", join(marker.bundle, "manifest.json")], { encoding: "utf8" });
    expect(cos.status).toBe(0);
    expect(readFileSync(marker.view, "utf8")).not.toContain("NOT VERIFIED");
    expect(marker.lines).toBe(3);
    const leaks = spawnSync("grep", ["-rl", data, marker.bundle], { encoding: "utf8" });
    expect(leaks.stdout.trim()).toBe("");
    expect(JSON.parse(readFileSync(join(pin.packet_root, "latest.json"), "utf8")).session_id).toBe(s);
    // A session with no tool calls has nothing to seal and says so.
    const empty = wrapper("seal", { session_id: "plug-none", cwd: project, hook_event_name: "SessionEnd", reason: "other" }, env);
    expect(empty.status).toBe(0);
    expect(empty.stdout).not.toContain("SIGNATURE:");
    expect(empty.stderr).toContain("nothing sealed");
  });

  test("S91 a state folder reached through a symlink still leaves no absolute path in the packet", () => {
    ensureStamp();
    // The real folder and a link to it: the plugin is handed the link, as it is on macOS (/var) or with a linked home.
    const real = realpathSync(mkdtempSync(join(tmpdir(), "colophon-plugin-real-")));
    const link = `${real}-link`;
    symlinkSync(real, link);
    const data = join(link, "data");
    const project = join(real, "acme-app");
    mkdirSync(join(project, "src"), { recursive: true });
    writeFileSync(join(project, "src", "index.ts"), "export {};\n");
    const env = { CLAUDE_PLUGIN_DATA: data };
    const s = "plug-link";
    wrapper("hook", ev(s, project, "Read", { file_path: join(project, "src", "index.ts") }), env);
    const r = wrapper("seal", { session_id: s, cwd: project, hook_event_name: "SessionEnd", reason: "prompt_input_exit" }, env);
    expect(r.status).toBe(0);
    const pin = readPin(data, s) as Pin;
    const marker = JSON.parse(readFileSync(markerPath(pin), "utf8"));
    expect(verifyBundle({ dir: marker.bundle, pubkey: pin.pubkey }).ok).toBe(true);
    for (const folder of [data, join(real, "data")]) {
      const leaks = spawnSync("grep", ["-rl", folder, marker.bundle], { encoding: "utf8" });
      expect(leaks.stdout.trim()).toBe("");
    }
    const narrative = readFileSync(join(marker.bundle, "report", "narrative.md"), "utf8");
    expect(narrative).toContain("bundle verify projects/");
    // The packet's own first command must run exactly as written, from the folder its paths start at, with cosign alone.
    const how = narrative.slice(narrative.indexOf("## How to verify")).split("\n").filter((l) => l.trim().length > 0 && !l.startsWith("```") && !l.startsWith("## "));
    expect(how[0]).toMatch(/^# with cosign alone/);
    expect(how[1]).toMatch(/^cosign verify-blob --key keys\/cosign\.pub /);
    const [bin, ...args] = how[1]!.split(" ");
    expect(spawnSync(bin!, args, { cwd: data, encoding: "utf8" }).status).toBe(0);
    expect(how[2]).toContain("from a clone of github.com/joseruiz1571/colophon");
    expect(how[3]).toMatch(/^bun packages\/cli\/main\.ts bundle verify projects\//);
    rmSync(link);
  });
});

describe("S92 a session whose SessionEnd never sealed is sealed by the next start", () => {
  test("S92 catch-up seals idle unsealed sessions, leaves live and current ones, and re-seals a trace that grew", () => {
    ensureStamp();
    const { data, project, env } = scratch();
    for (const s of ["plug-idle", "plug-live"]) wrapper("hook", ev(s, project, "Read", { file_path: join(project, "src", "index.ts") }), env);
    const idle = readPin(data, "plug-idle") as Pin;
    const old = new Date(Date.now() - 60 * 60 * 1000);
    utimesSync(tracePathFor(idle.trace_dir, "plug-idle"), old, old);
    const r = wrapper("start", { session_id: "plug-next", cwd: project, hook_event_name: "SessionStart", source: "startup" }, env);
    expect(JSON.parse(r.stdout.trim()).systemMessage).toContain("Sealed 1 earlier session");
    expect(existsSync(markerPath(idle))).toBe(true);
    expect(existsSync(markerPath(readPin(data, "plug-live") as Pin))).toBe(false);
    // Already sealed and unchanged: left alone.
    expect(catchUp(data, "plug-next", env, Date.now() + 3_600_000).sealed.map((x) => x.sessionId)).toEqual(["plug-live"]);
    // A resumed session appends; its packet is stale and is sealed again, covering the whole trace.
    wrapper("hook", ev("plug-idle", project, "Bash", { command: "ls" }), env);
    const again = catchUp(data, "plug-next", env, Date.now() + 3_600_000);
    expect(again.sealed.map((x) => [x.sessionId, x.decisions])).toEqual([["plug-idle", 2]]);
  });

  test("S92 an outcome with no Decision trace does not crash the next SessionStart", () => {
    ensureStamp();
    const { data, project, env } = scratch();
    const orphan = wrapper("outcome", { session_id: "plug-orphan", cwd: project, hook_event_name: "PostToolUse", tool_name: "Read", tool_use_id: "tu-orphan", tool_response: { ok: true } }, env);
    expect(orphan.status).toBe(0);
    const pin = readPin(data, "plug-orphan") as Pin;
    expect(existsSync(tracePathFor(pin.trace_dir, "plug-orphan"))).toBe(false);
    const outcomes = outcomePathFor(pin.trace_dir, "plug-orphan");
    const old = new Date(Date.now() - 60 * 60 * 1000);
    utimesSync(outcomes, old, old);
    const r = wrapper("start", { session_id: "plug-next", cwd: project, hook_event_name: "SessionStart", source: "startup" }, env);
    expect(r.status).toBe(0);
    const msg = JSON.parse(r.stdout.trim()).systemMessage as string;
    expect(msg).toContain("Colophon is recording this session");
    expect(msg).not.toContain("Could not seal");
    expect(existsSync(markerPath(pin))).toBe(false);
    expect(catchUp(data, "plug-next", env, Date.now() + 3_600_000).failed).toEqual([]);
  });

  test("S92 a fresh harness-reported outcome keeps an idle trace inside the window", () => {
    ensureStamp();
    const { data, project, env } = scratch();
    wrapper("hook", ev("plug-both", project, "Read", { file_path: join(project, "src", "index.ts") }), env);
    wrapper("outcome", { session_id: "plug-both", cwd: project, hook_event_name: "PostToolUse", tool_name: "Read", tool_use_id: "toolu_Read", tool_response: { ok: true } }, env);
    const pin = readPin(data, "plug-both") as Pin;
    const old = new Date(Date.now() - 60 * 60 * 1000);
    utimesSync(tracePathFor(pin.trace_dir, "plug-both"), old, old);
    expect(catchUp(data, "plug-next", env, Date.now()).sealed).toEqual([]);
    utimesSync(outcomePathFor(pin.trace_dir, "plug-both"), old, old);
    expect(catchUp(data, "plug-next", env, Date.now()).sealed.map((x) => x.sessionId)).toEqual(["plug-both"]);
  });
});
