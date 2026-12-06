/**
 * `colophon init` (S67). The draft is read back with the same YAML parser and
 * schema `declare validate` uses, signed with a throwaway key, and bound by the
 * real hook over the events fixture, so the test checks what an operator who
 * accepts the draft unchanged would get. cosign and opa must be on the path
 * (they are in CI and for the probes).
 */
import { describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import YAML from "yaml";
import { generateKeyPair, offlineSigningConfig, signBlobWithKey } from "../packages/bundle/sign.ts";
import { recordSignaturePath } from "../packages/gate/server.ts";
import { declaredToolName, runHook } from "../packages/hook/index.ts";
import { draftDeclaration, parseRule, readSources, renderDraft, writePathOf, type InitOptions } from "../packages/init/index.ts";
import { buildRecord, type Declaration } from "../packages/schema/record.ts";
import { formatErrors, validateDeclaration } from "../packages/schema/validate.ts";

const FIX = resolve(import.meta.dir, "../packages/fixtures");
const SETTINGS = join(FIX, "claude-settings");

function draftFor(o: Partial<InitOptions> = {}) {
  const opts: InitOptions = { projectDir: join(SETTINGS, "acme-web"), userSettings: join(SETTINGS, "user-settings.json"), userLabel: "user-settings.json", owner: "platform-eng@acme.example", ...o };
  const draft = draftDeclaration(readSources(opts), opts);
  const text = renderDraft(draft);
  return { draft, text, parsed: YAML.parse(text) as Declaration };
}

describe("S67 colophon init drafts a Declaration from Claude Code permissions", () => {
  test("S67 the draft validates, says it is unsigned intent, and carries what the settings say", () => {
    const { text, parsed } = draftFor();
    const v = validateDeclaration(parsed);
    expect(v.ok ? "ok" : formatErrors(v)).toBe("ok");
    expect(text.split("\n")[0]).toStartWith("# DRAFT Colophon Declaration");
    expect(text).toContain("This is unsigned intent, not a Record, and nobody has reviewed it.");
    const tools = Object.fromEntries(parsed.tools.map((t) => [t.name, t] as const));
    expect(Object.keys(tools)).toEqual(["fs.read", "fs.write", "shell.exec", "net.fetch", "mcp.github.get_issue"]);
    expect(tools["fs.read"]!.requires_approval).toBeUndefined();
    expect(tools["fs.write"]!.requires_approval).toBeUndefined();
    expect(tools["shell.exec"]!.requires_approval).toBe(true);
    expect(tools["net.fetch"]!.destinations).toEqual(["https://docs.acme.example", "https://docs.acme.example/*"]);
    expect(parsed.sandbox.write_paths).toEqual(["src/", "tests/", "docs/"]);
    expect(parsed.defaults?.data_class).toBe("internal");
    // WebSearch is denied outright in the user settings, so it is not declared.
    expect(tools["net.search"]).toBeUndefined();
  });

  test("S67 rules a Declaration cannot hold are listed, and the ones the draft does not enforce are marked WIDER", () => {
    const { draft, text } = draftFor();
    const by = (rule: string) => draft.unmapped.find((u) => u.rule === rule);
    expect(by("Read(./.env)")?.effect).toBe("wider");
    expect(by("Edit(src/generated/**)")?.effect).toBe("wider");
    expect(by("Bash(curl:*)")?.effect).toBe("wider");
    expect(by("Bash(bun test:*)")?.effect).toBe("narrower");
    expect(by("Edit(README.md)")?.effect).toBe("narrower");
    expect(by("mcp__memory")?.effect).toBe("narrower");
    expect(by("Read(~/.zshrc)")?.effect).toBe("same");
    // A denied host outside the drafted destinations is refused anyway.
    expect(by("WebFetch(domain:exfil.example)")?.effect).toBe("same");
    expect(text).toContain("# Not carried over");
    // WIDER entries come first, so a reviewer meets them before anything else.
    const tags = text.split("# Not carried over")[1]!.split("\n").map((l) => /^#   (WIDER|NARROWER|same)/.exec(l)?.[1]).filter(Boolean);
    expect(tags.indexOf("NARROWER")).toBeGreaterThan(tags.lastIndexOf("WIDER"));
  });

  test("S67 with no owner the draft does not validate, and the refusal names owner", () => {
    const { parsed } = draftFor({ owner: undefined });
    const v = validateDeclaration(parsed);
    expect(v.ok).toBe(false);
    expect(formatErrors(v)).toContain("owner");
  });

  test("S67 every declared name is the hook's own projection of a Claude Code tool", () => {
    const { draft, parsed } = draftFor();
    const sources = readSources({ projectDir: join(SETTINGS, "acme-web"), userSettings: join(SETTINGS, "user-settings.json") });
    const named = sources.flatMap((s) => (["allow", "ask", "deny"] as const).flatMap((l) => ((s.permissions?.[l] as string[] | undefined) ?? []).map((r) => parseRule(r, l, s.label)!.claudeTool)));
    const projected = new Set([...["Read", "Edit", "Bash", "WebFetch", "WebSearch"], ...named].map(declaredToolName));
    for (const t of parsed.tools) expect(projected.has(t.name)).toBe(true);
    expect(draft.tools.map((t) => t.name)).toEqual(parsed.tools.map((t) => t.name));
  });

  test("S67 a credential pasted into a rule is committed in the draft, not copied", () => {
    const dir = mkdtempSync(join(tmpdir(), "colophon-init-"));
    mkdirSync(join(dir, ".claude"));
    const token = "gh" + "p_" + "Q".repeat(36); // built at runtime (CONTRIBUTING)
    writeFileSync(join(dir, ".claude", "settings.json"), JSON.stringify({ permissions: { allow: [`Bash(curl -H "Authorization: Bearer ${token}":*)`] } }));
    const opts: InitOptions = { projectDir: dir, userSettings: null, owner: "ops@acme.example" };
    const text = renderDraft(draftDeclaration(readSources(opts), opts));
    expect(text).not.toContain(token);
    expect(text).toContain("Bearer sha256:");
  });

  test("S67 a write rule becomes a sandbox directory only when it names one project directory exactly", () => {
    expect(writePathOf("src/**")).toEqual({ path: "src/" });
    expect(writePathOf("./src/")).toEqual({ path: "src/" });
    expect(writePathOf("packages/web/**")).toEqual({ path: "packages/web/" });
    for (const s of ["src/**/*.ts", "*.md", "README.md", "//etc/**", "~/notes/**", "/src/**", "../up/**", "**", ""]) expect("reason" in writePathOf(s)).toBe(true);
  });

  test("S67 accepted unchanged and signed, the draft decides the events fixture as claude-coder does", () => {
    const dir = mkdtempSync(join(tmpdir(), "colophon-init-hook-"));
    const keys = generateKeyPair(join(dir, "keys"), "test");
    const { parsed } = draftFor();
    const recordPath = join(dir, `${parsed.name}.record.json`);
    writeFileSync(recordPath, JSON.stringify(buildRecord(parsed), null, 2) + "\n");
    signBlobWithKey({ blob: recordPath, key: keys.key, password: "test", out: recordSignaturePath(recordPath), signingConfig: offlineSigningConfig(join(dir, "keys")) });
    const events = readFileSync(join(FIX, "claude-hook", "events.jsonl"), "utf8").split("\n").filter(Boolean);
    const decisions = events.map((line) => runHook(line, { recordPath, pubkeyPath: keys.pub, traceDir: join(dir, "hook") }));
    expect(decisions.map((d) => d.output.hookSpecificOutput.permissionDecision)).toEqual(["allow", "allow", "allow", "ask", "deny", "deny", "deny", "deny"]);
    expect(decisions.map((d) => d.verdict.rule_ids[0])).toEqual([
      "COL-GATE-ALLOW",
      "COL-GATE-ALLOW",
      "COL-GATE-ALLOW",
      "COL-GATE-APPROVAL",
      "COL-GATE-SANDBOX",
      "COL-GATE-DESTINATION",
      "COL-GATE-SANDBOX",
      "COL-GATE-UNKNOWN-TOOL",
    ]);
  });
});
