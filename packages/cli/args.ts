/**
 * Command-line parsing for the colophon CLI. Every command names the flags it
 * takes. Anything else is a usage problem, never ignored: an unknown flag, a
 * flag given twice, a value flag with no value, a stray argument, or two flags
 * that say different things about the same question (which key to trust, which
 * key to sign with). A switch takes no value, so it cannot swallow the path
 * that follows it.
 */
export type Args = { positional: string[]; flags: Record<string, string | true>; rest: string[]; command: string; problems: string[] };

/** `args` is how many positional arguments may follow the command words. */
type Spec = { args: number; /** The command this one becomes when the switch is given. */ alias?: { given: string; command: string }; values?: string[]; switches?: string[]; conflicts?: [string, string, string][] };

const IDENTITY = ["certificate-identity-regexp", "oidc-issuer"];
const TRUST = ["pubkey", ...IDENTITY];
const ONE_SIGNATURE = "one packet, one kind of signature";
const KEY_OR_KEYLESS: Spec["conflicts"] = [["keyless", "key", ONE_SIGNATURE], ["keyless", "password", ONE_SIGNATURE]];
const NORMALIZE: Spec = { args: 1, values: ["out"] };

const COMMANDS: Record<string, Spec> = {
  init: { args: 0, values: ["project", "user-settings", "owner", "name", "out"], switches: ["no-user-settings", "force"], conflicts: [["user-settings", "no-user-settings", "read them or skip them"]] },
  "declare validate": { args: 1 },
  "record build": { args: 1, values: ["out"] },
  "record sign": { args: 1, values: ["key", "password"], switches: ["keyless"], conflicts: KEY_OR_KEYLESS },
  "record verify": { args: 1, values: ["pubkey"], switches: ["hash-only"], conflicts: [["pubkey", "hash-only", "check the signature or say it was not checked"]] },
  "record lint": { args: 1 },
  "gate serve": { args: 0, values: ["record", "pubkey", "trace", "session", "self-test-out"], switches: ["self-test"] },
  hook: { args: 0, values: ["record", "trace-dir", ...TRUST] },
  "hook outcome": { args: 0, values: ["trace-dir"] },
  "hook settings": { args: 0, values: ["record", "trace-dir", "bun", ...TRUST] },
  seal: { args: 0, values: ["session", "trace-dir", "record", "key", "password", "out", "name", ...TRUST], switches: ["keyless"], conflicts: [...KEY_OR_KEYLESS, ["keyless", "pubkey", ONE_SIGNATURE]] },
  summary: { args: Infinity, values: ["out", "title", "link", ...TRUST] },
  "plugin start": { args: 0 },
  "plugin hook": { args: 0 },
  "plugin outcome": { args: 0 },
  "plugin seal": { args: 0 },
  "upstream demo": { args: 0 },
  "agent run": { args: 0, values: ["scenario", "record", "pubkey", "out"], switches: ["list-tools"] },
  "trace verify": { args: 1 },
  "normalize claude-hook": NORMALIZE,
  "normalize aws-config": NORMALIZE,
  "normalize agentcore-dogwood": { args: 1, values: ["out", "session", "meta"] },
  report: { args: 0, values: ["trace", "record", "out"] },
  "report validate": { args: 1 },
  "export finding validate": { args: 1, switches: ["validate"] },
  "export finding": { args: 0, alias: { given: "validate", command: "export finding validate" }, values: ["trace", "from", "out", "record", "source", "session"], switches: ["validate"], conflicts: [["trace", "from", "one input"], ["from", "session", "the session comes from the directory's trace"]] },
  "export poc": { args: 1, values: ["out", ...TRUST] },
  "bundle create": { args: 0, values: ["from", "out"] },
  "bundle sign": { args: 1, values: ["key", "password"], switches: ["keyless", "anchor"], conflicts: [...KEY_OR_KEYLESS, ["keyless", "anchor", "keyless signing always enters the log; --anchor is for a local key"]] },
  "bundle verify": { args: 1, values: ["out", ...TRUST], switches: ["replay", "anchor"] },
  view: { args: 1, values: ["out", ...TRUST] },
  demo: { args: 0, values: ["out"], switches: ["keyless"] },
};

/** Every switch name, so a switch typed before the command words is still read as one. No name is a switch in one command and a value flag in another. */
const SWITCHES = new Set(["help", ...Object.values(COMMANDS).flatMap((s) => s.switches ?? [])]);

export function parse(argv: string[]): Args {
  const positional: string[] = [];
  const flags: Args["flags"] = {};
  const problems: string[] = [];
  let rest: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    // Everything after --upstream is the gate's upstream command line, not ours.
    if (a === "--upstream" && positional[0] === "gate") {
      rest = argv.slice(i + 1);
      break;
    }
    if (!a.startsWith("--")) {
      positional.push(a);
      continue;
    }
    const key = a.slice(2);
    let value: string | true = true;
    if (!SWITCHES.has(key)) {
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        value = next;
        i++;
      }
    }
    if (Object.hasOwn(flags, key)) problems.push(`--${key} given more than once`);
    else flags[key] = value;
  }

  const named = [3, 2, 1].map((n) => positional.slice(0, n).join(" ")).find((c) => Object.hasOwn(COMMANDS, c)) ?? "";
  const alias = COMMANDS[named]?.alias;
  const command = alias && flags[alias.given] !== undefined ? alias.command : named;
  if (command && flags["help"] === undefined) {
    const spec = COMMANDS[command]!;
    for (const [key, value] of Object.entries(flags)) {
      if (spec.values?.includes(key)) {
        if (value === true) problems.push(`--${key} needs a value`);
      } else if (!spec.switches?.includes(key)) problems.push(`unknown flag --${key} for ${command}${key.includes("=") ? " (write --flag value, not --flag=value)" : ""}`);
    }
    for (const extra of positional.slice(named.split(" ").length + spec.args)) problems.push(`unexpected argument ${extra} for ${command}`);
    const given = (key: string) => flags[key] !== undefined;
    for (const [a, b, why] of spec.conflicts ?? []) if (given(a) && given(b)) problems.push(`--${a} and --${b} contradict each other: ${why}`);
    const identity = IDENTITY.find(given);
    if (given("pubkey") && identity) problems.push(`--pubkey and --${identity} contradict each other: name one signer to trust, a key or a certificate identity`);
  }
  return { positional, flags, rest, command, problems };
}
