/**
 * OPA for replay: a policy text from someone else's packet, run where it can
 * reach nothing. The environment is empty, the working directory is a private
 * temporary one, and the capabilities file leaves out every builtin OPA calls
 * nondeterministic (http.send, opa.runtime, net.lookup_ip_addr, rand.intn,
 * uuid.rfc4122 and the JWT signers), so a policy that names one does not
 * compile. The clock is the exception: gate.rego names time.now_ns, so it stays
 * in the file and every query answers it with the recorded as_of.
 *
 * Every path that is not an answer throws. Nothing here turns a failure into a
 * verdict. This is not a memory or CPU sandbox beyond the two time limits.
 */
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { opaBinary, OpaError, parseOpaVersion } from "./opa.ts";

/** Kept out of packages/policy, where `opa test` would load it as data. Made from OPA 1.19.1's own list (D60). */
export const REPLAY_CAPABILITIES = join(import.meta.dir, "..", "bundle", "replay-capabilities.json");

export type ReplayLimits = { callMs: number; totalMs: number };
export const REPLAY_LIMITS: ReplayLimits = { callMs: 5_000, totalMs: 300_000 };

export class IsolatedOpa {
  /** How many times the policy was run (the version lookup is not one). */
  evaluations = 0;
  private bin: string | undefined;
  private version_: string | undefined;
  private deadline = 0;
  private readonly dir = mkdtempSync(join(tmpdir(), "colophon-replay-"));
  constructor(private readonly limits: ReplayLimits = REPLAY_LIMITS) {}

  get version(): string | undefined {
    return this.version_;
  }

  /** Find the binary and ask its version. Called before the first evaluation, never for a packet with nothing to run. */
  private start(): string {
    if (this.bin) return this.bin;
    this.deadline ||= Date.now() + this.limits.totalMs;
    const name = opaBinary();
    const bin = name.includes("/") ? resolve(name) : Bun.which(name);
    if (!bin || !existsSync(bin)) throw new OpaError(`opa not found (${name})`);
    const version = parseOpaVersion(this.run(bin, ["version"], ""));
    if (!version) throw new OpaError("opa did not report its version");
    this.version_ = version;
    this.bin = bin;
    return bin;
  }

  private run(bin: string, args: string[], input: string): string {
    const left = this.deadline - Date.now();
    if (left <= 0) throw new OpaError(`replay time limit reached (${this.limits.totalMs} ms for the packet)`);
    const r = spawnSync(bin, args, { input, encoding: "utf8", env: {}, cwd: this.dir, timeout: Math.min(this.limits.callMs, left), killSignal: "SIGKILL", maxBuffer: 4 * 1024 * 1024 });
    if (r.error) throw new OpaError(`opa could not finish: ${r.error.message}`);
    if (r.status !== 0) throw new OpaError(`opa exited ${r.status ?? r.signal}: ${(r.stderr || r.stdout || "").replace(/\s+/g, " ").trim().slice(0, 300)}`);
    return r.stdout;
  }

  /** `query` over `policy` and `input`, with the clock held at `nowNs`. */
  evaluate(policy: { sha256: string; bytes: Uint8Array }, input: unknown, query: string, nowNs: bigint): unknown {
    const bin = this.start();
    const file = `${policy.sha256}.rego`;
    if (!existsSync(join(this.dir, file))) writeFileSync(join(this.dir, file), policy.bytes, { mode: 0o600 });
    this.evaluations++;
    const stdout = this.run(bin, ["eval", "--capabilities", REPLAY_CAPABILITIES, "-f", "json", "-d", file, "-I", `${query} with time.now_ns as ${nowNs}`], JSON.stringify(input));
    let parsed: { result?: { expressions?: { value?: unknown }[] }[] };
    try {
      parsed = JSON.parse(stdout);
    } catch {
      throw new OpaError("opa returned non-JSON output");
    }
    const value = parsed.result?.[0]?.expressions?.[0]?.value;
    if (value === undefined) throw new OpaError(`opa returned no value for ${query} (undefined result)`);
    return value;
  }

  close(): void {
    rmSync(this.dir, { recursive: true, force: true });
  }
}
