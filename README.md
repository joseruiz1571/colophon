# Colophon

[![ci](https://github.com/joseruiz1571/colophon/actions/workflows/ci.yml/badge.svg)](https://github.com/joseruiz1571/colophon/actions/workflows/ci.yml)

**Colophon turns an AI agent's session into a signed packet: what it was allowed to do, what it tried, what it was refused, and the evidence, in a form a stranger can verify with only the directory and a public key.**

A colophon is the statement at the back of a book that records who made it, where, and how. Any policy enforcement point (PEP) can do the enforcing; Colophon ships a reference gate and a Claude Code hook, and reads decisions from others. The packet is the product.

> **Custody is provable. Judgment is not.**

## Two commands

```
bun install && bun run demo
bun run colophon bundle verify out/demo/evidence-reader/bundle --pubkey out/demo/keys/cosign.pub --replay
```

You need `bun`, `opa`, `cosign` 3.x and `jq`. After install the demo runs offline: it gates sample agents, reads decisions captured from other tools, signs a packet for each with a throwaway key, and verifies them. The second command checks one packet's custody, then runs the packet's own policy over its recorded inputs and compares the verdicts. To read a packet, open `out/demo/evidence-reader/view.html`.

With `cosign` alone, and none of this code:

```
cosign verify-blob --key out/demo/keys/cosign.pub \
  --bundle out/demo/evidence-reader/bundle/manifest.sigstore.json \
  --insecure-ignore-tlog out/demo/evidence-reader/bundle/manifest.json
```

That checks the manifest. [`SHOW.md`](SHOW.md) adds the one line that checks every file against it.

## How it works

```mermaid
flowchart LR
  D["Declaration<br/>operator YAML"] -->|"canonicalize, hash, sign"| R["Record<br/>Cosign-signed"]
  R -->|"bound at startup"| P{"PEP<br/>reference gate, AgentCore/Dogwood,<br/>Claude Code hook, CloudTrail"}
  P -->|"allow / deny / escalate"| T["Trace<br/>hash-chained Decisions"]
  T --> E["Evidence<br/>content-addressed"]
  E --> O["OSCAL Assessment Results<br/>controls → findings → rlinks"]
  O --> B["Packet<br/>manifest + Cosign bundle"]
  B -.->|"a stranger runs"| V["cosign verify-blob"]
```

[`docs/walkthrough.md`](docs/walkthrough.md) follows one refusal through every step.

## What the packet proves, and what it does not

| proves | does not prove |
|---|---|
| The signer produced these bytes (Cosign signature over the manifest). | That the signer is trustworthy or authorized. |
| No file in the bundle was altered, added, or removed after signing (manifest hashes). | That the files are complete relative to what happened outside the PEP. |
| The decisions appear in this signed order and were not edited after signing (hash chain). | That every action the agent took passed through this PEP. That the calls happened in this order. |
| Each refusal cites a rule and the Record field that bound it. | That the policy is the right policy. |
| Every cited evidence item exists in the store with the stated hash. | That the evidence is sufficient or the checks are the right checks. |
| The catalog checks ran deterministically over this evidence. | Correctness of any human or model judgment about the agent. |

[`THREAT_MODEL.md`](THREAT_MODEL.md) says who could defeat each of these, and what a verified packet still does not show.

## Use it

**In Claude Code.** One install. It decides every tool call against a signed Declaration and seals the session when it ends. Guide: [`docs/claude-code.md`](docs/claude-code.md).

```
/plugin install colophon --marketplace joseruiz1571/colophon
```

**On a pull request.** A GitHub Action runs the agent under a keyless-signed Record and leaves the packet on the pull request. Guide: [`docs/github-action.md`](docs/github-action.md).

**From your own settings.** `colophon init` drafts a Declaration from your Claude Code permissions, for you to review and sign.

**With other tools.** `colophon export finding` writes [GRC Engineering Club findings](packages/export/finding/README.md). `colophon export poc` restates a verified packet under the [Proof-of-Control claim names](packages/export/poc/README.md), with a reason beside every claim it cannot make. The packet's own assessment is OSCAL.

**With a public log entry.** Local signing is offline. `bundle sign --anchor` also enters the signature in the public Rekor log, and `bundle verify --anchor` requires that entry. The entry covers the manifest's signature. It does not date the calls.

## Status

This is v0.3.0 ([`CHANGELOG.md`](CHANGELOG.md)). Each [release](https://github.com/joseruiz1571/colophon/releases) carries a signed packet. Still open: a packet produced by someone other than me.

| file | what it answers |
|---|---|
| [`SPEC.md`](SPEC.md) | every claim, and the command that tests it |
| [`STATUS.md`](STATUS.md) | the result of each, from a fresh clone |
| [`DECISIONS.md`](DECISIONS.md) | each judgment call, and who made it |
| [`THREAT_MODEL.md`](THREAT_MODEL.md) | who could fool a verifier, and how |
| [`docs/reference.md`](docs/reference.md) | packet contents, vocabulary, adapters, related work, how this was built |
| [`docs/proof-of-control.md`](docs/proof-of-control.md) | the packet graded against the Proof-of-Control Standard: Tier 2, Self-Declared, and not Proof-of-Control |

Nothing in this repository claims a live CloudWatch/EventBridge collector, an OWASP contribution, in-toto co-authorship, or any certification. `package.json` is `private`: clone and run it, it is not an npm package.

[`SECURITY.md`](SECURITY.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · MIT license

Related: [governance-card-stack](https://github.com/joseruiz1571/governance-card-stack) (OSCAL spine), [mltrack](https://github.com/joseruiz1571/mltrack) (inventory), [mlassure](https://github.com/joseruiz1571/mlassure) (assurance with a citation invariant).
