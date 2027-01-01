# Threat model

**Custody is provable. Judgment is not.**

A stranger gets a directory and chooses a key or a certificate identity and issuer. Can they tell whether a tool changed a file?

A verified packet alone cannot answer that question. The signer committed to a description of a session. A description can be wrong before anyone signs it.

## What “verified” means

Given a stable copy, a trusted verifier and independently chosen verification material, `colophon bundle verify` checks the manifest signature and the file inventory against it. The signed manifest commits to paths, sizes and hashes. The manifest itself and its Cosign signature are outside that inventory.

For each trace found, the verifier checks the Decision schema, hashes and links in file order. When a head is present, it checks its count and last hash. It checks bundled Records and their signatures, the Record and policy hashes Decisions carry, and the policy files declared by Records. It checks the assessment results against the OSCAL schema and follows the evidence links it finds.

Those checks are conditional. The packet builder requires a trace head. The verifier can accept a packet without a trace, a head or a binding on every line. A signed finding is the builder’s statement. Verification does not repeat the assessment or run the bundled policy.

*Added after the audit (D60):* `bundle verify --replay` runs the bundled policy over the recorded inputs, once custody passes. Agreement is between a verdict, a policy and an input that the same signer signed, so it does not catch a signer who rewrites all three.

*Added after the audit (D63):* `bundle sign --anchor` enters the manifest's signature in the public Rekor log, and `bundle verify --anchor` fails without a verified entry. The entry shows that this signature over this manifest existed when the log took it in. It does not date any call, and it does not show the packet was made soon after the session. It does not stop equivocation: a signer can log two incompatible histories, or log one and show another, and a verifier holding one packet sees nothing wrong. Catching that takes someone outside watching the log's checkpoints and this signer's entries; Colophon does not. Bundled Record signatures are not anchored one by one. The entry is public and permanent, and it discloses the public key and the manifest's digest. Without the flag, signing and verifying are offline and there is no outside time at all.

## Adversaries

| Adversary | What they control | What survives verification |
|---|---|---|
| External Tamperer | Delivery and storage after signing, without an accepted signing identity | A change to covered bytes fails verification. They can withhold a packet or deliver an older valid one. Check the expected session and root independently. |
| Malicious Agent / Prompt Injection | Tool requests, arguments and claims about data | An accurately recorded request can carry a false label. An allowed shell command can have effects the policy never saw. A call outside the enforcement point leaves no Decision there. |
| Compromised Hook / Collector | Events, projection, timestamps, self-test, trace and head before sealing | An honest sealer can sign invented, omitted, reordered or misattributed Decisions. A collector can report a refusal and let the call proceed. The collector needs no signing key if the sealer accepts its account. |
| Dishonest Operator | Declaration, environment, policy selection, signing authority and which packets to show | Two incompatible histories can each verify. An operator can sign a weak policy, a false assessment or an incomplete session. The signature attributes the statement. It cannot make the statement true. |

The rows describe capabilities. An agent with write access to collector state has the collector’s powers. An agent able to use the signing key has the operator’s signing powers.

## Trust boundaries

1. **Operator → Record.** A Declaration names an owner and a scope. The plugin can sign a project Declaration automatically. A signature alone says nothing about who reviewed the text. The verifier chooses which signers and policies are acceptable.
2. **Harness → enforcement point.** The hook relies on the harness to invoke it, identify the session, supply the right input and honor its response. It projects tool names and arguments. A default data class comes from the operator. A session identifier groups events. It does not authenticate an agent, a principal or a delegation.
3. **Decision → effect.** The hook records a Decision before returning it. An `escalate` asks the harness to seek permission. Delivery, display, choice and execution are separate events. The reference MCP gate records before forwarding and forwards only on `allow`. Neither path records an independent receipt for the resulting effect. A PostToolUse or PostToolUseFailure record, when the harness sends one, is the harness's own report of what it says happened after the call. It is hash-chained and may cite a Decision. A report after a deny, or with no matching Decision, is labeled as such. It is not an independent receipt, `--replay` does not read it, and a `matched_escalate` outcome is not proof that a human saw or approved anything. A checked path or URL can name a different resource when used.
4. **Foreign PEP → adapter.** The adapter depends on the supplied capture, join keys and metadata. A normalized denial can represent a missing verdict. `LOG_ONLY` describes a would-be decision. Declared mode and staged, possibly redacted policy text need independent confirmation from the provider.
5. **Writer → sealer.** The same writer controls the trace and its running head. Both remain unsigned until sealing. CI separates the signing job from the agent job but carries an unsigned trace between them. A local plugin key belongs to the machine account. Processes with that account’s privileges are inside the trust boundary.
6. **Signer → verifier.** Trust the verifier host, binaries, schemas, trust roots and signature and digest algorithms. Obtain the public key separately or pin the expected workflow identity, ref and issuer. Verify a stable, isolated copy. Treat paths, prose, policy and printed commands as untrusted input. Local signing requires no external clock or log. A transparency entry for a signature cannot date each call.
7. **Packet → reader.** A page, PR comment, Finding export, Proof-of-Control claim-set export or separate verification report has its own custody. Recheck the packet. Treat it as potentially sensitive. Redaction recognizes selected shapes, and digests can reveal equality or confirm guesses.

## Does NOT prove

- All calls were observed, the trace is the latest or only history, or event times and execution order are true.
- A particular agent acted for a particular principal, or a human saw and approved these exact arguments.
- An allow ran, a denial prevented an effect, a target stayed fixed, a tool succeeded, or an external system committed a change. A harness-reported outcome is the harness's account of a later run. It does not prove the tool ran, succeeded, or was stopped, or that a human saw or approved an escalation. `session_id` is not an authenticated `agent_id` or `principal`.
- The stated policy was deployed, the collector reported faithfully, a label describes the payload, or a control was adequate.
- The packet is free of secrets, will remain available, is under legal hold, or satisfies a retention or compliance obligation.

A stronger claim needs a witness at the boundary where the fact occurs. For a write, ask the system that performed it.
