# Colophon in CI: the GitHub Action

A coding agent runs in your CI on a pull request. Every tool call it makes through Claude Code's hook is decided by your signed Declaration before it runs, and the run leaves a keyless-signed Colophon packet on the pull request: an artifact an auditor downloads and verifies with `cosign` alone, and a short comment that says what the packet shows.

This page is the setup, what each job does, what the auditor does, and what the packet does not prove. The laptop version of the same loop is [claude-code.md](claude-code.md).

## The three jobs

The action is one composite action with four steps, spread over three jobs on purpose.

| Job | Permissions | Step | What happens |
|---|---|---|---|
| `declare` | `id-token: write` | `declare` | Validates and lints the Declaration, builds the Record and signs it keyless as this workflow, checks the signature, uploads `<name>-record`. |
| `agent` | **no** `id-token` | `hook` | Downloads the Record, writes the Claude Code settings that install the hook, and runs one synthetic call through them so a broken install fails here and not halfway through the agent. |
| | | *your agent* | Claude Code runs with those settings. Every tool call goes through `gate.rego` and lands in a hash-chained trace. |
| | | `collect` (`if: always()`) | Uploads the trace as `<name>-trace`, also when the agent failed. |
| `seal` | `id-token: write` | `seal` | Seals each session into a packet, signs it keyless as this workflow, verifies it, renders `view.html`, uploads `<name>-packet`, writes the job summary, and posts or updates one comment on the pull request. |

Why three. Keyless signing uses the job's OIDC token: whoever can request it can sign as your workflow. If the agent's job could request it, anything the agent runs could sign a Record or a packet of its own making. With the split, the agent's job cannot request the token at all, and the action warns if it finds one there. The cost is that the trace leaves the agent's job unsigned (see the limits below).

## Setup

1. Write a Declaration and commit it, for example at `.colophon/declaration.yaml`. [`examples/github-action/declaration.yaml`](../examples/github-action/declaration.yaml) is a starting point for a coding agent: read files, write only inside `src/`, `tests/` and `docs/`, every shell command an `ask`, nothing else. Check it locally with `colophon declare validate <file>`; the `declare` step runs that, builds the Record and lints it before signing.
2. Copy [`examples/github-action/colophon-agent.yml`](../examples/github-action/colophon-agent.yml) to `.github/workflows/` and change the prompt.
3. Pin the action to a commit SHA of this repository when you adopt it. The example says `@main` because there is no tagged release of the action yet.

The `declare` job in the example checks out the **base** commit of the pull request, so a pull request cannot loosen the rules it is judged by. If you want a pull request to be able to change its own Declaration, check out the head instead and say so to your reviewers.

`hook` writes its settings to a file and returns the path as the `settings` output. `anthropics/claude-code-action` takes that path in its `settings` input. To run `claude` directly, pass it as `claude --settings <path>`.

### Inputs

| Input | Steps | Default | Meaning |
|---|---|---|---|
| `step` | all | (required) | `declare`, `hook`, `collect` or `seal`. |
| `declaration` | declare | | Path of the Declaration, relative to the workspace. |
| `name` | all | `colophon` | Prefix of the artifact names and the comment marker. Change it when one workflow gates more than one agent. |
| `certificate-identity-regexp` | all | this workflow file at any ref | The signer the Record and the packet must name. Set it for a reusable workflow, or to pin a ref. |
| `oidc-issuer` | all | `https://token.actions.githubusercontent.com` | Issuer of the keyless certificate. |
| `trace-dir` | hook, collect | under `$RUNNER_TEMP` | Where the hook writes traces. Outside the workspace, so the Declaration's sandbox keeps the agent's file tools away from it. |
| `comment` | seal | `auto` | `auto` comments on the run's pull request; `false` writes the job summary only. |
| `pr-number` | seal | from the event | The pull request to comment on when the event does not name one. |
| `github-token` | seal | `github.token` | Token for the comment. Needs `pull-requests: write`. |
| `allow-empty` | seal | `false` | By default a run where no tool call reached the hook fails, because that usually means the hook was not installed. |

### Outputs

`record`, `settings`, `trace-dir`, `identity` (the regexp in force), and from `seal`: `packets` (one folder per session with `bundle/` and `view.html`, plus `VERIFY.txt`), `sessions`, `verified` (`true` only if at least one session was sealed and every packet verified), `summary` (the comment body) and `artifact-url`.

The `seal` step fails if any session failed to seal and verify, and on an empty run unless `allow-empty` is set.

## What the auditor does

1. Open the comment on the pull request. It names how many packets verified, the tool calls the hook saw by effect, the controls, and the manifest root. A packet that did not verify is listed as NOT VERIFIED and none of its content is shown.
2. Download the `<name>-packet` artifact from the run. Each session folder holds the signed `bundle/` and a static `view.html`.
3. Verify with `cosign` alone, using the commands in `VERIFY.txt`:

   ```
   cosign verify-blob --bundle <session>/bundle/manifest.sigstore.json \
     --certificate-identity-regexp '^https://github\.com/<owner>/<repo>/\.github/workflows/<file>\.yml@.*$' \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com \
     <session>/bundle/manifest.json
   ```

   The transparency log is checked; nothing in the action passes `--insecure-ignore-tlog`. Then `colophon bundle verify <session>/bundle` with the same identity checks the whole chain: Records, policy, trace, OSCAL back-matter, manifest and signature.

The certificate carries more than the regexp checks: the commit, the ref and the run that signed. `cosign verify-blob` can pin those too (`--certificate-github-workflow-sha`, `--certificate-github-workflow-ref`) when an auditor wants one run and not "any run of this workflow".

## What the packet proves, and what it does not

It proves that the tool calls Claude Code sent through the hook were each decided by `gate.rego` against this Record, which was signed by this workflow; that those decisions are the ones in the trace, in that order, with nothing removed or reordered; and that the packet is the one this workflow signed.

It does not prove:

- **That every action passed through the hook.** Calls outside the hook are not seen. A step in your workflow, a script the agent's shell command started, the harness's own work (claude-code-action's checkout, its comments, its git pushes) and any process that does not go through Claude Code's PreToolUse hook leave nothing in the trace. A disabled or misconfigured hook records nothing; the empty-run check catches only the case where nothing at all was recorded.
- **What a shell command did.** The trace records the command and the verdict, not its effect.
- **What happened after an `ask`.** In a headless run there is no person to answer. What Claude Code does with an `ask` there is Claude Code's decision; the packet records that the question was raised and nothing after it.
- **That the trace was not replaced before sealing.** The trace is not signed until sealed. It is written in the agent's job and carried to the seal job as an artifact. A process in the agent's job with write access to the trace directory, or to the run's artifacts, could replace it with another chain that also verifies, signed against the same Record. The packet then proves custody from the seal onward, not from the first call. Keeping the trace outside the workspace keeps the agent's file tools away from it, which is a guard, not a proof.
- **Which ref was reviewed.** The default identity accepts this workflow file at any ref. The certificate names the ref and commit; pin them at verification if that matters.
- **Anything about the runner.** A compromised runner or a malicious workflow change can do anything the workflow can, including signing.
- **That the Declaration was the right policy.** Custody is provable. Judgment is not.

Other limits:

- **Pull requests from forks get no packet.** GitHub does not give a fork's run an OIDC token, so `declare` and `seal` cannot sign. The example runs on `pull_request`, which for a fork fails at `declare`; the self-test workflow skips forks.
- **Artifacts expire.** The packet lives as long as the repository's artifact retention (90 days by default). Keep a copy elsewhere if the audit window is longer.
- **The harness's own MCP tools are refused until declared.** claude-code-action gives Claude Code MCP tools of its own, such as one for commenting on the pull request. The hook sees them as MCP calls, and a Declaration that does not name them denies them. Declare the ones you want to allow.
- **Each call pays for a keyless check.** Every hook call checks the Record's keyless signature with `cosign` before deciding. In the self-test's first run on GitHub's `ubuntu-latest`, eight calls took about two seconds together, so about a quarter of a second each. That is one run, timed to the second from the job log, not a benchmark.
- **The `github_token` point is not tested.** The example passes `github_token` to claude-code-action so it does not try to exchange an OIDC token in the agent's job, which has none. That is read from the action's documentation and has not been run from this repository.

## How this is checked

SPEC section F18 has the claims (S80 to S86). The keyless code paths run offline against a stand-in for `cosign` that refuses a key, a transparency-log bypass, a wrong identity or an altered blob; that proves the plumbing, not the cryptography. The real thing runs in [`.github/workflows/action-selftest.yml`](../.github/workflows/action-selftest.yml) on every pull request: it uses `./action` in all three jobs, replays the hook fixture through the installed settings, asserts the verdicts, and verifies the packet with `cosign verify-blob` alone. The self-test posts its own comment on the pull request it runs on.
