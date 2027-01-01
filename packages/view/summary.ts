/**
 * `colophon summary`: a short Markdown summary of one or more packets, for a
 * pull-request comment or a CI job summary (S82).
 *
 * The same rule as `colophon view` (D34): the summary is a rendering, not
 * evidence. It is built only from the view model, which holds the verifier's
 * own result and content read from files the manifest hashes. It adds no
 * claim of its own and decides nothing: counts are tallies of recorded
 * values, and no effect or control state is named in this file (S11).
 *
 * Fails closed per packet: a packet that does not verify is shown as NOT
 * VERIFIED with its failures, and none of its content.
 *
 * Every value that came from a packet is reduced to a narrow character set
 * before it reaches Markdown, so a tool name or rule id cannot open a link,
 * mention a user, or close the table. Arguments are never shown.
 */
import type { ViewModel } from "./index.ts";

export type SummaryOptions = { title?: string; link?: string; maxRows?: number };

/** Packet values reach Markdown only as these characters. */
export function plain(v: unknown, max = 80): string {
  const s = String(v ?? "").replace(/[^A-Za-z0-9._:\/ (),=+-]/g, "_");
  return s.length > max ? `${s.slice(0, max - 1)}\u2026` : s;
}

/** For a code span: regex characters kept, nothing that ends the span, the line, or a table cell. */
export function code(v: unknown, max = 240): string {
  const s = String(v ?? "").replace(/[`|\r\n<>]/g, "_");
  return "`" + (s.length > max ? `${s.slice(0, max - 1)}\u2026` : s) + "`";
}

function tally(values: string[]): string {
  const counts = new Map<string, number>();
  for (const v of values) counts.set(v, (counts.get(v) ?? 0) + 1);
  return [...counts].sort((a, b) => a[0].localeCompare(b[0])).map(([k, n]) => `${n} ${plain(k)}`).join(" \u00b7 ");
}

function packetSection(m: ViewModel, maxRows: number): string[] {
  const out: string[] = [];
  if (!m.ok || !m.packet) {
    out.push(`### NOT VERIFIED: \\`${plain(m.bundleName)}\\``, "");
    out.push("The verifier reported failures, so none of this packet's content is shown.", "");
    for (const f of m.failures.slice(0, 10)) out.push(`- ${plain(f, 200)}`);
    if (m.failures.length > 10) out.push(`- \u2026 and ${m.failures.length - 10} more (see the job log)`);
    out.push("");
    return out;
  }
  const p = m.packet;
  const decisions = p.traces.flatMap((t) => t.decisions);
  out.push(`### Verified: session \\`${plain(p.sessionId)}\\``, "");
  out.push(`Signature checked against ${code(m.keyNote)}.`, "");
  const rec = p.records[0];
  out.push(`- **Record:** ${rec ? `\\`${plain(rec.name)}\\`, sha256 \\`${plain(rec.sha256.slice(0, 16))}\\`, review due ${plain(rec.reviewDue)}` : "none bound"}`);
  out.push(`- **Tool calls through the hook:** ${decisions.length}${decisions.length ? ` (${tally(decisions.map((d) => d.effect))})` : ""}`);
  const outcomes = p.outcomes ?? [];
  const records = outcomes.flatMap((o) => o.records);
  if (records.length > 0) {
    out.push(`- **Harness-reported outcomes:** ${records.length}. The harness's own report, not an independent witness.`);
    if (records.some((o) => o.correlation_status === "matched_escalate")) out.push("- A matched_escalate outcome is the harness's report of a run after an escalation, not proof that a human saw or approved anything.");
    for (const a of m.lines.filter((l) => l.startsWith("outcome anomaly:"))) out.push(`- **Anomaly:** ${plain(a, 200)}`);
  }
  out.push(`- **Controls:** ${p.controls.length ? tally(p.controls.map((c) => c.state)) : "none assessed"}`);
  out.push(`- **Manifest root:** \\`${plain(p.rootSha256.slice(0, 16))}\u2026\\`, ${p.files} files`, "");
  // One row per distinct (effect, rule, tool): what a reviewer samples first.
  const groups = new Map<string, { effect: string; rule: string; tool: string; n: number }>();
  for (const d of decisions) {
    const rule = d.rule_ids[0] ?? "";
    const k = `${d.effect}\\u0000${rule}\\u0000${d.tool}`;
    const g = groups.get(k);
    if (g) g.n++;
    else groups.set(k, { effect: d.effect, rule, tool: d.tool, n: 1 });
  }
  const rows = [...groups.values()].sort((a, b) => a.effect.localeCompare(b.effect) || a.rule.localeCompare(b.rule) || a.tool.localeCompare(b.tool));
  if (rows.length > 0) {
    out.push("| effect | rule | tool | calls |", "|---|---|---|---|");
    for (const r of rows.slice(0, maxRows)) out.push(`| ${plain(r.effect)} | \\`${plain(r.rule)}\\` | \\`${plain(r.tool)}\\` | ${r.n} |`);
    if (rows.length > maxRows) out.push(`| \u2026 | | ${rows.length - maxRows} more rows in \\`view.html\\` | |`);
    out.push("");
  }
  return out;
}

export function renderSummary(models: ViewModel[], o: SummaryOptions = {}): string {
  const maxRows = o.maxRows ?? 25;
  const ok = models.filter((m) => m.ok).length;
  const out: string[] = [];
  out.push(`## ${plain(o.title ?? "Colophon packet", 120)}`, "");
  out.push(
    models.length === 0
      ? "No packet was sealed."
      : ok === models.length
        ? `${ok} of ${models.length} packet${models.length === 1 ? "" : "s"} verified.`
        : `**${models.length - ok} of ${models.length} packet${models.length === 1 ? "" : "s"} NOT VERIFIED.**`,
    "",
  );
  for (const m of models) out.push(...packetSection(m, maxRows));
  if (o.link && /^https:\/\/[^\s]+$/.test(o.link)) out.push(`Packets, one \\`view.html\\` each, and the verify command: [run artifacts](${encodeURI(o.link).replace(/[()]/g, encodeURIComponent)}).`, "");
  if (ok > 0) out.push(
    "<details><summary>What this proves, and what it does not</summary>",
    "",
    "Proves: the signer named above produced these bytes; the Record was bound on every call that went through the enforcement point (the hook, in CI); the decisions on those calls appear in this signed order, with the policy text in the packet, and were not edited after sealing.",
    "",
    "Does not prove: that every action the agent took passed through the hook (a call made outside it is not seen, and a disabled hook records nothing); that the calls happened in this order; what a shell command did; what followed an `ask`, where the hook recorded an escalation and not whether the human saw it; that the Declaration was the right policy. The trace sat unsigned on the runner until it was sealed. Custody is provable. Judgment is not.",
    "",
    "</details>",
    "",
  );
  return out.join("\n");
}
