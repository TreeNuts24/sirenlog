import type { IocRow } from "./ioc.ts";
import type { TriageRecord } from "./triage.ts";
import { formatStamp, verdictLabel } from "./format.ts";
import { RULE_BY_ID, OFFICIAL_TACTICS, TECHNIQUE_TACTICS } from "./rules.ts";
import type { Alert, Incident } from "./types.ts";

type TriageMap = Record<string, TriageRecord | undefined>;

export function csvCell(value: string): string {
  const needsPrefix = /^[=+\-@\t\r]/.test(value);
  const safe = needsPrefix ? `'${value}` : value;
  if (/[",\n\r]/.test(safe)) return `"${safe.replace(/"/g, '""')}"`;
  return safe;
}

export function toCsv(rows: string[][]): string {
  return rows.map((row) => row.map((cell) => csvCell(cell)).join(",")).join("\r\n");
}

export function alertCsv(alerts: Alert[], triage: TriageMap): string {
  const header = [
    "id",
    "rule",
    "title",
    "severity",
    "risk",
    "status",
    "verdict",
    "first_seen",
    "entities",
    "note",
    "confidence",
    "tactic",
  ];
  const lines = alerts.map((alert) => {
    const state = triage[alert.key];
    return [
      alert.id,
      alert.ruleId,
      alert.title,
      alert.severity,
      String(alert.risk),
      state?.status ?? "new",
      state?.verdict ?? "unreviewed",
      alert.firstSeen,
      [...alert.entities.ips, ...alert.entities.users].join(" "),
      state?.note ?? "",
      alert.confidence,
      alert.tactic,
    ];
  });
  return toCsv([header, ...lines]);
}

export function tagIocs<T extends { type: string; value: string }>(
  rows: T[],
  tags: Record<string, string>,
): Array<T & { tag: string }> {
  return rows.map((row) => ({ ...row, tag: tags[`${row.type}|${row.value}`] ?? "" }));
}

export function iocCsv(rows: IocRow[], tags: Record<string, string> = {}): string {
  return toCsv([
    ["type", "value", "count", "first_seen", "last_seen", "sources", "tag", "alerts"],
    ...rows.map((row) => [
      row.type,
      row.value,
      String(row.count),
      row.firstSeen,
      row.lastSeen,
      row.sources.join("|"),
      tags[`${row.type}|${row.value}`] ?? "",
      row.alerts.join("|"),
    ]),
  ]);
}

function labelSeverity(value: string): string {
  if (!value) return value;
  return value.charAt(0).toUpperCase() + value.slice(1);
}

export function reportMarkdown(input: {
  title: string;
  caseId: string;
  analyst: string;
  summary: string;
  narrative: string;
  alerts: Alert[];
  triage: TriageMap;
  iocs: IocRow[];
  generatedAt: string;
  rangeLabel?: string;
  flags?: Record<string, string>;
  evidence?: (alert: Alert) => string[];
}): string {
  const verdictOf = (alert: Alert) => input.triage[alert.key]?.verdict ?? "unreviewed";
  const main = input.alerts.filter((alert) => {
    const verdict = verdictOf(alert);
    return verdict !== "false_positive" && verdict !== "benign";
  });
  const appendix = input.alerts.filter((alert) => {
    const verdict = verdictOf(alert);
    return verdict === "false_positive" || verdict === "benign";
  });
  const lines = [
    `# ${input.title}`,
    "",
    "FICTIONAL – PORTFOLIO DEMONSTRATION",
    "",
    `- Case: ${input.caseId}`,
    `- Analyst: ${input.analyst}`,
    `- Generated: ${input.generatedAt}`,
  ];
  if (input.rangeLabel) lines.push(`- Range: ${input.rangeLabel}`);
  lines.push(
    "",
    "## Executive summary",
    "",
    input.summary,
    "",
    "## Incident narrative",
    "",
    input.narrative,
    "",
    "## Alerts",
    "",
    "| ID | Rule | Severity | Verdict | Title |",
    "| --- | --- | --- | --- | --- |",
  );
  for (const alert of main) {
    lines.push(
      `| ${alert.id} | ${alert.ruleId} | ${labelSeverity(alert.severity)} | ${verdictLabel(verdictOf(alert))} | ${alert.title.replace(/\|/g, "/")} |`,
    );
  }
  lines.push("", "## Notes", "");
  const noted = input.alerts.filter((alert) => (input.triage[alert.key]?.note ?? "").trim());
  if (!noted.length) lines.push("None");
  for (const alert of noted) lines.push(`- ${alert.id}: ${input.triage[alert.key]?.note ?? ""}`);
  lines.push("", "## True positive evidence", "");
  const positives = input.alerts.filter((alert) => verdictOf(alert) === "true_positive");
  if (!positives.length) lines.push("None");
  for (const alert of positives) {
    lines.push("", alert.id);
    const rows = (input.evidence?.(alert) ?? []).slice(0, 5);
    if (!rows.length) lines.push("None");
    for (const row of rows) lines.push(row);
  }
  lines.push("", "## Flagged indicators", "");
  if (!input.iocs.length) lines.push("None flagged.");
  for (const ioc of input.iocs) {
    const tag = input.flags?.[`${ioc.type}|${ioc.value}`] ?? "";
    lines.push(tag ? `- ${ioc.value} ${tag}` : `- ${ioc.type}: ${ioc.value} (${ioc.count})`);
  }
  lines.push("", "## Timeline", "");
  if (!input.alerts.length) lines.push("None");
  for (const alert of input.alerts) {
    lines.push(`- ${formatStamp(alert.firstSeen)} ${alert.id} ${alert.title}`);
  }
  lines.push("", "## ATT&CK", "", "| Tactic | Technique |", "| --- | --- |");
  for (const tactic of OFFICIAL_TACTICS) {
    const techniques = [
      ...new Set(
        input.alerts.flatMap(
          (alert) =>
            RULE_BY_ID.get(alert.ruleId)
              ?.attack.filter((item) => (TECHNIQUE_TACTICS[item.id] ?? []).includes(tactic))
              .map((item) => `${item.id} ${item.name}`) ?? [],
        ),
      ),
    ];
    if (techniques.length) lines.push(`| ${tactic} | ${techniques.join(", ")} |`);
  }
  lines.push(
    "",
    "## Recommendations",
    "",
    "Contain the host, reset passwords that succeeded, and block the external addresses.",
    "",
    "## Appendix",
    "",
  );
  if (!appendix.length) lines.push("None");
  for (const alert of appendix) {
    lines.push(`- ${alert.id} ${alert.ruleId} ${verdictLabel(verdictOf(alert))} ${alert.title}`);
  }
  lines.push("");
  return lines.join("\n");
}

export function narrativeFor(incident: Incident | undefined, alerts: Alert[]): string {
  if (!incident) return "No incident selected.";
  const related = alerts.filter((alert) => incident.alertIds.includes(alert.id));
  const ips = incident.entities.ips
    .filter((ip) => ip.startsWith("198.") || ip.startsWith("203."))
    .slice(0, 4);
  const users = incident.entities.users.slice(0, 4);
  return [
    `Between ${formatStamp(incident.firstSeen)} and ${formatStamp(incident.lastSeen)}, activity touched ${ips.join(", ") || "internal hosts"}.`,
    users.length
      ? `Accounts in the chain: ${users.join(", ")}.`
      : "No account name was attached to this group.",
    `${related.length} alerts fired across ${incident.sources.join(", ")}.`,
    "What to do next: contain the host, reset the passwords that succeeded, block the external addresses at the edge, and keep this export as the evidence note.",
  ].join(" ");
}

export function buildExport(input: {
  generatedAt: string;
  alerts: Alert[];
  incidents: Incident[];
  iocs: IocRow[];
  triage: TriageMap;
}) {
  return {
    schemaVersion: 2 as const,
    tool: "Sirenlog",
    version: "1.0.0",
    generatedAt: input.generatedAt,
    caseId: "LS-2026-0042",
    case: { id: "LS-2026-0042" },
    alerts: input.alerts,
    incidents: input.incidents,
    iocs: input.iocs,
    triage: input.triage,
    timeline: input.incidents.map((incident) => ({
      id: incident.id,
      firstSeen: incident.firstSeen,
      lastSeen: incident.lastSeen,
      alertIds: incident.alertIds,
    })),
    notes: Object.fromEntries(
      Object.entries(input.triage)
        .filter((entry): entry is [string, TriageRecord] => Boolean(entry[1]?.note))
        .map(([key, record]) => [key, record.note]),
    ),
  };
}

export function exportFilename(
  kind: "md" | "json" | "alerts.csv" | "iocs.csv",
  day: string,
): string {
  const ext = kind === "md" ? "md" : kind === "json" ? "json" : kind;
  return `sirenlog-larkspur-LS-2026-0042-${day}.${ext}`;
}
