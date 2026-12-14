import { createFileRoute } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { MarkdownView } from "@/components/siren/markdown-view";
import { useSession } from "@/components/siren/state";
import { referenceVerdict } from "@/lib/siren/engine";
import { formatStamp, verdictLabel } from "@/lib/siren/format";
import { extractIocs, attachAlerts } from "@/lib/siren/ioc";
import { maskIf } from "@/lib/siren/mask";
import {
  alertCsv,
  buildExport,
  exportFilename,
  iocCsv,
  narrativeFor,
  reportMarkdown,
  tagIocs,
} from "@/lib/siren/report";

export const Route = createFileRoute("/report")({
  head: () => ({
    meta: [
      { title: "Report · Sirenlog" },
      {
        name: "description",
        content: "Build and export a triage report for the fictional Larkspur case.",
      },
    ],
    links: [{ rel: "canonical", href: "https://sirenlog.zighresume.com/report" }],
  }),
  component: ReportPage,
});

function ReportPage() {
  const session = useSession();
  const [copied, setCopied] = useState(false);
  const [generatedAt, setGeneratedAt] = useState("2026-11-18T00:00:00.000Z");
  useEffect(() => {
    setGeneratedAt(new Date().toISOString());
  }, []);
  const [includeBenign, setIncludeBenign] = useState(true);
  const [includeScorecard, setIncludeScorecard] = useState(false);
  const [caseId, setCaseId] = useState("LS-2026-0042");
  const [rangeFrom, setRangeFrom] = useState("");
  const [rangeTo, setRangeTo] = useState("");
  const iocs = attachAlerts(
    extractIocs(session.events).filter(
      (row) => session.persisted.flags[`${row.type}|${row.value}`],
    ),
    session.alerts,
  );
  const incident = session.incidents[0];
  const narrative = incident
    ? session.persisted.narratives[incident.id] || narrativeFor(incident, session.alerts)
    : "No incident selected.";
  const summary =
    session.persisted.summary ||
    `The 17 November lab day produced ${session.alerts.length} alerts. One chain spans auth, web, Windows, and the firewall. Several other alerts are decoys.`;
  const alerts = includeBenign
    ? session.alerts
    : session.alerts.filter((alert) => {
        const verdict = session.triageOf(alert.key).verdict;
        return verdict !== "false_positive" && verdict !== "benign";
      });
  const fromIso = rangeFrom.length >= 16 ? `${rangeFrom}:00.000Z` : "";
  const toIso = rangeTo.length >= 16 ? `${rangeTo}:00.000Z` : "";
  const ranged = alerts.filter((alert) => {
    if (fromIso && alert.firstSeen < fromIso) return false;
    if (toIso && alert.firstSeen > toIso) return false;
    return true;
  });
  const rangeLabel =
    fromIso && toIso ? `${formatStamp(fromIso)} to ${formatStamp(toIso)}` : undefined;
  let markdown = reportMarkdown({
    title: session.persisted.reportTitle,
    caseId,
    analyst: session.persisted.analyst,
    summary,
    narrative,
    alerts: ranged,
    triage: session.persisted.triage,
    iocs,
    generatedAt: formatStamp(generatedAt),
    rangeLabel,
    flags: session.persisted.flags,
    evidence: (alert) =>
      alert.evidenceIds.slice(0, 5).map((id) => session.eventById(id)?.raw ?? id),
  });
  if (includeScorecard) {
    const rows = session.alerts.filter((alert) => !alert.manual && !alert.imported);
    const matched = rows.filter(
      (alert) =>
        session.triageOf(alert.key).verdict ===
        referenceVerdict(alert.ruleId, alert.primary).verdict,
    );
    markdown += `\n## Reference scorecard\n\n${matched.length} of ${rows.length} match the reference.\n`;
    for (const alert of rows) {
      const reference = referenceVerdict(alert.ruleId, alert.primary);
      markdown += `- ${alert.id}: yours ${verdictLabel(session.triageOf(alert.key).verdict)}; reference ${verdictLabel(reference.verdict)}\n`;
    }
  }
  const tagged = tagIocs(iocs, session.persisted.flags);
  const json = JSON.stringify(
    buildExport({
      generatedAt,
      alerts: ranged,
      incidents: session.incidents,
      iocs: tagged,
      triage: session.persisted.triage,
    }),
    null,
    2,
  );
  const alertsFile = alertCsv(ranged, session.persisted.triage);
  const iocFile = iocCsv(iocs, session.persisted.flags);
  const packed = maskIf(
    session.persisted.maskExports,
    [markdown, json, alertsFile, iocFile, markdown],
    session.events,
  );
  markdown = packed[0] ?? markdown;
  const jsonOut = packed[1] ?? json;
  const alertsOut = packed[2] ?? alertsFile;
  const iocsOut = packed[3] ?? iocFile;
  const copyOut = packed[4] ?? markdown;
  const titleMissing = !session.persisted.reportTitle.trim();
  const download = (filename: string, body: string, type: string) => {
    if (titleMissing) return;
    const blob = new Blob([body], { type });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = filename;
    anchor.click();
    URL.revokeObjectURL(url);
  };
  return (
    <div>
      <h1 className="text-2xl font-semibold" data-tour="report">
        Report
      </h1>
      <div className="mt-2 grid min-w-0 max-w-full gap-2 text-sm [&>*]:min-w-0">
        <label>
          Title
          <input
            className="mt-1 block w-full border border-border bg-surface px-2 max-[1024px]:min-h-11"
            value={session.persisted.reportTitle}
            aria-invalid={titleMissing ? true : undefined}
            aria-describedby={titleMissing ? "title-error" : undefined}
            onChange={(event) => session.setReportField("reportTitle", event.target.value)}
          />
          {titleMissing ? (
            <p id="title-error" role="alert">
              Add a title before exporting.
            </p>
          ) : null}
        </label>
        <label>
          Case ID
          <input
            className="mt-1 block w-full border border-border bg-surface px-2 max-[1024px]:min-h-11"
            aria-label="Case ID"
            value={caseId}
            onChange={(event) => setCaseId(event.target.value)}
          />
        </label>
        <label>
          From
          <input
            className="mt-1 block w-full max-w-full border border-border bg-surface px-2"
            type="datetime-local"
            aria-label="Report from"
            value={rangeFrom}
            onChange={(event) => setRangeFrom(event.target.value)}
          />
        </label>
        <label>
          To
          <input
            className="mt-1 block w-full max-w-full border border-border bg-surface px-2"
            type="datetime-local"
            aria-label="Report to"
            value={rangeTo}
            onChange={(event) => setRangeTo(event.target.value)}
          />
        </label>
        <label>
          Analyst
          <input
            className="mt-1 block w-full border border-border bg-surface px-2 max-[1024px]:min-h-11"
            value={session.persisted.analyst}
            onChange={(event) => session.setReportField("analyst", event.target.value)}
          />
        </label>
        <label>
          Executive summary
          <textarea
            className="mt-1 block w-full min-h-24 border border-border bg-surface p-2"
            value={session.persisted.summary}
            placeholder={summary}
            onChange={(event) => session.setReportField("summary", event.target.value)}
          />
        </label>
        <label className="hit flex max-w-full flex-wrap items-center gap-2">
          <input
            type="checkbox"
            checked={includeBenign}
            onChange={(event) => setIncludeBenign(event.target.checked)}
          />{" "}
          Include false positives and benign
        </label>
        <label className="hit flex max-w-full flex-wrap items-center gap-2">
          <input
            type="checkbox"
            checked={includeScorecard}
            onChange={(event) => setIncludeScorecard(event.target.checked)}
          />{" "}
          Include scorecard
        </label>
        <label className="hit flex max-w-full flex-wrap items-center gap-2">
          <input
            type="checkbox"
            checked={session.persisted.maskExports}
            onChange={(event) => session.setReportField("maskExports", event.target.checked)}
          />{" "}
          Mask IPs and usernames in exports
        </label>
        <fieldset className="min-w-0 max-w-full">
          <legend>Print mode</legend>
          <label className="hit mr-3 flex max-w-full flex-wrap items-center gap-2">
            <input
              type="radio"
              name="print"
              checked={session.persisted.printMode === "executive"}
              onChange={() => session.setReportField("printMode", "executive")}
            />{" "}
            Executive summary (1 page)
          </label>
          <label className="hit flex max-w-full flex-wrap items-center gap-2">
            <input
              type="radio"
              name="print"
              checked={session.persisted.printMode === "full"}
              onChange={() => session.setReportField("printMode", "full")}
            />{" "}
            Full triage report
          </label>
        </fieldset>
      </div>
      <div className="mt-3 flex flex-wrap gap-2">
        <button
          className="hit px-3 text-sm"
          disabled={titleMissing}
          onClick={() => {
            if (titleMissing) return;
            void navigator.clipboard?.writeText(copyOut);
            setCopied(true);
          }}
        >
          Copy report as Markdown
        </button>
        <button
          className="hit px-3 text-sm"
          disabled={titleMissing}
          onClick={() => download(exportFilename("md", "2026-11-18"), markdown, "text/markdown")}
        >
          Download Markdown
        </button>
        <button
          className="hit px-3 text-sm"
          disabled={titleMissing}
          onClick={() =>
            download(exportFilename("json", "2026-11-18"), jsonOut, "application/json")
          }
        >
          Download JSON
        </button>
        <button
          className="hit px-3 text-sm"
          disabled={titleMissing}
          onClick={() =>
            download(exportFilename("alerts.csv", "2026-11-18"), alertsOut, "text/csv")
          }
        >
          Download alert CSV
        </button>
        <button
          className="hit px-3 text-sm"
          disabled={titleMissing}
          onClick={() => download(exportFilename("iocs.csv", "2026-11-18"), iocsOut, "text/csv")}
        >
          Download IOC CSV
        </button>
        <button
          className="hit bg-accent px-3 text-sm text-accent-fg"
          disabled={titleMissing}
          onClick={() => window.print()}
        >
          Save as PDF
        </button>
      </div>
      {copied ? <p role="status">Markdown copied.</p> : null}
      <article className="mt-4 min-w-0 max-w-full border border-border bg-surface p-4">
        <h2 className="text-lg font-semibold">Preview</h2>
        <MarkdownView source={markdown} />
      </article>
    </div>
  );
}
