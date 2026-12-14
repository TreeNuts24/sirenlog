import { buildIncidents, detectAlerts, type DetectOptions } from "./engine.ts";
import { looksBinary, parseByFormat, scoreFormat, type ParseOptions } from "./parse.ts";
import type { Alert, Incident, NormalizedEvent, SourceType, UnparsedLine } from "./types.ts";

export type AnalyzeResult = {
  format: SourceType;
  confidence: number;
  events: NormalizedEvent[];
  unparsed: UnparsedLine[];
  skipped: number;
  truncated: number;
  lineNotice?: string;
  alerts: Alert[];
  incidents: Incident[];
  formatCounts: Record<SourceType, number>;
};

export class AnalyzeCancelled extends Error {
  constructor() {
    super("Cancelled");
    this.name = "AnalyzeCancelled";
  }
}

const LINE_CAP = 50_000;
const BYTE_CAP = 5 * 1024 * 1024;

function emptyCounts(): Record<SourceType, number> {
  return { auth: 0, web: 0, firewall: 0, windows: 0 };
}

function takeAutoLine(
  line: string,
  lineNo: number,
  options: ParseOptions,
  events: NormalizedEvent[],
  unparsed: UnparsedLine[],
  stats: { skipped: number; truncated: number },
  ctx: { firewallCsv: boolean },
) {
  if (!line.trim()) {
    stats.skipped += 1;
    return;
  }
  if (/^time\s*,\s*action\s*,/i.test(line.trim())) {
    ctx.firewallCsv = true;
    stats.skipped += 1;
    return;
  }
  if (ctx.firewallCsv && line.includes(",")) {
    const parsed = parseByFormat(
      "firewall",
      `time,action,src,dst,proto,sport,dport,bytes_out,bytes_in\n${line}`,
      options,
    );
    if (parsed.events.length) {
      stats.truncated += parsed.truncated;
      for (const event of parsed.events) events.push({ ...event, line: lineNo });
      return;
    }
  }
  const scored = scoreFormat(line);
  const total =
    scored.scores.auth + scored.scores.web + scored.scores.firewall + scored.scores.windows;
  if (total === 0) {
    unparsed.push({ line: lineNo, raw: line.slice(0, 500), reason: "Unrecognized line" });
    return;
  }
  const parsed = parseByFormat(scored.format, line, options);
  stats.truncated += parsed.truncated;
  if (!parsed.events.length) {
    const row = parsed.unparsed[0];
    unparsed.push({
      line: lineNo,
      raw: (row?.raw ?? line).slice(0, 500),
      reason: row?.reason ?? "Unparsed",
    });
    return;
  }
  for (const event of parsed.events) events.push({ ...event, line: lineNo });
  stats.skipped += parsed.skipped;
}

export function rejectUpload(text: string, bytes: number): string | null {
  if (bytes > BYTE_CAP || text.length > BYTE_CAP)
    return "File is larger than 5 MB. Nothing was imported.";
  if (looksBinary(text))
    return "This file looks binary. Sirenlog only reads text logs. Nothing was imported.";
  return null;
}

export async function analyzeText(
  text: string,
  format: SourceType | "auto",
  parseOptions: ParseOptions,
  detectOptions: DetectOptions,
  onProgress: (done: number, total: number) => void,
  isAborted: () => boolean,
): Promise<AnalyzeResult> {
  const lines = text.split(/\n/);
  const limited = lines.slice(0, LINE_CAP);
  const lineNotice = lines.length > LINE_CAP ? "Parsed the first 50,000 lines." : undefined;
  const chunk = 2500;
  const events: NormalizedEvent[] = [];
  const unparsed: UnparsedLine[] = [];
  let skipped = 0;
  let truncated = 0;
  let formatName: SourceType = format === "auto" ? "auth" : format;
  let confidence = 1;
  if (format === "auto") {
    const stats = { skipped: 0, truncated: 0 };
    const scored = scoreFormat(limited.join("\n"));
    const ctx = { firewallCsv: false };
    formatName = scored.format;
    confidence = scored.confidence;
    for (let i = 0; i < limited.length; i += 1) {
      if (i % 2500 === 0) {
        if (isAborted()) throw new AnalyzeCancelled();
        onProgress(i, limited.length);
        await new Promise((resolve) => setTimeout(resolve, 0));
      }
      takeAutoLine(limited[i] ?? "", i + 1, parseOptions, events, unparsed, stats, ctx);
    }
    skipped = stats.skipped;
    truncated = stats.truncated;
  } else {
    for (let i = 0; i < limited.length; i += chunk) {
      if (isAborted()) throw new AnalyzeCancelled();
      const slice = limited.slice(i, i + chunk).join("\n");
      const parsed = parseByFormat(format, slice, parseOptions);
      formatName = parsed.format;
      confidence = parsed.confidence;
      for (const event of parsed.events) events.push({ ...event, line: event.line + i });
      for (const row of parsed.unparsed) unparsed.push({ ...row, line: row.line + i });
      skipped += parsed.skipped;
      truncated += parsed.truncated;
      onProgress(Math.min(limited.length, i + chunk), limited.length);
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
  }
  if (isAborted()) throw new AnalyzeCancelled();
  const alerts = detectAlerts(events, detectOptions);
  const incidents = buildIncidents(alerts);
  const formatCounts = emptyCounts();
  for (const event of events) formatCounts[event.source] += 1;
  return {
    format: formatName,
    confidence,
    events,
    unparsed,
    skipped,
    truncated,
    lineNotice,
    alerts,
    incidents,
    formatCounts,
  };
}
