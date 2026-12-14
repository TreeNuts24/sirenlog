import { describe, expect, it } from "vitest";
import { analyzeText } from "./analyze.ts";
import { attachAlerts, extractIocs } from "./ioc.ts";
import { parseMarkdown } from "./markdown.ts";
import { maskIf } from "./mask.ts";
import { matchQuery, parseQuery } from "./query.ts";
import { iocCsv, reportMarkdown } from "./report.ts";
import { defaultEnabled, defaultTuning } from "./rules.ts";
import { buildSeed } from "./seed.ts";
import { EMPTY_TRIAGE } from "./triage.ts";

const detect = { tuning: defaultTuning(), enabled: defaultEnabled(), allowlist: [] as string[] };

describe("round 3", () => {
  it("parses an empty markdown heading without looping", () => {
    const blocks = parseMarkdown("# \nFICTIONAL still here\n");
    expect(blocks.some((block) => block.type === "p" && block.text.includes("FICTIONAL"))).toBe(
      true,
    );
  });

  it("auto-detects firewall CSV and still parses a malformed web line", async () => {
    const header = "time,action,src,dst,proto,sport,dport,bytes_out,bytes_in";
    const rows = Array.from({ length: 20 }, (_, index) => {
      const second = String(index).padStart(2, "0");
      return `2026-11-17T04:00:${second}Z,BLOCK,203.0.113.45,10.20.0.5,TCP,40000,${index + 1},100,0`;
    });
    const firewall = await analyzeText(
      [header, ...rows].join("\n"),
      "auto",
      { year: 2026, zone: "UTC", imported: true },
      detect,
      () => undefined,
      () => false,
    );
    expect(firewall.events.filter((event) => event.source === "firewall")).toHaveLength(20);
    expect(firewall.alerts).toHaveLength(1);
    const web = [
      '198.51.100.23 - - [17/Nov/2026:02:00:01 +0000] "GET /MALFORMED HTTP/1.1" 400 10 "-" "ua"',
    ];
    while (web.length < 32) {
      web.push(
        `198.51.100.23 - - [17/Nov/2026:02:00:${String(web.length).padStart(2, "0")} +0000] "GET /ok HTTP/1.1" 200 10 "-" "ua"`,
      );
    }
    const parsed = await analyzeText(
      web.join("\n"),
      "auto",
      { year: 2026, zone: "UTC", imported: true },
      detect,
      () => undefined,
      () => false,
    );
    expect(parsed.events).toHaveLength(32);
    const ast = parseQuery("status:400").ast;
    expect(parsed.events.filter((event) => matchQuery(event, ast))).toHaveLength(1);
  });

  it("keeps a quoted malformed request as a web event", async () => {
    const lines = Array.from({ length: 31 }, (_, index) => {
      const second = String(index).padStart(2, "0");
      return `198.51.100.23 - - [17/Nov/2026:02:00:${second} +0000] "GET /ok HTTP/1.1" 200 10 "-" "ua"`;
    });
    lines.push('198.51.100.70 - - [20/Nov/2026:05:01:01 +0000] "MALFORMED" 400 0 "-" "-"');
    const parsed = await analyzeText(
      lines.join("\n"),
      "auto",
      { year: 2026, zone: "UTC", imported: true },
      detect,
      () => undefined,
      () => false,
    );
    expect(parsed.events.filter((event) => event.source === "web")).toHaveLength(32);
    expect(parsed.unparsed).toHaveLength(0);
    const bad = parsed.events.find((event) => event.fields.status === 400);
    expect(bad?.fields.method ?? "").toBe("");
    expect(bad?.fields.path ?? "").toBe("");
    expect(bad?.fields.rawPath).toBe("MALFORMED");
    expect(bad?.fields.bytes).toBe(0);
    expect(bad?.raw).toContain('"MALFORMED"');
    const seed = buildSeed();
    expect(seed.events).toHaveLength(3350);
    expect(seed.alerts).toHaveLength(24);
  });

  it("writes markdown from the same sections as the PDF and fills IOC alerts", () => {
    const seed = buildSeed();
    const wanted = ["A-011", "A-023", "A-008"].map((id) => {
      const alert = seed.alerts.find((item) => item.id === id);
      if (!alert) throw new Error(id);
      return alert;
    });
    const [a011, a023, a008] = wanted;
    const triage = {
      [a011.key]: {
        ...EMPTY_TRIAGE,
        verdict: "true_positive" as const,
        note: "contained the bastion host",
      },
      [a023.key]: {
        ...EMPTY_TRIAGE,
        verdict: "false_positive" as const,
        note: "scanner from the lab",
      },
      [a008.key]: { ...EMPTY_TRIAGE, verdict: "benign" as const, note: "finance shift" },
    };
    const evidence = a011.evidenceIds
      .slice(0, 1)
      .map((id) => seed.events.find((event) => event.id === id)?.raw ?? id);
    const markdown = reportMarkdown({
      title: "Sirenlog — Triage Report",
      caseId: "LS-2026-0042",
      analyst: "Analyst",
      summary: "s",
      narrative: "n",
      alerts: wanted,
      triage,
      iocs: attachAlerts(extractIocs(seed.events), seed.alerts).filter(
        (row) => row.value === "203.0.113.45",
      ),
      flags: { "ip|203.0.113.45": "malicious" },
      evidence: (alert) => (alert.id === "A-011" ? evidence : []),
      generatedAt: "2026-11-18 00:00:00 UTC",
    });
    expect(markdown).toContain("## Notes");
    expect(markdown).toContain("contained the bastion host");
    expect(markdown).toContain("scanner from the lab");
    expect(markdown).toContain("finance shift");
    expect(markdown).toContain("## True positive evidence");
    expect(markdown).toContain(evidence[0] ?? "A-011");
    expect(markdown).toContain("## Timeline");
    expect(markdown).toContain("## Appendix");
    expect(markdown).toContain("A-008");
    expect(markdown).toContain("A-023");
    const table = markdown.split("## Notes")[0] ?? "";
    expect(table).not.toContain("A-008");
    expect(table).not.toContain("A-023");
    expect(table).toContain("True positive");
    expect(table).toContain("Critical");
    const masked = maskIf(true, [markdown], seed.events)[0] ?? "";
    expect(masked).not.toContain("203.0.113.45");
    const csv = iocCsv(
      attachAlerts(extractIocs(seed.events), seed.alerts).filter(
        (row) => row.value === "203.0.113.45",
      ),
      { "ip|203.0.113.45": "malicious" },
    );
    expect(csv.trim().split(/\r?\n/).at(-1)).toMatch(
      /malicious,A-009\|A-011\|A-012\|A-013\|A-014\|A-015\|A-016$/,
    );
  });
});
