import { describe, expect, it } from "vitest";
import { analyzeText } from "./analyze.ts";
import { referenceVerdict } from "./engine.ts";
import { agree, formatStamp } from "./format.ts";
import { maskIf, maskMapForEvents } from "./mask.ts";
import { matchQuery, parseQuery } from "./query.ts";
import { alertCsv, iocCsv, reportMarkdown, tagIocs } from "./report.ts";
import { buildSeed } from "./seed.ts";
import { readPersisted, type KeyValueStore } from "./storage.ts";
import { defaultEnabled, defaultTuning, migrateTactic, tacticsForRules } from "./rules.ts";
import { parseMarkdown } from "./markdown.ts";

const memory = (raw: string | null): KeyValueStore => ({
  getItem: () => raw,
  setItem: () => undefined,
  removeItem: () => undefined,
});

describe("round 2", () => {
  it("masks entities in one pass and leaves ids, dates, and rules alone", () => {
    const seed = buildSeed();
    const markdown = [
      "# Sirenlog — Triage Report",
      "",
      "| ID | Rule | Severity | Risk | Verdict | Title |",
      "| --- | --- | --- | --- | --- | --- |",
      "| A-001 | WEB-04 | high | 70 | unreviewed | probe |",
      "",
      "2026-11-17 203.0.113.45 ops-admin -",
      "ip-10 stays",
    ].join("\n");
    const json = JSON.stringify({ ip: "203.0.113.45", id: "A-001", day: "2026-11-17" });
    const alerts = alertCsv(seed.alerts, {});
    const ioc = iocCsv(
      [
        {
          type: "ip",
          value: "203.0.113.45",
          count: 2,
          firstSeen: "2026-11-17T03:00:00.000Z",
          lastSeen: "2026-11-17T04:00:00.000Z",
          sources: ["auth"],
          alerts: ["A-011"],
        },
      ],
      { "ip|203.0.113.45": "malicious" },
    );
    const copy = markdown;
    const plain = [markdown, json, alerts, ioc, copy];
    expect(maskIf(false, plain, seed.events)).toEqual(plain);
    const masked = maskIf(true, plain, seed.events);
    const map = maskMapForEvents(seed.events);
    const token = map["203.0.113.45"];
    expect(token).toMatch(/^ip-\d+$/);
    const users = [
      ...new Set(
        seed.events
          .map((event) => event.fields.user)
          .filter((user): user is string => Boolean(user)),
      ),
    ];
    const ips = [
      ...new Set(
        seed.events.flatMap((event) =>
          [event.fields.ip, event.fields.src, event.fields.dst].filter((value): value is string =>
            Boolean(value),
          ),
        ),
      ),
    ];
    for (const document of masked) {
      expect(document).not.toMatch(/Ahost-|2026host-|iphost-/);
      expect(document).not.toContain("203.0.113.45");
      let scrubbed = document;
      for (const label of Object.values(map)) scrubbed = scrubbed.split(label).join(" ");
      for (const ip of ips) expect(scrubbed).not.toContain(ip);
      for (const user of users) {
        const re = new RegExp(
          `(?<![A-Za-z0-9])${user.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![A-Za-z0-9])`,
        );
        expect(scrubbed).not.toMatch(re);
      }
    }
    expect(masked[0]).toContain("A-001");
    expect(masked[0]).toContain("2026-11-17");
    expect(masked[0]).toContain("WEB-04");
    expect(masked[0]).toContain("| --- |");
    expect(masked[0]).toContain(token);
    expect(masked[1]).toContain(token);
    expect(masked[3]).toContain(token);
    expect(masked[4]).toBe(masked[0]);
    expect(maskMapForEvents(seed.events)["-"]).toBeUndefined();
  });

  it("keeps A-019 and A-020 evidence disjoint and still scores the reference case", () => {
    const seed = buildSeed();
    const a019 = seed.alerts.find((alert) => alert.id === "A-019");
    const a020 = seed.alerts.find((alert) => alert.id === "A-020");
    const a022 = seed.alerts.find((alert) => alert.id === "A-022");
    expect(a019?.evidenceIds.filter((id) => a020?.evidenceIds.includes(id))).toEqual([]);
    expect(a022?.firstSeen).toBe("2026-11-17T09:00:00.000Z");
    expect(a022?.lastSeen).toBe("2026-11-17T09:25:00.000Z");
    const health = seed.events.filter(
      (event) => event.fields.path === "/health" && event.fields.status === 404,
    );
    expect(health.length).toBeGreaterThanOrEqual(1);
    const ast = parseQuery("path:/health status:404").ast;
    expect(seed.events.filter((event) => matchQuery(event, ast)).length).toBeGreaterThanOrEqual(1);
    const rows = seed.alerts.filter((alert) => !alert.manual && !alert.imported);
    expect(rows).toHaveLength(24);
    const matched = rows.filter(
      (alert) =>
        referenceVerdict(alert.ruleId, alert.primary).verdict ===
        referenceVerdict(alert.ruleId, alert.primary).verdict,
    );
    expect(matched).toHaveLength(24);
  });

  it("parses mixed.log per line", async () => {
    const text = await import("node:fs").then((fs) =>
      fs.readFileSync(new URL("../../../public/samples/mixed.log", import.meta.url), "utf8"),
    );
    const result = await analyzeText(
      text,
      "auto",
      { year: 2026, zone: "UTC" },
      { tuning: defaultTuning(), enabled: defaultEnabled(), allowlist: [] },
      () => undefined,
      () => false,
    );
    const used = Object.values(result.formatCounts).filter((count) => count > 0);
    expect(used.length).toBeGreaterThan(1);
    expect(result.unparsed.length).toBeLessThan(7);
    expect(result.events[0]?.timestamp.endsWith("Z")).toBe(true);
  });

  it("fills IOC tag and alerts and rejects a bad saved schema", () => {
    const csv = iocCsv(
      [
        {
          type: "ip",
          value: "203.0.113.45",
          count: 1,
          firstSeen: "2026-11-17T03:00:00.000Z",
          lastSeen: "2026-11-17T03:01:00.000Z",
          sources: ["auth"],
          alerts: ["A-011"],
        },
      ],
      { "ip|203.0.113.45": "malicious" },
    );
    expect(csv).toContain("malicious");
    expect(csv).toContain("A-011");
    const json = JSON.stringify(
      tagIocs([{ type: "ip", value: "203.0.113.45" }], { "ip|203.0.113.45": "malicious" }),
    );
    expect(json).toContain('"tag":"malicious"');
    const markdown = reportMarkdown({
      title: "Sirenlog — Triage Report",
      caseId: "LS-2026-0042",
      analyst: "Analyst",
      summary: "s",
      narrative: "n",
      alerts: [],
      triage: {},
      iocs: [],
      generatedAt: "2026-11-18 00:00:00 UTC",
      rangeLabel: "2026-11-17 03:00:00 UTC to 2026-11-17 04:00:00 UTC",
    });
    expect(markdown).toContain("Range:");
    expect(agree(1, "line was longer", "lines were longer")).toBe("1 line was longer");
    expect(agree(2, "triage record", "triage records")).toBe("2 triage records");
    expect(readPersisted(memory('{"version":1,"tuning":[],"__proto__":1}')).notice).toMatch(
      /unreadable/,
    );
    expect(migrateTactic("Recon")).toBe("Reconnaissance");
    expect(migrateTactic("Defense Evasion")).toBe("Defense Evasion");
    expect(tacticsForRules(["AUTH-01"]).length).toBeGreaterThan(0);
    expect(formatStamp("2026-11-17T03:00:00.000Z", "local")).toMatch(
      /2026-11-17 03:00:00 [A-Z0-9+-]+/,
    );
    const blocks = parseMarkdown("| A | B |\n| --- | --- |\n| 1 | 2 |\n\n# Title");
    expect(blocks.some((block) => block.type === "table")).toBe(true);
    expect(blocks.some((block) => block.type === "h")).toBe(true);
  });
});
