import { describe, expect, it } from "vitest";
import { detectAlerts, stabilizeIds } from "./engine.ts";
import { extractIocs } from "./ioc.ts";
import { maskDocuments } from "./mask.ts";
import { parseWeb } from "./parse.ts";
import { matchQuery, parseQuery } from "./query.ts";
import { TECHNIQUE_TACTICS, attacksFor, defaultTuning, RULES } from "./rules.ts";
import { buildSeed } from "./seed.ts";
import { formatStamp, isRfc1918, plural, verdictLabel } from "./format.ts";
import { validateImport } from "./import-schema.ts";
import { buildExport } from "./report.ts";

const seed = buildSeed();

function count(query: string, events = seed.events) {
  const parsed = parseQuery(query);
  expect(parsed.error, parsed.error).toBeUndefined();
  return events.filter((event) => matchQuery(event, parsed.ast)).length;
}

describe("polish acceptance", () => {
  it("ip matches src or dst and leading minus negates", () => {
    expect(count("ip:203.0.113.99")).toBe(count("dst:203.0.113.99"));
    expect(count("ip:203.0.113.99")).toBe(63);
    expect(count("ip:203.0.113.45")).toBe(225);
    expect(count("-ip:203.0.113.45")).toBe(seed.events.length - 225);
    expect(count("-ip:203.0.113.45")).toBe(3125);
  });

  it("ioc ip counts match the log query", () => {
    const iocs = extractIocs(seed.events);
    for (const [ip, expected] of [
      ["10.20.4.8", 440],
      ["203.0.113.45", 225],
      ["198.51.100.23", 156],
      ["10.20.9.9", 20],
    ] as const) {
      expect(iocs.find((row) => row.type === "ip" && row.value === ip)?.count).toBe(expected);
      expect(count(`ip:${ip}`)).toBe(expected);
    }
  });

  it("evidence ids equal event counts", () => {
    for (const alert of seed.alerts) {
      expect(alert.evidenceIds.length, alert.id).toBe(alert.eventCount);
    }
  });

  it("keeps A-024 when AUTH-04 failures is 7", () => {
    const tuning = { ...defaultTuning(), "AUTH-04.failures": 7 };
    const next = stabilizeIds(detectAlerts(seed.events, { tuning }), seed.alerts);
    expect(next.find((alert) => alert.key === "FW-01|10.20.9.9")?.id).toBe("A-024");
    expect(next.some((alert) => alert.key === "AUTH-04|10.20.2.15")).toBe(false);
  });

  it("maps every technique to its ATT&CK 16.1 tactics", () => {
    const table: Record<string, string[]> = {
      "T1021.001": ["Lateral Movement"],
      T1046: ["Discovery"],
      "T1087.001": ["Discovery"],
      "T1071.001": ["Command and Control"],
      "T1548.003": ["Privilege Escalation", "Defense Evasion"],
      T1098: ["Persistence", "Privilege Escalation"],
      T1078: ["Initial Access", "Persistence", "Privilege Escalation", "Defense Evasion"],
    };
    for (const [id, tactics] of Object.entries(table)) {
      expect(TECHNIQUE_TACTICS[id]).toEqual(tactics);
    }
    expect(TECHNIQUE_TACTICS.T1078).not.toContain("Credential Access");
  });

  it("masks every export with one ip map and no raw addresses", () => {
    const users = ["ops-admin", "svc-backup", "finance-01"];
    const hosts = ["bastion-01.larkspur.example", "dc-01.larkspur.example"];
    const raw = [
      "ops-admin at 203.0.113.45 on bastion-01.larkspur.example",
      "svc-backup 203.0.113.45 dc-01.larkspur.example",
      "finance-01 10.20.4.8",
    ];
    const masked = maskDocuments(raw, users, hosts);
    const ip = /\b\d{1,3}(\.\d{1,3}){3}\b/;
    for (const document of masked.documents) {
      expect(document).not.toMatch(ip);
      for (const name of [...users, ...hosts]) expect(document).not.toContain(name);
    }
    expect(masked.documents[0]).toContain(masked.map["203.0.113.45"]);
    expect(masked.documents[1]).toContain(masked.map["203.0.113.45"]);
  });

  it("searches imported web lines including status, ipv6, and a term", () => {
    const rows = [
      '2001:db8::5 - - [17/Nov/2026:02:00:00 +0000] "GET /a HTTP/1.1" 200 10 "-" "ua"',
      '198.51.100.23 - - [17/Nov/2026:02:00:01 +0000] "GET /MALFORMED HTTP/1.1" 400 10 "-" "ua"',
    ];
    while (rows.length < 32) {
      rows.push(
        `198.51.100.23 - - [17/Nov/2026:02:00:${String(rows.length).padStart(2, "0")} +0000] "GET /ok HTTP/1.1" 200 10 "-" "ua"`,
      );
    }
    const parsed = parseWeb(rows.join("\n"), { imported: true });
    expect(parsed.events).toHaveLength(32);
    const events = parsed.events.map((event) => ({ ...event, imported: true as const }));
    const run = (query: string) => {
      const ast = parseQuery(query).ast;
      return events.filter((event) => event.imported && matchQuery(event, ast)).length;
    };
    expect(run("status:400")).toBe(1);
    expect(run("ip:2001:db8::5")).toBe(1);
    expect(run("MALFORMED")).toBe(1);
  });

  it("formats stamps, plurals, and verdict labels", () => {
    expect(formatStamp("2026-11-17T03:52:00.000Z")).toBe("2026-11-17 03:52:00 UTC");
    expect(plural(1, "alert")).toBe("1 alert");
    expect(plural(2, "event")).toBe("2 events");
    expect(verdictLabel("true_positive")).toBe("True positive");
    expect(isRfc1918("10.20.9.9")).toBe(true);
    expect(isRfc1918("203.0.113.45")).toBe(false);
  });

  it("keeps a note that starts with Update through export and import", () => {
    const exported = buildExport({
      generatedAt: "2026-11-18T12:00:00.000Z",
      alerts: seed.alerts.slice(0, 1),
      incidents: [],
      iocs: [],
      triage: {
        [seed.alerts[0]!.key]: {
          verdict: "true_positive",
          status: "in_progress",
          note: "Update: blocked at edge",
          confidence: "High",
          playbook: {},
          history: [],
        },
      },
    });
    expect(exported.schemaVersion).toBe(2);
    const imported = validateImport(JSON.stringify(exported));
    expect(imported.ok).toBe(true);
    if (imported.ok) {
      expect(imported.preview.bundle.triage?.[seed.alerts[0]!.key]?.note).toBe(
        "Update: blocked at edge",
      );
    }
  });

  it("gives every playbook 4 to 6 steps and limits T1046 to RFC1918", () => {
    for (const rule of RULES) {
      expect(rule.playbook.length, rule.id).toBeGreaterThanOrEqual(4);
      expect(rule.playbook.length, rule.id).toBeLessThanOrEqual(6);
    }
    expect(attacksFor("FW-01", "10.20.9.9").map((item) => item.id)).toContain("T1046");
    expect(attacksFor("FW-01", "198.51.100.23").map((item) => item.id)).not.toContain("T1046");
  });

  it("uses a vhost or a dash as the web host", () => {
    const parsed = parseWeb(
      '198.51.100.23 - - [17/Nov/2026:01:12:00 +0000] "GET /health HTTP/1.1" 200 40 "-" "ua"',
    );
    expect(parsed.events[0]?.host).toBe("-");
    expect(parsed.events[0]?.fields.ip).toBe("198.51.100.23");
  });
});
