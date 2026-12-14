import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { AnalyzeCancelled, analyzeText, rejectUpload } from "./analyze.ts";
import { buildIncidents, detectAlerts, referenceVerdict } from "./engine.ts";
import { classifyIp, haversineKm } from "./geo.ts";
import { validateImport } from "./import-schema.ts";
import { classify, defang, extractIocs, normalizeIp, refang } from "./ioc.ts";
import { inlineParts, parseMarkdown } from "./markdown.ts";
import { XSS_SAMPLES } from "./markdown.xss.fixture.ts";
import { maskText } from "./mask.ts";
import {
  looksBinary,
  parseAuth,
  parseByFormat,
  parseFirewall,
  parseWeb,
  parseWindows,
} from "./parse.ts";
import { highlightTerms, matchQuery, parseQuery } from "./query.ts";
import { alertCsv, buildExport, csvCell, narrativeFor, reportMarkdown } from "./report.ts";
import {
  resetAllTuning,
  resetAlertGroup,
  resetLogGroup,
  resetRuleTuning,
  ruleIsTuned,
} from "./filters.ts";
import { defaultTuning } from "./rules.ts";
import { buildSeed } from "./seed.ts";
import { readPersisted, writePersisted, type KeyValueStore } from "./storage.ts";
import { EMPTY_TRIAGE, applyTriage, noteLength, triageDirty } from "./triage.ts";
import type { NormalizedEvent, SourceType } from "./types.ts";

let seq = 0;
function ev(
  source: SourceType,
  timestamp: string,
  fields: NormalizedEvent["fields"],
  host = "bastion-01.larkspur.example",
): NormalizedEvent {
  seq += 1;
  return {
    id: `t-${seq}`,
    source,
    line: seq,
    raw: `${source} ${timestamp} ${JSON.stringify(fields)}`,
    timestamp,
    host,
    fields,
  };
}
const at = (h: number, m: number, s = 0) =>
  `2026-11-17T${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}.000Z`;
const has = (ruleId: string, events: NormalizedEvent[], tuning?: Record<string, number>) =>
  detectAlerts(events, tuning ? { tuning } : {}).some((alert) => alert.ruleId === ruleId);

describe("parsers", () => {
  it("parses auth variants, repeats, and year boundaries", () => {
    const text = [
      "Nov 17 03:12:45 bastion-01 sshd[9]: Failed password for invalid user admin from 203.0.113.45 port 22 ssh2",
      "Nov 17 03:12:46 bastion-01 sshd[9]: message repeated 3 times",
      "Nov 17 03:52:00 bastion-01 sshd[9]: Accepted publickey for svc-backup from 203.0.113.45 port 22 ssh2",
      "Jan  1 00:00:01 bastion-01 sshd[1]: Accepted password for ops-admin from 192.0.2.50 port 22 ssh2",
      "Dec 31 23:59:59 bastion-01 sshd[1]: Failed password for root from 203.0.113.45 port 22 ssh2",
      "2026-11-17T03:00:00Z bastion-01 sshd: Invalid user guest from 198.51.100.23",
      "not a log",
      "",
    ].join("\n");
    const parsed = parseAuth(text, { year: 2026 });
    expect(parsed.events.length).toBeGreaterThan(4);
    expect(parsed.events[0]?.fields.invalidUser).toBe(true);
    expect(parsed.events[0]?.fields.repeated).toBe(3);
    expect(parsed.unparsed.length).toBe(1);
    expect(parsed.skipped).toBe(1);
    const leap = parseAuth(
      "Feb 29 12:00:00 host sshd[1]: Accepted password for ops-admin from 192.0.2.50 port 22 ssh2",
      { year: 2024 },
    );
    expect(leap.events[0]?.timestamp.startsWith("2024-02-29")).toBe(true);
  });

  it("parses web combined logs, offsets, ipv6, and malformed requests", () => {
    const utc = parseWeb(
      '198.51.100.10 - - [17/Nov/2026:01:00:00 +0000] "GET /a HTTP/1.1" 200 10 "-" "ua"',
    );
    expect(utc.events[0]?.timestamp).toBe("2026-11-17T01:00:00.000Z");
    const zoned = parseWeb(
      '198.51.100.10 - - [17/Nov/2026:00:00:00 -0500] "GET /a HTTP/1.1" 200 10 "-" "ua"',
    );
    expect(zoned.events[0]?.timestamp).toBe("2026-11-17T05:00:00.000Z");
    const v6 = parseWeb(
      '[2001:db8::10] - - [17/Nov/2026:01:00:00 +0000] "GET /a HTTP/2" 404 - "-" "ua"',
    );
    expect(v6.events[0]?.fields.ip).toBe("[2001:db8::10]");
    const bad = parseWeb('198.51.100.10 - - [17/Nov/2026:01:00:00 +0000] "BROKEN" abc - "-" "-"');
    expect(bad.events[0]?.fields.malformed).toBe(true);
    const encoded = parseWeb(
      '198.51.100.10 - - [17/Nov/2026:01:00:00 +0000] "GET /assets/..%2F..%2Fexample-target.txt HTTP/1.1" 400 1 "-" "n"',
    );
    expect(encoded.events[0]?.fields.path).toContain("example-target.txt");
    expect(encoded.events[0]?.fields.rawPath).toContain("%2F");
  });

  it("parses firewall kv and csv, and windows jsonl", () => {
    const fw = parseFirewall(
      [
        "Nov 17 02:05:11 fw-edge-01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.23 DST=192.0.2.10 PROTO=TCP SPT=1 DPT=22 BYTES_OUT=60 USER=svc-backup",
        "time,action,src,dst,proto,sport,dport,bytes_out,bytes_in",
        "2026-11-17T02:06:00Z,ALLOW,10.20.1.15,203.0.113.99,TCP,1,8443,100,1",
      ].join("\n"),
      { year: 2026 },
    );
    expect(fw.events[0]?.fields.action).toBe("BLOCK");
    expect(fw.events[0]?.fields.user).toBe("svc-backup");
    expect(fw.events.some((event) => event.fields.action === "ALLOW")).toBe(true);
    const win = parseWindows(
      '{"TimeCreated":"2026-11-17T04:00:00.000Z","EventID":4625,"Computer":"dc-01.larkspur.example","EventData":{"TargetUserName":"guest","IpAddress":"203.0.113.45","LogonType":"10"}}\nnope',
    );
    expect(win.events[0]?.fields.eventId).toBe(4625);
    expect(win.unparsed.length).toBe(1);
  });

  it("auto-detects, caps long lines, and survives fuzz", () => {
    const detected = parseByFormat(
      "auto",
      "Nov 17 03:00:00 host sshd[1]: Failed password for root from 203.0.113.45 port 22 ssh2",
    );
    expect(detected.format).toBe("auth");
    const long = parseAuth(
      `Nov 17 03:00:00 host sshd[1]: Failed password for root from 203.0.113.45 port 22 ssh2 ${"A".repeat(9000)}`,
    );
    expect(long.truncated).toBeGreaterThan(0);
    expect(looksBinary("ok\u0000bad")).toBe(true);
    const start = Date.now();
    for (let i = 0; i < 40; i += 1) {
      const junk = Array.from({ length: 30 }, () => String.fromCharCode(32 + ((i * 17) % 90))).join(
        "",
      );
      expect(() => parseAuth(junk)).not.toThrow();
      expect(() => parseWeb(junk)).not.toThrow();
      expect(() => parseFirewall(junk)).not.toThrow();
      expect(() => parseWindows(junk)).not.toThrow();
    }
    expect(Date.now() - start).toBeLessThan(2000);
  });
});

describe("detections", () => {
  it("covers auth boundaries", () => {
    const fails = (n: number, endSecond = 0) =>
      Array.from({ length: n }, (_, i) =>
        ev(
          "auth",
          new Date(
            Date.parse(at(3, 0)) + i * (endSecond ? endSecond / Math.max(n - 1, 1) : 30_000),
          ).toISOString(),
          { kind: "failed", ip: "203.0.113.45", user: "root", outcome: "failure" },
        ),
      );
    expect(has("AUTH-01", fails(10))).toBe(true);
    expect(has("AUTH-01", fails(9))).toBe(false);
    expect(has("AUTH-01", fails(10, 600_000))).toBe(true);
    expect(has("AUTH-01", fails(10, 600_001))).toBe(false);
    const spray = (users: string[], extra = 0) =>
      users.flatMap((user) =>
        Array.from({ length: 1 + extra }, () =>
          ev("auth", at(4, 0), { kind: "failed", ip: "203.0.113.77", user, outcome: "failure" }),
        ),
      );
    expect(has("AUTH-02", spray(["a", "b", "c", "d", "e", "f", "g", "h"]))).toBe(true);
    expect(has("AUTH-02", spray(["a", "b", "c", "d", "e", "f", "g"]))).toBe(false);
    expect(has("AUTH-02", spray(["a", "b", "c", "d", "e", "f", "g", "h"], 3))).toBe(false);
    const names = (n: number) =>
      Array.from({ length: n }, (_, i) =>
        ev("auth", at(5, i), {
          kind: "failed",
          invalidUser: true,
          ip: "198.51.100.23",
          user: `name${i}`,
        }),
      );
    expect(has("AUTH-03", names(5))).toBe(true);
    expect(has("AUTH-03", names(4))).toBe(false);
    const success = (count: number, minutes: number) => [
      ...Array.from({ length: count }, (_, i) =>
        ev("auth", at(6, i), {
          kind: "failed",
          ip: "203.0.113.45",
          user: "deploy",
          outcome: "failure",
        }),
      ),
      ev("auth", at(6, minutes), {
        kind: "accepted",
        ip: "203.0.113.45",
        user: "deploy",
        outcome: "success",
      }),
    ];
    expect(has("AUTH-04", success(5, 20))).toBe(true);
    expect(has("AUTH-04", success(4, 20))).toBe(false);
    expect(has("AUTH-04", success(5, 30))).toBe(true);
    expect(has("AUTH-04", success(5, 31))).toBe(false);
    expect(
      has("AUTH-05", [
        ev("auth", at(2, 0), {
          kind: "accepted",
          ip: "10.20.3.21",
          user: "finance-01",
          outcome: "success",
        }),
      ]),
    ).toBe(true);
    expect(
      has("AUTH-05", [
        ev("auth", at(10, 0), {
          kind: "accepted",
          ip: "10.20.3.21",
          user: "finance-01",
          outcome: "success",
        }),
      ]),
    ).toBe(false);
    expect(
      has("AUTH-05", [
        ev("auth", at(2, 0), {
          kind: "accepted",
          ip: "10.20.1.15",
          user: "svc-backup",
          outcome: "success",
        }),
      ]),
    ).toBe(false);
    const travel = [
      ev("auth", at(9, 0), {
        kind: "accepted",
        ip: "192.0.2.50",
        user: "ops-admin",
        outcome: "success",
      }),
      ev("auth", at(9, 25), {
        kind: "accepted",
        ip: "198.51.100.200",
        user: "ops-admin",
        outcome: "success",
      }),
    ];
    expect(has("AUTH-06", travel)).toBe(true);
    expect(has("AUTH-06", travel, { ...defaultTuning(), "AUTH-06.distance": 20000 })).toBe(false);
    const brute = Array.from({ length: 10 }, (_, i) =>
      ev("auth", at(3, i), {
        kind: "failed",
        ip: "203.0.113.45",
        user: "root",
        outcome: "failure",
      }),
    );
    const priv = [
      ...brute,
      ev("auth", at(3, 12), {
        kind: "accepted",
        ip: "203.0.113.45",
        user: "svc-backup",
        outcome: "success",
      }),
      ev("auth", at(3, 13), {
        kind: "sudo",
        user: "svc-backup",
        command: "/usr/sbin/useradd support-tmp",
      }),
    ];
    expect(has("AUTH-07", priv)).toBe(true);
  });

  it("covers web, firewall, and windows boundaries", () => {
    expect(
      has("WEB-01", [
        ev(
          "web",
          at(1, 0),
          { ip: "198.51.100.23", path: "/a/../example-target.txt", status: 400 },
          "shop.larkspur.example",
        ),
      ]),
    ).toBe(true);
    expect(
      has("WEB-01", [
        ev(
          "web",
          at(1, 0),
          { ip: "198.51.100.23", path: "/products/cedar-tent", status: 200 },
          "shop.larkspur.example",
        ),
      ]),
    ).toBe(false);
    expect(
      has("WEB-02", [
        ev(
          "web",
          at(1, 1),
          { ip: "198.51.100.23", path: "/search?q=SQLI_PROBE_EXAMPLE", status: 403 },
          "shop.larkspur.example",
        ),
      ]),
    ).toBe(true);
    expect(
      has("WEB-03", [
        ev(
          "web",
          at(1, 2),
          { ip: "198.51.100.23", path: "/search?q=XSS_PROBE_EXAMPLE", status: 404 },
          "shop.larkspur.example",
        ),
      ]),
    ).toBe(true);
    const scan = Array.from({ length: 20 }, (_, i) =>
      ev(
        "web",
        at(1, 0, i),
        { ip: "198.51.100.23", path: `/x${i}`, status: 404, ua: "Nikto (illustrative)" },
        "shop.larkspur.example",
      ),
    );
    expect(has("WEB-04", scan)).toBe(true);
    const burst = (n: number) =>
      Array.from({ length: n }, (_, i) =>
        ev(
          "web",
          new Date(Date.parse(at(6, 0)) + i * 1000).toISOString(),
          { ip: "192.0.2.77", path: `/old${i}`, status: 404, ua: "cdn" },
          "shop.larkspur.example",
        ),
      );
    expect(has("WEB-04", burst(100))).toBe(true);
    expect(has("WEB-04", burst(99))).toBe(false);
    const sensitive = Array.from({ length: 10 }, (_, i) =>
      ev(
        "web",
        at(1, 3),
        { ip: "198.51.100.23", path: `/backup/example-archive-${i}.zip`, status: 404 },
        "shop.larkspur.example",
      ),
    );
    expect(has("WEB-05", sensitive)).toBe(true);
    expect(has("WEB-05", sensitive.slice(0, 9))).toBe(false);
    const posts = Array.from({ length: 8 }, (_, i) =>
      ev(
        "web",
        at(3, 15, i),
        { ip: "203.0.113.77", method: "POST", path: "/api/login", status: 401, user: `u${i}` },
        "api.larkspur.example",
      ),
    );
    expect(has("WEB-06", posts)).toBe(true);
    expect(has("WEB-06", posts.slice(0, 7))).toBe(false);
    const ports = (n: number) =>
      Array.from({ length: n }, (_, i) =>
        ev(
          "firewall",
          new Date(Date.parse(at(2, 5)) + i * 1000).toISOString(),
          {
            src: "198.51.100.23",
            dst: "192.0.2.10",
            dport: 1000 + i,
            action: "BLOCK",
            proto: "TCP",
          },
          "fw-edge-01.larkspur.example",
        ),
      );
    expect(has("FW-01", ports(15))).toBe(true);
    expect(has("FW-01", ports(14))).toBe(false);
    const hosts = (n: number) =>
      Array.from({ length: n }, (_, i) =>
        ev(
          "firewall",
          at(2, 6),
          { src: "10.20.4.8", dst: `10.20.8.${i + 1}`, dport: 22, action: "ALLOW", proto: "TCP" },
          "fw-edge-01.larkspur.example",
        ),
      );
    expect(has("FW-02", hosts(10))).toBe(true);
    expect(has("FW-02", hosts(9))).toBe(false);
    const blocks = Array.from({ length: 20 }, (_, i) =>
      ev(
        "firewall",
        at(2, 5),
        { src: "198.51.100.23", dst: "192.0.2.10", dport: i + 1, action: "BLOCK" },
        "fw-edge-01.larkspur.example",
      ),
    );
    expect(
      has("FW-03", [
        ...blocks,
        ev(
          "firewall",
          at(2, 8),
          { src: "198.51.100.23", dst: "192.0.2.10", dport: 443, action: "ALLOW" },
          "fw-edge-01.larkspur.example",
        ),
      ]),
    ).toBe(true);
    expect(
      has("FW-03", [
        ...blocks.slice(0, 19),
        ev(
          "firewall",
          at(2, 8),
          { src: "198.51.100.23", dst: "192.0.2.10", dport: 443, action: "ALLOW" },
          "fw-edge-01.larkspur.example",
        ),
      ]),
    ).toBe(false);
    expect(
      has("FW-04", [
        ev(
          "firewall",
          at(4, 30),
          {
            src: "10.20.1.15",
            dst: "203.0.113.99",
            dport: 8443,
            action: "ALLOW",
            bytesOut: 100_000_000,
          },
          "bastion-01.larkspur.example",
        ),
      ]),
    ).toBe(true);
    expect(
      has("FW-04", [
        ev(
          "firewall",
          at(4, 30),
          {
            src: "10.20.1.15",
            dst: "203.0.113.99",
            dport: 8443,
            action: "ALLOW",
            bytesOut: 99_999_999,
          },
          "bastion-01.larkspur.example",
        ),
      ]),
    ).toBe(false);
    const beacon = (n: number) =>
      Array.from({ length: n }, (_, i) =>
        ev(
          "firewall",
          new Date(Date.parse(at(4, 30)) + i * 60_000).toISOString(),
          { src: "10.20.1.15", dst: "203.0.113.99", dport: 8443, action: "ALLOW", bytesOut: 100 },
          "bastion-01.larkspur.example",
        ),
      );
    expect(has("FW-05", beacon(20))).toBe(true);
    expect(has("FW-05", beacon(19))).toBe(false);
    const winFails = (n: number) =>
      Array.from({ length: n }, (_, i) =>
        ev(
          "windows",
          at(4, 0, i),
          { eventId: 4625, ip: "203.0.113.45", user: "guest" },
          "dc-01.larkspur.example",
        ),
      );
    expect(has("WIN-01", winFails(10))).toBe(true);
    expect(has("WIN-01", winFails(9))).toBe(false);
    expect(
      has("WIN-02", [
        ...winFails(3),
        ev(
          "windows",
          at(4, 8),
          { eventId: 4624, logonType: 10, ip: "203.0.113.45", user: "svc-backup" },
          "dc-01.larkspur.example",
        ),
      ]),
    ).toBe(true);
    expect(
      has("WIN-02", [
        ...winFails(2),
        ev(
          "windows",
          at(4, 8),
          { eventId: 4624, logonType: 10, ip: "203.0.113.45", user: "svc-backup" },
          "dc-01.larkspur.example",
        ),
      ]),
    ).toBe(false);
    expect(
      has("WIN-03", [
        ev(
          "windows",
          at(4, 10),
          { eventId: 4720, user: "support-tmp", subject: "svc-backup" },
          "dc-01.larkspur.example",
        ),
        ev(
          "windows",
          at(4, 11),
          { eventId: 4732, user: "support-tmp", subject: "svc-backup", group: "Administrators" },
          "dc-01.larkspur.example",
        ),
      ]),
    ).toBe(true);
    expect(
      has("WIN-04", [
        ev(
          "windows",
          at(4, 12),
          { eventId: 1102, subject: "svc-backup", user: "svc-backup" },
          "dc-01.larkspur.example",
        ),
      ]),
    ).toBe(true);
    expect(
      has("WIN-05", [
        ev(
          "windows",
          at(4, 6),
          { eventId: 4740, user: "guest", ip: "203.0.113.45" },
          "dc-01.larkspur.example",
        ),
      ]),
    ).toBe(true);
  });

  it("matches the committed case exactly and drops the deploy false positive at threshold 8", () => {
    const seed = buildSeed();
    const truth = JSON.parse(readFileSync("data/scenario-truth.json", "utf8")) as {
      alerts: Array<{
        id: string;
        key: string;
        severity: string;
        risk: number;
        eventCount: number;
        verdict: string;
      }>;
    };
    expect(
      seed.alerts.map(
        (alert) => `${alert.id}|${alert.key}|${alert.severity}|${alert.risk}|${alert.eventCount}`,
      ),
    ).toEqual(
      truth.alerts.map(
        (alert) => `${alert.id}|${alert.key}|${alert.severity}|${alert.risk}|${alert.eventCount}`,
      ),
    );
    expect(
      seed.alerts.some(
        (alert) => alert.entities.ips.includes("192.0.2.40") || alert.primary === "192.0.2.40",
      ),
    ).toBe(false);
    const tuned = detectAlerts(seed.events, {
      tuning: { ...defaultTuning(), "AUTH-04.failures": 8 },
    });
    expect(tuned.some((alert) => alert.key === "AUTH-04|10.20.2.15")).toBe(false);
    expect(tuned.some((alert) => alert.key === "AUTH-04|203.0.113.45")).toBe(true);
    expect(referenceVerdict("AUTH-04", "10.20.2.15").verdict).toBe("false_positive");
    expect(referenceVerdict("FW-01", "10.20.9.9").verdict).toBe("benign");
    const incidents = buildIncidents(seed.alerts);
    expect(incidents.length).toBeGreaterThan(1);
    const km = haversineKm({ lat: 36.1627, lon: -86.7816 }, { lat: 51.5074, lon: -0.1278 });
    expect(km).toBeGreaterThan(500);
    expect(classifyIp("10.20.1.15")).toBe("Internal (RFC1918)");
    expect(classifyIp("203.0.113.45")).toContain("Documentation");
    expect(classifyIp("127.0.0.1")).toBe("Loopback");
  });
});

describe("query, ioc, triage, report, import", () => {
  it("parses the query language", () => {
    const event = ev(
      "web",
      at(1, 0),
      { ip: "203.0.113.45", status: 404, user: "root", path: "/cart" },
      "shop.larkspur.example",
    );
    expect(matchQuery(event, parseQuery("ip:203.0.113.0/24").ast)).toBe(true);
    expect(matchQuery(event, parseQuery("status:>=400 AND user:root").ast)).toBe(true);
    expect(matchQuery(event, parseQuery("NOT user:root").ast)).toBe(false);
    expect(matchQuery(event, parseQuery("-missing").ast)).toBe(true);
    expect(parseQuery('"open').error).toMatch(/Unclosed quote/);
    expect(parseQuery("usr:root").error).toMatch(/Unknown field/);
    expect(parseQuery("a".repeat(501)).error).toMatch(/500/);
    expect(highlightTerms(parseQuery("cart").ast)).toEqual(["cart"]);
  });

  it("extracts and classifies indicators", () => {
    const rows = extractIocs([
      ev(
        "web",
        at(1, 0),
        { ip: "203.0.113.45", user: "Ops-Admin", path: "/cart?x=1", ua: "ua" },
        "shop.larkspur.example",
      ),
      ev(
        "web",
        at(1, 1),
        { ip: "::ffff:203.0.113.45", user: "ops-admin", path: "/cart" },
        "shop.larkspur.example",
      ),
    ]);
    expect(rows.some((row) => row.value === "203.0.113.45" && row.count === 2)).toBe(true);
    expect(normalizeIp("203.000.113.045")).toBe("203.000.113.045");
    expect(
      extractIocs([ev("web", at(1, 0), { ip: "203.000.113.045" })]).some(
        (row) => row.type === "ip",
      ),
    ).toBe(false);
    expect(refang(defang("203.0.113.45"))).toBe("203.0.113.45");
    expect(classify("203.0.113.45", "ip")).toContain("Documentation");
  });

  it("enforces triage transitions and edited comparison", () => {
    expect(triageDirty(undefined)).toBe(false);
    expect(noteLength("a b c d e f g h i j")).toBe(10);
    let record = EMPTY_TRIAGE;
    expect(applyTriage(record, { type: "close" }, at(1, 0)).error).toMatch(/verdict/);
    record = applyTriage(record, { type: "verdict", verdict: "true_positive" }, at(1, 0)).record;
    expect(applyTriage(record, { type: "close" }, at(1, 1)).error).toMatch(/10/);
    record = applyTriage(record, { type: "note", note: "contained the host" }, at(1, 2)).record;
    record = applyTriage(record, { type: "close" }, at(1, 3)).record;
    expect(record.status).toBe("closed");
    expect(applyTriage(EMPTY_TRIAGE, { type: "escalate" }, at(1, 0)).error).toMatch(/note/);
    const escalated = applyTriage(
      { ...EMPTY_TRIAGE, note: "needs a human look" },
      { type: "escalate" },
      at(1, 4),
    ).record;
    expect(escalated.status).toBe("escalated");
    expect(applyTriage(escalated, { type: "reopen" }, at(1, 5)).record.status).toBe("in_progress");
    expect(triageDirty(record)).toBe(true);
    expect(triageDirty(EMPTY_TRIAGE)).toBe(false);
  });

  it("guards csv, markdown, and import", () => {
    expect(csvCell("=1+1")).toBe("'=1+1");
    expect(csvCell('say "hi"')).toBe('"say ""hi"""');
    const markdown = reportMarkdown({
      title: "Sirenlog — Triage Report",
      caseId: "LS-2026-0042",
      analyst: "Analyst",
      summary: "s",
      narrative: "n",
      alerts: [],
      triage: {},
      iocs: [],
      generatedAt: "2026-11-18T00:00:00.000Z",
    });
    expect(markdown).toContain("FICTIONAL");
    expect(parseMarkdown("1. first\n2. second").some((block) => block.type === "ol")).toBe(true);
    expect(parseMarkdown("- a\n- b").some((block) => block.type === "ul")).toBe(true);
    for (const sample of XSS_SAMPLES) {
      const parts = inlineParts(sample);
      expect(
        parts.some((part) => part.type === "link" && part.href?.startsWith("javascript:")),
      ).toBe(false);
    }
    const seed = buildSeed();
    const exported = buildExport({
      generatedAt: "2026-11-18T00:00:00.000Z",
      alerts: seed.alerts,
      incidents: seed.incidents,
      iocs: [],
      triage: {},
    });
    const imported = validateImport(JSON.stringify(exported));
    expect(imported.ok).toBe(true);
    expect(validateImport(JSON.stringify({ ...exported, schemaVersion: 0 })).ok).toBe(false);
    expect(
      validateImport(
        JSON.stringify({ schemaVersion: 1, alerts: [exported.alerts[0], exported.alerts[0]] }),
      ).ok,
    ).toBe(false);
    expect(validateImport('{"schemaVersion":1,"alerts":[],"__proto__":{"x":1}}').ok).toBe(false);
    expect(
      validateImport(JSON.stringify({ schemaVersion: 1, alerts: [], link: "javascript:alert(1)" }))
        .ok,
    ).toBe(false);
    expect(alertCsv(seed.alerts.slice(0, 1), {}).split("\r\n").length).toBe(2);
    expect(narrativeFor(seed.incidents[0], seed.alerts)).toMatch(/Between/);
    expect(
      maskText("user ops-admin from 203.0.113.45", ["ops-admin", "203.0.113.45"]).text,
    ).not.toContain("ops-admin");
  });

  it("resets groups and survives broken storage", () => {
    expect(resetLogGroup({ source: "auth", q: "ip:1", from: "a", to: "b" }, "query").q).toBe("");
    expect(resetLogGroup({ source: "auth", q: "ip:1", from: "a", to: "b" }, "all").source).toBe(
      "all",
    );
    expect(
      resetAlertGroup(
        {
          q: "x",
          severity: "high",
          status: "",
          verdict: "",
          tactic: "",
          source: "",
          noted: "",
          view: "alerts",
          sort: "risk",
          dir: "desc",
        },
        "severity",
      ).severity,
    ).toBe("");
    const tuning = resetRuleTuning({ ...defaultTuning(), "AUTH-04.failures": 8 }, "AUTH-04");
    expect(ruleIsTuned(tuning, "AUTH-04")).toBe(false);
    expect(resetAllTuning().tuning["AUTH-01.count"]).toBe(10);
    const throwing: KeyValueStore = {
      getItem: () => {
        throw new Error("blocked");
      },
      setItem: () => {
        throw new Error("quota");
      },
      removeItem: () => undefined,
    };
    expect(readPersisted(throwing).notice).toMatch(/blocked|leave/i);
    expect(writePersisted(throwing, readPersisted(throwing).state).ok).toBe(false);
    const memory = new Map<string, string>();
    const store: KeyValueStore = {
      getItem: (key) => memory.get(key) ?? null,
      setItem: (key, value) => void memory.set(key, value),
      removeItem: (key) => void memory.delete(key),
    };
    store.setItem("sirenlog.v1", "{");
    expect(readPersisted(store).notice).toMatch(/unreadable/);
  });

  it("cancels analysis and rejects oversized or binary input", async () => {
    expect(rejectUpload("a", 6 * 1024 * 1024)).toMatch(/5 MB/);
    expect(rejectUpload("a\u0000b", 3)).toMatch(/binary/);
    await expect(
      analyzeText(
        "Nov 17 03:00:00 host sshd[1]: Failed password for root from 203.0.113.45 port 22 ssh2",
        "auth",
        { year: 2026 },
        {},
        () => undefined,
        () => true,
      ),
    ).rejects.toBeInstanceOf(AnalyzeCancelled);
    const lines = Array.from({ length: 50_001 }, () => "not-a-log-line").join("\n");
    const result = await analyzeText(
      lines,
      "auth",
      { year: 2026 },
      {},
      () => undefined,
      () => false,
    );
    expect(result.lineNotice).toMatch(/50,000/);
  }, 20000);

  it("fails the scanners on planted fixtures", () => {
    const dir = mkdtempSync(join(tmpdir(), "siren-scan-"));
    writeFileSync(
      join(dir, "bad.txt"),
      `<${"script"}>XSS_PROBE_EXAMPLE</${"script"}> 203.0.113.45`,
    );
    expect(() =>
      execFileSync("node", ["--experimental-strip-types", "scripts/ethics-scan.ts", dir], {
        encoding: "utf8",
      }),
    ).toThrow();
    const privacy = mkdtempSync(join(tmpdir(), "siren-priv-"));
    writeFileSync(join(privacy, "bad.txt"), `${"zigh.rountreecuster"}@gmail.com`);
    expect(() =>
      execFileSync("node", ["--experimental-strip-types", "scripts/privacy-scan.ts", privacy], {
        encoding: "utf8",
      }),
    ).toThrow();
  });
});
