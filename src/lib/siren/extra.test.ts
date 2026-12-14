import { describe, expect, it } from "vitest";
import { classifyIp } from "./geo.ts";
import { validateImport } from "./import-schema.ts";
import { classify } from "./ioc.ts";
import { inlineParts, parseMarkdown } from "./markdown.ts";
import { maskText } from "./mask.ts";
import { highlightTerms, matchQuery, parseQuery } from "./query.ts";
import {
  alertCsv,
  buildExport,
  csvCell,
  exportFilename,
  iocCsv,
  narrativeFor,
  reportMarkdown,
} from "./report.ts";
import { readSearch, alertSearchSchema, logSearchSchema, iocSearchSchema } from "./search.ts";
import { ariaSort, sortRows } from "./sort.ts";
import { defaultPersisted, readPersisted, writePersisted, type KeyValueStore } from "./storage.ts";
import { applyTriage, EMPTY_TRIAGE, triageDirty } from "./triage.ts";
import { resetAlertGroup, resetLogGroup, ruleIds, tunedKeys } from "./filters.ts";
import { defaultTuning } from "./rules.ts";
import type { Alert, Incident, NormalizedEvent } from "./types.ts";

function event(partial: Partial<NormalizedEvent> = {}): NormalizedEvent {
  return {
    id: "e1",
    source: "web",
    line: 1,
    raw: "hello WORLD sample",
    timestamp: "2026-11-17T01:00:00.000Z",
    host: "shop.larkspur.example",
    fields: {},
    ...partial,
  };
}

const alert = {
  id: "A-001",
  key: "WEB-01|x",
  ruleId: "WEB-01",
  title: "Probe | path",
  severity: "medium",
  confidence: "Medium",
  risk: 50,
  entities: { ips: ["203.0.113.45"], users: ["root"], hosts: ["shop.larkspur.example"] },
  primary: "203.0.113.45",
  firstSeen: "2026-11-17T01:00:00.000Z",
  lastSeen: "2026-11-17T01:10:00.000Z",
  eventCount: 2,
  evidenceIds: ["e1"],
  success: false,
  source: "web",
  tactic: "Recon",
} satisfies Alert;

describe("extra coverage", () => {
  it("sorts empties last and labels aria-sort", () => {
    const rows = [
      { name: "", n: 2 },
      { name: "b", n: 1 },
      { name: "a", n: 3 },
    ];
    expect(sortRows(rows, "name", "asc", (row) => row.name).map((row) => row.name)).toEqual([
      "a",
      "b",
      "",
    ]);
    expect(sortRows(rows, "name", "desc", (row) => row.name).map((row) => row.name)[2]).toBe("");
    expect(sortRows(rows, "n", "asc", (row) => row.n).map((row) => row.n)).toEqual([1, 2, 3]);
    expect(ariaSort(false, "asc")).toBe("none");
    expect(ariaSort(true, "asc")).toBe("ascending");
    expect(ariaSort(true, "desc")).toBe("descending");
  });

  it("reads search params and ignores bad enums", () => {
    expect(readSearch(alertSearchSchema, { view: "incidents", dir: "asc" }).view).toBe("incidents");
    expect(readSearch(alertSearchSchema, { view: "nope", q: "ip:1" }).view).toBeUndefined();
    expect(readSearch(logSearchSchema, { source: "auth", page: "2" }).page).toBe("2");
    expect(readSearch(iocSearchSchema, { dir: "sideways" }).dir).toBeUndefined();
  });

  it("covers query operators, fields, and errors", () => {
    const rich = event({
      source: "firewall",
      host: "fw.larkspur.example",
      fields: {
        src: "10.20.1.1",
        dst: "203.0.113.9",
        user: "svc-backup",
        status: 200,
        method: "POST",
        path: "/cart",
        ua: "Browser",
        dport: 22,
        proto: "TCP",
        action: "ALLOW",
        eventId: 4624,
      },
    });
    expect(parseQuery("   ").ast).toBeNull();
    expect(parseQuery("a OR b").ast?.type).toBe("or");
    expect(parseQuery("a AND b").ast?.type).toBe("and");
    expect(parseQuery("(status:200)").ast?.type).toBe("field");
    expect(parseQuery("(status").error).toMatch(/parenthesis/);
    expect(parseQuery(")").error).toMatch(/term|Unexpected/);
    expect(parseQuery("a )").error).toMatch(/Unexpected/);
    let nested = "a";
    for (let i = 0; i < 14; i += 1) nested = `(${nested})`;
    expect(parseQuery(nested).error).toMatch(/nested/);
    expect(matchQuery(rich, parseQuery('"hello WORLD"').ast)).toBe(true);
    expect(matchQuery(rich, parseQuery("src:10.20.1.1").ast)).toBe(true);
    expect(matchQuery(rich, parseQuery("dst:203.0.113.0/24").ast)).toBe(true);
    expect(parseQuery("ip:999.1.1.1/99").error).toMatch(/not an IP/);
    expect(matchQuery(rich, parseQuery("status:>100").ast)).toBe(true);
    expect(matchQuery(rich, parseQuery("status:<100").ast)).toBe(false);
    expect(matchQuery(rich, parseQuery("status:<=200").ast)).toBe(true);
    expect(matchQuery(rich, parseQuery("status:>=201").ast)).toBe(false);
    expect(matchQuery(rich, parseQuery("path:/ca*").ast)).toBe(true);
    expect(matchQuery(rich, parseQuery("host:fw*").ast)).toBe(true);
    expect(matchQuery(rich, parseQuery("method:POST").ast)).toBe(true);
    expect(matchQuery(rich, parseQuery("ua:Browser").ast)).toBe(true);
    expect(matchQuery(rich, parseQuery("port:22").ast)).toBe(true);
    expect(matchQuery(rich, parseQuery("proto:TCP").ast)).toBe(true);
    expect(matchQuery(rich, parseQuery("action:ALLOW").ast)).toBe(true);
    expect(matchQuery(rich, parseQuery("eventid:4624").ast)).toBe(true);
    expect(matchQuery(rich, parseQuery("source:firewall").ast)).toBe(true);
    expect(matchQuery(rich, parseQuery("user:svc-backup").ast)).toBe(true);
    expect(matchQuery(event(), parseQuery("status:>=1").ast)).toBe(false);
    expect(matchQuery(event(), null)).toBe(true);
    expect(parseQuery("zzzz:1").error).toMatch(/Unknown field/);
    const terms = highlightTerms(parseQuery("a OR path:/ca* OR ip:10.0.0.0/8 NOT gone").ast);
    expect(terms).toContain("a");
    expect(terms.some((term) => term.includes("*") || term.includes("/"))).toBe(false);
  });

  it("renders markdown blocks and safe inline parts", () => {
    const blocks = parseMarkdown(
      "para one\npara two\n\n> quoted\n> line\n\n```\ncode\n```\n\n* item\n\n1. first",
    );
    expect(blocks.map((block) => block.type)).toEqual(["p", "quote", "code", "ul", "ol"]);
    const parts = inlineParts(
      "see **bold** and *em* and `code` and [ok](https://zighresume.com) and [bad](javascript:alert(1))",
    );
    expect(parts.some((part) => part.type === "strong")).toBe(true);
    expect(parts.some((part) => part.type === "em")).toBe(true);
    expect(parts.some((part) => part.type === "code")).toBe(true);
    expect(parts.some((part) => part.type === "link" && part.href?.startsWith("https://"))).toBe(
      true,
    );
    expect(parts.some((part) => part.type === "link" && part.href?.startsWith("javascript:"))).toBe(
      false,
    );
    expect(inlineParts("plain").map((part) => part.text)).toEqual(["plain"]);
  });

  it("round-trips storage, including corrupt and partial records", () => {
    const memory = new Map<string, string>();
    const store: KeyValueStore = {
      getItem: (key) => memory.get(key) ?? null,
      setItem: (key, value) => void memory.set(key, value),
      removeItem: (key) => void memory.delete(key),
    };
    expect(readPersisted(store).notice).toBeUndefined();
    const state = defaultPersisted();
    state.theme = "dark";
    state.printMode = "executive";
    state.maskExports = true;
    state.reveal = true;
    state.tour = 2;
    state.summary = "hello";
    state.analyst = "You";
    expect(writePersisted(store, state).ok).toBe(true);
    expect(readPersisted(store).state.theme).toBe("dark");
    store.setItem("sirenlog.v1", JSON.stringify({ version: 2 }));
    expect(readPersisted(store).notice).toMatch(/unreadable/);
    store.setItem("sirenlog.v1", "[]");
    expect(readPersisted(store).notice).toMatch(/unreadable/);
    store.setItem(
      "sirenlog.v1",
      JSON.stringify({
        version: 1,
        theme: "nope",
        tuning: "bad",
        enabled: null,
        triage: [],
        flags: [],
        allowlist: ["10.20.9.9", 4],
        searches: "no",
        pins: {},
        manual: "no",
        tour: "1",
        narratives: [],
        reportTitle: 3,
        analyst: 2,
        summary: 1,
        printMode: "other",
      }),
    );
    const broken = readPersisted(store);
    expect(broken.notice).toMatch(/unreadable/);
    expect(broken.state.theme).toBe("system");
  });

  it("covers remaining triage, report, import, and classification paths", () => {
    const noted = {
      ...EMPTY_TRIAGE,
      note: "needs a human",
      playbook: { a: true },
      confidence: "High",
    };
    expect(triageDirty(noted)).toBe(true);
    expect(triageDirty({ ...EMPTY_TRIAGE, status: "in_progress" })).toBe(true);
    const moved = applyTriage(EMPTY_TRIAGE, { type: "status", status: "in_progress" }, "t");
    expect(moved.record.status).toBe("in_progress");
    const closed = applyTriage(
      { ...EMPTY_TRIAGE, verdict: "benign", note: "expected batch job" },
      { type: "status", status: "closed" },
      "t",
    );
    expect(closed.record.status).toBe("closed");
    const escalated = applyTriage(
      { ...EMPTY_TRIAGE, note: "needs a human" },
      { type: "status", status: "escalated" },
      "t",
    );
    expect(escalated.record.status).toBe("escalated");
    expect(applyTriage(EMPTY_TRIAGE, { type: "reopen" }, "t").error).toMatch(/reopened/);
    const book = applyTriage(EMPTY_TRIAGE, { type: "playbook", id: "step", checked: true }, "t");
    expect(book.record.playbook.step).toBe(true);
    expect(
      applyTriage(EMPTY_TRIAGE, { type: "confidence", confidence: "Low" }, "t").record.confidence,
    ).toBe("Low");

    const incident: Incident = {
      id: "INC-9",
      alertIds: ["A-001"],
      severity: "high",
      entities: { ips: ["10.20.1.1"], users: [], hosts: [] },
      sources: ["auth"],
      tactics: ["Credential access"],
      firstSeen: "2026-11-17T01:00:00.000Z",
      lastSeen: "2026-11-17T02:00:00.000Z",
    };
    expect(narrativeFor(undefined, [])).toMatch(/No incident/);
    expect(narrativeFor(incident, [alert])).toMatch(/internal hosts/);
    expect(
      narrativeFor({ ...incident, entities: { ...incident.entities, users: ["svc-backup"] } }, [
        alert,
      ]),
    ).toMatch(/svc-backup/);
    const markdown = reportMarkdown({
      title: "T",
      caseId: "LS-2026-0042",
      analyst: "Analyst",
      summary: "s",
      narrative: "n",
      alerts: [alert],
      triage: { [alert.key]: { ...EMPTY_TRIAGE, verdict: "true_positive" } },
      iocs: [
        {
          type: "ip",
          value: "203.0.113.45",
          count: 2,
          firstSeen: "t",
          lastSeen: "t",
          sources: ["web"],
          alerts: [],
        },
      ],
      generatedAt: "2026-11-18T00:00:00.000Z",
    });
    expect(markdown).toContain("T1190");
    expect(markdown).toContain("203.0.113.45");
    expect(csvCell("+1")).toBe("'+1");
    expect(csvCell("-1")).toBe("'-1");
    expect(csvCell("@a")).toBe("'@a");
    expect(csvCell("a,b")).toBe('"a,b"');
    expect(iocCsv([])).toContain("type");
    expect(alertCsv([alert], { [alert.key]: EMPTY_TRIAGE })).toContain("A-001");
    expect(exportFilename("md", "2026-12-13")).toMatch(/\.md$/);
    expect(exportFilename("json", "2026-12-13")).toMatch(/\.json$/);
    expect(exportFilename("alerts.csv", "2026-12-13")).toMatch(/alerts\.csv$/);
    expect(
      buildExport({ generatedAt: "t", alerts: [], incidents: [], iocs: [], triage: {} }).tool,
    ).toBe("Sirenlog");

    expect(validateImport("not json").ok).toBe(false);
    expect(validateImport("x".repeat(1_000_001)).ok).toBe(false);
    const exported = buildExport({
      generatedAt: "2026-11-18T00:00:00.000Z",
      alerts: [alert],
      incidents: [],
      iocs: [],
      triage: {},
    });
    const foreign = validateImport(JSON.stringify({ ...exported, tool: "Other" }));
    expect(foreign.ok && foreign.preview.warnings.length).toBe(1);
    expect(validateImport(JSON.stringify({ schemaVersion: 1, alerts: [{ id: "A-001" }] })).ok).toBe(
      false,
    );

    expect(classifyIp("127.0.0.1")).toBe("Loopback");
    expect(classifyIp("::1")).toBe("Loopback");
    expect(classifyIp("169.254.1.1")).toBe("Link-local");
    expect(classifyIp("fe80::1")).toBe("Link-local");
    expect(classifyIp("10.20.1.1")).toContain("Internal");
    expect(classifyIp("2001:db8::1")).toContain("Documentation");
    expect(classifyIp("198.18.0.1")).toBe("Public");
    expect(classify("deadbeef", "hash")).toMatch(/EXAMPLE/);
    expect(classify("shop.larkspur.example", "host")).toMatch(/Fictional/);
    expect(classify("root", "user")).toBe("Observed");
    expect(maskText("same same", ["same"]).text).not.toContain("same");
    expect(ruleIds()).toContain("AUTH-01");
    expect(tunedKeys({ ...defaultTuning(), "AUTH-01.count": 11 })).toContain("AUTH-01.count");
    const log = { source: "web", q: "a", from: "1", to: "2", log: "e1" };
    expect(resetLogGroup(log, "source").source).toBe("all");
    expect(resetLogGroup(log, "time").from).toBe("");
    expect(resetLogGroup(log, "all").log).toBe("e1");
    const alerts = {
      q: "x",
      severity: "high",
      status: "new",
      verdict: "benign",
      tactic: "Recon",
      source: "web",
      noted: "yes",
      view: "alerts",
      sort: "risk",
      dir: "desc",
      alert: "A-001",
    };
    expect(resetAlertGroup(alerts, "all").alert).toBe("A-001");
    expect(resetAlertGroup(alerts, "search").q).toBe("");
    expect(resetAlertGroup(alerts, "status").status).toBe("");
  });
});
