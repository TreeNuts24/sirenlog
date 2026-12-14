import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { useEffect, useMemo, useRef, useState, type RefObject } from "react";
import { MarkdownView } from "@/components/siren/markdown-view";
import { SeverityBadge } from "@/components/siren/bits";
import { ariaSort, sortRows } from "@/lib/siren/sort";
import { Confirm, Drawer, Tabs } from "@/components/siren/chrome";
import { useSession } from "@/components/siren/state";
import { referenceVerdict } from "@/lib/siren/engine";
import { formatStamp, plural, verdictLabel } from "@/lib/siren/format";
import {
  OFFICIAL_TACTICS,
  RULE_BY_ID,
  attacksFor,
  migrateTactic,
  tacticsForRules,
} from "@/lib/siren/rules";
import { alertSearchSchema, readSearch, type AlertSearch } from "@/lib/siren/search";
import { noteLength } from "@/lib/siren/triage";
import { SEVERITY_RANK, type Alert, type Incident, type Severity } from "@/lib/siren/types";

export const Route = createFileRoute("/alerts")({
  validateSearch: (search) => readSearch(alertSearchSchema, search),
  head: () => ({
    meta: [
      { title: "Alerts · Sirenlog" },
      {
        name: "description",
        content: "Alert queue and incidents for the Larkspur Outfitters lab case.",
      },
    ],
    links: [{ rel: "canonical", href: "https://sirenlog.zighresume.com/alerts" }],
  }),
  component: AlertsPage,
});

const COLUMNS = [
  ["id", "ID"],
  ["severity", "Severity"],
  ["risk", "Risk"],
  ["ruleId", "Rule"],
  ["title", "Title"],
  ["entities", "Entities"],
  ["source", "Source"],
  ["firstSeen", "First seen"],
  ["status", "Status"],
  ["verdict", "Verdict"],
] as const;

function AlertsPage() {
  const search = Route.useSearch();
  const navigate = useNavigate({ from: "/alerts" });
  const session = useSession();
  const [tab, setTab] = useState("summary");
  const [formError, setFormError] = useState("");
  const [showScore, setShowScore] = useState(false);
  const [dropManual, setDropManual] = useState(false);
  const noteRef = useRef<HTMLTextAreaElement>(null);
  const verdictRef = useRef<HTMLSelectElement>(null);
  const live = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const apply = () => {
      const hash = window.location.hash.replace(/^#/, "");
      if (/^(A|INC)-\d+$/.test(hash) && hash !== search.alert) {
        void navigate({ search: { ...search, alert: hash }, replace: true });
      }
    };
    apply();
    window.addEventListener("hashchange", apply);
    return () => window.removeEventListener("hashchange", apply);
  }, [navigate, search]);

  const rows = useMemo(() => {
    return session.alerts.filter((alert) => {
      const state = session.triageOf(alert.key);
      if (search.severity && alert.severity !== search.severity) return false;
      if (search.status && state.status !== search.status) return false;
      if (search.verdict && state.verdict !== search.verdict) return false;
      if (
        search.tactic &&
        migrateTactic(alert.tactic) !== search.tactic &&
        alert.tactic !== search.tactic
      )
        return false;
      if (
        search.technique &&
        !(RULE_BY_ID.get(alert.ruleId)?.attack ?? []).some((item) => item.id === search.technique)
      )
        return false;
      if (search.source && alert.source !== search.source) return false;
      if (search.noted === "yes" && !state.note.trim()) return false;
      if (search.q) {
        const blob =
          `${alert.id} ${alert.ruleId} ${alert.title} ${(RULE_BY_ID.get(alert.ruleId)?.attack ?? []).map((item) => `${item.id} ${item.name}`).join(" ")} ${alert.entities.ips.join(" ")} ${alert.entities.users.join(" ")}`.toLowerCase();
        if (!blob.includes(search.q.toLowerCase())) return false;
      }
      return true;
    });
  }, [search, session]);

  const sorted = sortRows(rows, search.sort || "risk", search.dir || "desc", (alert, key) => {
    const state = session.triageOf(alert.key);
    if (key === "status") return state.status;
    if (key === "verdict") return state.verdict;
    if (key === "severity") return SEVERITY_RANK[alert.severity];
    if (key === "entities") return alert.entities.ips[0] || alert.entities.users[0] || "";
    if (key === "risk") return alert.risk;
    return String(alert[key as keyof Alert] ?? "");
  });

  const incidents = session.incidents;
  const selectedAlert = session.alerts.find((alert) => alert.id === search.alert);
  const selectedIncident = incidents.find((incident) => incident.id === search.alert);
  const unknown = Boolean(search.alert && !selectedAlert && !selectedIncident);

  useEffect(() => {
    if (live.current)
      live.current.textContent =
        search.view === "incidents"
          ? `${plural(incidents.length, "incident")} shown`
          : `${plural(sorted.length, "alert")} shown`;
  }, [sorted.length, incidents.length, search.view]);

  const setSearch = (next: Partial<AlertSearch>) => {
    void navigate({ search: { ...search, ...next } });
  };

  const listIds =
    search.view === "incidents" ? incidents.map((item) => item.id) : sorted.map((item) => item.id);
  const index = search.alert ? listIds.indexOf(search.alert) : -1;

  return (
    <div>
      <div className="sr-only" aria-live="polite" ref={live} />
      <div className="flex flex-wrap items-end justify-between gap-2">
        <h1 className="text-2xl font-semibold">Alerts</h1>
        <div className="flex gap-2" role="group" aria-label="Queue view">
          <button
            className={`hit px-3 text-sm ${search.view !== "incidents" ? "view-selected" : ""}`}
            aria-pressed={search.view !== "incidents"}
            onClick={() => setSearch({ view: "alerts", alert: undefined })}
          >
            Alerts
          </button>
          <button
            className={`hit px-3 text-sm ${search.view === "incidents" ? "view-selected" : ""}`}
            aria-pressed={search.view === "incidents"}
            onClick={() => setSearch({ view: "incidents", alert: undefined })}
          >
            Incidents
          </button>
        </div>
      </div>
      <div className="filter-bar mt-2 flex flex-wrap gap-2">
        {search.view === "incidents" ? null : (
          <>
            <label className="text-sm">
              Search
              <input
                id="search"
                className="ml-2 min-h-8 w-full min-w-64 border border-border bg-surface px-2 max-[1024px]:min-h-11"
                placeholder="Search alerts"
                value={search.q ?? ""}
                onChange={(event) => setSearch({ q: event.target.value || undefined })}
              />
            </label>
            <Filter
              label="Severity"
              value={search.severity}
              options={["critical", "high", "medium", "low", "info"]}
              onChange={(severity) => setSearch({ severity })}
              onReset={() => setSearch({ severity: undefined })}
            />
            <Filter
              label="Status"
              value={search.status}
              options={["new", "in_progress", "escalated", "closed"]}
              onChange={(status) => setSearch({ status })}
              onReset={() => setSearch({ status: undefined })}
            />
            <Filter
              label="Verdict"
              value={search.verdict}
              options={["unreviewed", "true_positive", "false_positive", "benign", "escalate"]}
              onChange={(verdict) => setSearch({ verdict })}
              onReset={() => setSearch({ verdict: undefined })}
            />
            <Filter
              label="Tactic"
              value={search.tactic}
              options={[...OFFICIAL_TACTICS]}
              onChange={(tactic) => setSearch({ tactic })}
              onReset={() => setSearch({ tactic: undefined })}
            />
            <Filter
              label="Technique"
              value={search.technique}
              options={[
                ...new Set(
                  session.alerts.flatMap(
                    (alert) => RULE_BY_ID.get(alert.ruleId)?.attack.map((item) => item.id) ?? [],
                  ),
                ),
              ]}
              onChange={(technique) => setSearch({ technique })}
              onReset={() => setSearch({ technique: undefined })}
            />
            <Filter
              label="Source"
              value={search.source}
              options={["auth", "web", "firewall", "windows", "multi"]}
              onChange={(source) => setSearch({ source })}
              onReset={() => setSearch({ source: undefined })}
            />
            <Filter
              label="Has note"
              value={search.noted}
              options={["yes"]}
              onChange={(noted) => setSearch({ noted })}
              onReset={() => setSearch({ noted: undefined })}
            />
            <div className="flex flex-wrap gap-1" aria-label="Severity counts">
              {(["critical", "high", "medium", "low", "info"] as const).map((severity) => (
                <button
                  key={severity}
                  className="hit px-2 text-sm"
                  onClick={() => setSearch({ severity })}
                >
                  {severity} {session.alerts.filter((alert) => alert.severity === severity).length}
                </button>
              ))}
            </div>
          </>
        )}
        <button
          className="hit px-2 text-sm"
          onClick={() =>
            setSearch({
              q: undefined,
              severity: undefined,
              status: undefined,
              verdict: undefined,
              tactic: undefined,
              technique: undefined,
              source: undefined,
              noted: undefined,
              sort: undefined,
              dir: undefined,
            })
          }
        >
          Reset all
        </button>
        <button className="hit px-2 text-sm" onClick={() => setShowScore(true)}>
          Check my triage
        </button>
        <button
          className="hit px-2 text-sm"
          onClick={() => session.setReveal(!session.persisted.reveal)}
        >
          {session.persisted.reveal ? "Hide reference answers" : "Reveal reference answers"}
        </button>
      </div>
      {unknown ? (
        <p className="mt-2 text-sm" role="status">
          No record matches {search.alert}.{" "}
          <button className="hit underline" onClick={() => setSearch({ alert: undefined })}>
            Dismiss
          </button>
        </p>
      ) : null}
      {showScore ? <Scorecard /> : null}
      {search.view === "incidents" ? (
        <>
          <p className="mt-3 text-sm" aria-live="polite">
            {plural(incidents.length, "incident")} shown
          </p>
          <ul className="mt-3 space-y-2">
            {incidents.map((incident) => (
              <li key={incident.id} className="border border-border bg-surface p-3">
                <button
                  className="hit text-left text-sm"
                  onClick={() => setSearch({ alert: incident.id })}
                >
                  <span className="font-semibold">{incident.id}</span>{" "}
                  <SeverityBadge severity={incident.severity} />{" "}
                  {plural(incident.alertIds.length, "alert")} · {incident.sources.join(", ")}
                </button>
                <Chain
                  tactics={tacticsForRules(
                    incident.alertIds
                      .map((id) => session.alerts.find((alert) => alert.id === id)?.ruleId)
                      .filter((id): id is string => Boolean(id)),
                  )}
                />
              </li>
            ))}
          </ul>
        </>
      ) : (
        <>
          <div className="alert-table table-scroll mt-3" tabIndex={0} aria-label="Alert queue">
            <table className="w-full min-w-[56rem] text-left text-sm">
              <thead className="bg-surface">
                <tr>
                  {COLUMNS.map(([key, label]) => (
                    <th
                      key={key}
                      aria-sort={ariaSort((search.sort || "risk") === key, search.dir || "desc")}
                      className="px-2 py-2 whitespace-nowrap"
                    >
                      <button
                        className="hit px-1"
                        onClick={() => {
                          const active = (search.sort || "risk") === key;
                          const current = search.dir || "desc";
                          setSearch({
                            sort: key,
                            dir: active && current === "asc" ? "desc" : "asc",
                          });
                        }}
                      >
                        {label}
                      </button>
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {sorted.map((alert) => {
                  const state = session.triageOf(alert.key);
                  return (
                    <tr key={alert.id} className="border-t border-border">
                      <td className="px-2 py-1 whitespace-nowrap">
                        <button
                          className="hit px-1 font-semibold"
                          onClick={() => setSearch({ alert: alert.id })}
                        >
                          {alert.id}
                          {alert.imported ? " Imported" : ""}
                        </button>
                      </td>
                      <td className="px-2">
                        <SeverityBadge severity={alert.severity} />
                      </td>
                      <td className="px-2 whitespace-nowrap">{alert.risk}</td>
                      <td className="px-2 whitespace-nowrap">{alert.ruleId}</td>
                      <td className="px-2">{alert.title}</td>
                      <td className="px-2">
                        {[...alert.entities.ips, ...alert.entities.users].slice(0, 3).join(", ")}
                      </td>
                      <td className="px-2 whitespace-nowrap">{alert.source}</td>
                      <td className="px-2 whitespace-nowrap">
                        {formatStamp(alert.firstSeen, session.persisted.clock)}
                      </td>
                      <td className="px-2 whitespace-nowrap">
                        {state.status.replaceAll("_", " ")}
                      </td>
                      <td className="px-2 whitespace-nowrap">
                        {verdictLabel(state.verdict)}
                        {state.verdict !== "unreviewed" || state.note || state.status !== "new" ? (
                          <span className="ml-1 text-xs">Edited</span>
                        ) : null}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <ul className="alert-cards mt-3 space-y-2">
            {sorted.map((alert) => (
              <li key={alert.id} className="border border-border bg-surface p-3 text-sm">
                <button
                  className="hit font-semibold"
                  onClick={() => setSearch({ alert: alert.id })}
                >
                  {alert.id}
                  {alert.imported ? " Imported" : ""}
                </button>
                <p>
                  <SeverityBadge severity={alert.severity} /> {alert.title}
                </p>
                <p>{formatStamp(alert.firstSeen, session.persisted.clock)}</p>
              </li>
            ))}
          </ul>
        </>
      )}
      {sorted.length === 0 && search.view !== "incidents" ? (
        <p className="mt-3 text-sm">No alerts match. Clear filters.</p>
      ) : null}
      {selectedAlert ? (
        <Drawer
          title={`${selectedAlert.id} · ${selectedAlert.title}`}
          tour="queue"
          onClose={() => setSearch({ alert: undefined })}
        >
          <div className="mb-2 flex gap-2">
            <button
              className="hit px-2 text-sm"
              disabled={index <= 0}
              onClick={() => setSearch({ alert: listIds[index - 1] })}
            >
              Previous
            </button>
            <button
              className="hit px-2 text-sm"
              disabled={index < 0 || index >= listIds.length - 1}
              onClick={() => setSearch({ alert: listIds[index + 1] })}
            >
              Next
            </button>
          </div>
          {selectedAlert.manual ? (
            <ManualEditor alert={selectedAlert} onDelete={() => setDropManual(true)} />
          ) : null}
          <Tabs
            label="Alert detail"
            tabs={[
              { id: "summary", label: "Summary" },
              { id: "evidence", label: "Evidence" },
              { id: "playbook", label: "Playbook" },
              { id: "triage", label: "Triage" },
              { id: "history", label: "History" },
            ]}
            value={tab}
            onChange={setTab}
          />
          {tab === "summary" ? <Summary alert={selectedAlert} /> : null}
          {tab === "evidence" ? <Evidence alert={selectedAlert} /> : null}
          {tab === "playbook" ? <Playbook alert={selectedAlert} /> : null}
          {tab === "triage" ? (
            <TriageForm
              alert={selectedAlert}
              error={formError}
              noteRef={noteRef}
              verdictRef={verdictRef}
              onError={setFormError}
            />
          ) : null}
          {tab === "history" ? <History alert={selectedAlert} /> : null}
        </Drawer>
      ) : null}
      {dropManual && selectedAlert?.manual ? (
        <Confirm
          title={`Delete ${selectedAlert.id}?`}
          body="You can undo this for 5 seconds."
          confirmLabel="Delete alert"
          onCancel={() => setDropManual(false)}
          onConfirm={() => {
            session.removeManual(selectedAlert.id);
            setDropManual(false);
            setSearch({ alert: undefined });
          }}
        />
      ) : null}
      {selectedIncident ? (
        <Drawer title={`${selectedIncident.id}`} onClose={() => setSearch({ alert: undefined })}>
          <IncidentBody incident={selectedIncident} />
        </Drawer>
      ) : null}
    </div>
  );
}

function Filter({
  label,
  value,
  options,
  onChange,
  onReset,
}: {
  label: string;
  value?: string;
  options: string[];
  onChange: (value: string | undefined) => void;
  onReset: () => void;
}) {
  return (
    <label className="text-sm">
      {label}
      <select
        className="ml-2 min-h-8 border border-border bg-surface px-2 max-[1024px]:min-h-11"
        value={value ?? ""}
        onChange={(event) => onChange(event.target.value || undefined)}
        aria-label={label}
      >
        <option value="">Any</option>
        {options.map((option) => (
          <option key={option} value={option}>
            {option.replaceAll("_", " ")}
          </option>
        ))}
      </select>
      <button type="button" className="hit px-2" onClick={onReset}>
        Reset {label}
      </button>
    </label>
  );
}

function Chain({ tactics }: { tactics: string[] }) {
  return (
    <ol className="mt-2 flex flex-wrap gap-2 text-xs">
      {OFFICIAL_TACTICS.map((item) => (
        <li
          key={item}
          className={tactics.includes(item) ? "font-semibold underline" : "text-muted"}
        >
          {item}
        </li>
      ))}
    </ol>
  );
}

function Summary({ alert }: { alert: Alert }) {
  const session = useSession();
  const rule = RULE_BY_ID.get(alert.ruleId);
  return (
    <div className="mt-3 space-y-2 text-sm" data-tour="mapping">
      <p>{rule?.summary}</p>
      <p>{rule?.why}</p>
      <p>
        Risk {alert.risk}. Confidence {alert.confidence}. First{" "}
        {formatStamp(alert.firstSeen, session.persisted.clock)}. Last{" "}
        {formatStamp(alert.lastSeen, session.persisted.clock)}. {plural(alert.eventCount, "event")}.
      </p>
      {alert.id === "A-011" ? <p>Success at 03:52:00 UTC</p> : null}
      <p>
        Entities:{" "}
        {[...alert.entities.ips, ...alert.entities.users, ...alert.entities.hosts].join(", ") ||
          "none"}
      </p>
      <ul>
        {(attacksFor(alert.ruleId, alert.primary) ?? []).map((attack) => (
          <li key={attack.id}>
            <a
              className="hit inline-flex items-center text-accent underline"
              href={attack.url}
              target="_blank"
              rel="noopener noreferrer"
            >
              {attack.id} {attack.name}
            </a>
          </li>
        ))}
      </ul>
      {rule?.cwe ? (
        <a className="hit inline-flex text-accent underline" href={rule.cwe.url}>
          {rule.cwe.id}
        </a>
      ) : null}
      <p className="text-muted">False positive note: {rule?.falsePositive}</p>
    </div>
  );
}

function Evidence({ alert }: { alert: Alert }) {
  const session = useSession();
  const lines = alert.evidenceIds
    .map((id) => session.eventById(id))
    .filter((event) => event !== undefined);
  return (
    <div className="mt-3">
      <h3 className="text-sm font-semibold" data-tour="evidence">
        Evidence lines
      </h3>
      <div className="table-scroll max-h-80" tabIndex={0} aria-label="Evidence lines">
        {lines.map((event) => (
          <pre key={event.id} className="mono mb-2 whitespace-pre-wrap break-all text-xs">
            {event.raw}
          </pre>
        ))}
      </div>
      <a
        className="hit inline-flex text-sm text-accent underline"
        href={`/logs?evidence=${encodeURIComponent(alert.id)}`}
      >
        Open in Log Explorer
      </a>
    </div>
  );
}

function Playbook({ alert }: { alert: Alert }) {
  const session = useSession();
  const rule = RULE_BY_ID.get(alert.ruleId);
  const state = session.triageOf(alert.key);
  return (
    <div className="mt-3">
      <h3 className="text-sm font-semibold" data-tour="playbook">
        Playbook
      </h3>
      <ul className="space-y-2 text-sm">
        {(rule?.playbook ?? []).map((step, index) => (
          <li key={step}>
            <label className="hit flex items-center gap-2">
              <input
                type="checkbox"
                checked={Boolean(state.playbook[String(index)])}
                onChange={(event) =>
                  session.act(alert.key, {
                    type: "playbook",
                    id: String(index),
                    checked: event.target.checked,
                  })
                }
              />
              {step}
            </label>
          </li>
        ))}
      </ul>
    </div>
  );
}

function TriageForm({
  alert,
  error,
  noteRef,
  verdictRef,
  onError,
}: {
  alert: Alert;
  error: string;
  noteRef: RefObject<HTMLTextAreaElement | null>;
  verdictRef: RefObject<HTMLSelectElement | null>;
  onError: (value: string) => void;
}) {
  const session = useSession();
  const state = session.triageOf(alert.key);
  const fail = (message: string | undefined, field: "verdict" | "note") => {
    if (!message) {
      onError("");
      return;
    }
    onError(message);
    if (field === "verdict" || message.includes("verdict")) verdictRef.current?.focus();
    else noteRef.current?.focus();
  };
  return (
    <form
      className="mt-3 space-y-2 text-sm"
      data-tour="triage"
      noValidate
      onSubmit={(event) => event.preventDefault()}
    >
      {error ? <p role="alert">{error}</p> : null}
      <label className="block">
        Verdict
        <select
          ref={verdictRef}
          className="mt-1 block w-full min-h-11 border border-border bg-surface px-2"
          aria-invalid={error.includes("verdict") || undefined}
          aria-describedby={error ? "triage-error" : undefined}
          value={state.verdict}
          onChange={(event) =>
            session.act(alert.key, {
              type: "verdict",
              verdict: event.target.value as typeof state.verdict,
            })
          }
        >
          {["unreviewed", "true_positive", "false_positive", "benign", "escalate"].map((item) => (
            <option key={item} value={item}>
              {verdictLabel(item)}
            </option>
          ))}
        </select>
      </label>
      <label className="block">
        Note
        <textarea
          ref={noteRef}
          className="mt-1 block w-full min-h-24 border border-border bg-surface p-2"
          aria-invalid={error.includes("note") || undefined}
          aria-describedby={error ? "triage-error" : undefined}
          value={state.note}
          onChange={(event) => session.act(alert.key, { type: "note", note: event.target.value })}
        />
      </label>
      <p id="triage-error" className="text-xs text-muted">
        {noteLength(state.note)} non-space characters. Closing needs a verdict and at least 10.
      </p>
      {state.note ? <MarkdownView source={state.note} /> : null}
      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          className="hit px-3"
          aria-label={`Move ${alert.id} to In progress`}
          onClick={() =>
            fail(session.act(alert.key, { type: "status", status: "in_progress" }), "note")
          }
        >
          In progress
        </button>
        <button
          type="button"
          className="hit px-3"
          aria-label={`Escalate ${alert.id}`}
          onClick={() => fail(session.act(alert.key, { type: "escalate" }), "note")}
        >
          Escalate
        </button>
        <button
          type="button"
          className="hit px-3"
          aria-label={`Close ${alert.id}`}
          onClick={() => fail(session.act(alert.key, { type: "close" }), "note")}
        >
          Close
        </button>
        <button
          type="button"
          className="hit px-3"
          disabled={state.status !== "closed" && state.status !== "escalated"}
          onClick={() => fail(session.act(alert.key, { type: "reopen" }), "note")}
        >
          Reopen
        </button>
        <button
          type="button"
          className="hit px-3"
          onClick={() => {
            const lines = alert.evidenceIds
              .map((id) => session.eventById(id)?.raw)
              .filter((line): line is string => Boolean(line))
              .slice(0, 5);
            const text = [
              `Who: ${alert.entities.users.join(", ") || alert.entities.ips.join(", ") || "unknown"}`,
              `What: ${alert.id} ${alert.ruleId} ${alert.title}`,
              `When: ${formatStamp(alert.firstSeen, "utc")}`,
              ...lines.map((line) => `Evidence: ${line}`),
              "Ask: review and contain.",
            ].join("\n");
            void navigator.clipboard?.writeText(text);
            session.pushNotice("Copied.");
          }}
        >
          Copy escalation message
        </button>
      </div>
    </form>
  );
}

function History({ alert }: { alert: Alert }) {
  const session = useSession();
  const history = session.triageOf(alert.key).history;
  if (!history.length) return <p className="mt-3 text-sm">No changes yet.</p>;
  return (
    <ol className="mt-3 list-decimal pl-5 text-sm">
      {history.map((entry) => (
        <li key={`${entry.at}-${entry.action}`}>
          {formatStamp(entry.at, session.persisted.clock)} · {entry.action}
        </li>
      ))}
    </ol>
  );
}

function IncidentBody({ incident }: { incident: Incident }) {
  const session = useSession();
  const key = `incident|${incident.id}`;
  const state = session.triageOf(key);
  const text = session.persisted.narratives[incident.id] || "";
  const related = session.alerts.filter((alert) => incident.alertIds.includes(alert.id));
  return (
    <div className="space-y-2 text-sm">
      <Chain tactics={tacticsForRules(related.map((alert) => alert.ruleId))} />
      <p>{incident.entities.ips.join(", ")}</p>
      <label className="block">
        Status
        <select
          className="mt-1 block w-full border border-border bg-surface px-2"
          aria-label={`Status for ${incident.id}`}
          value={state.status}
          onChange={(event) =>
            session.act(key, {
              type: "status",
              status: event.target.value as typeof state.status,
            })
          }
        >
          {["new", "in_progress", "escalated", "closed"].map((item) => (
            <option key={item} value={item}>
              {item.replaceAll("_", " ")}
            </option>
          ))}
        </select>
      </label>
      <label className="block">
        Verdict
        <select
          className="mt-1 block w-full border border-border bg-surface px-2"
          aria-label={`Verdict for ${incident.id}`}
          value={state.verdict}
          onChange={(event) =>
            session.act(key, {
              type: "verdict",
              verdict: event.target.value as typeof state.verdict,
            })
          }
        >
          {["unreviewed", "true_positive", "false_positive", "benign", "escalate"].map((item) => (
            <option key={item} value={item}>
              {verdictLabel(item)}
            </option>
          ))}
        </select>
      </label>
      <label className="block">
        Note
        <textarea
          className="mt-1 w-full min-h-20 border border-border bg-surface p-2"
          aria-label={`Note for ${incident.id}`}
          value={state.note}
          onChange={(event) => session.act(key, { type: "note", note: event.target.value })}
        />
      </label>
      <h3 className="font-semibold">Alerts</h3>
      <ul>
        {related.map((alert) => (
          <li key={alert.id}>
            <a className="drawer-link text-accent underline" href={`/alerts?alert=${alert.id}`}>
              {alert.id} {alert.ruleId} {alert.title}
            </a>
          </li>
        ))}
      </ul>
      <h3 className="font-semibold">History</h3>
      {state.history.length ? (
        <ol className="list-decimal pl-5">
          {state.history.map((entry) => (
            <li key={`${entry.at}-${entry.action}`}>
              {formatStamp(entry.at, session.persisted.clock)} · {entry.action}
            </li>
          ))}
        </ol>
      ) : (
        <p>No changes yet.</p>
      )}
      <label className="block">
        Narrative
        <textarea
          className="mt-1 w-full min-h-24 border border-border bg-surface p-2"
          value={text}
          onChange={(event) => session.setNarrative(incident.id, event.target.value)}
        />
      </label>
    </div>
  );
}

function ManualEditor({ alert, onDelete }: { alert: Alert; onDelete: () => void }) {
  const session = useSession();
  const state = session.triageOf(alert.key);
  return (
    <div className="mb-3 space-y-2 text-sm">
      <label className="block">
        Title
        <input
          className="mt-1 block w-full border border-border bg-surface px-2"
          value={alert.title}
          onChange={(event) => session.updateManual(alert.id, { title: event.target.value })}
        />
      </label>
      <label className="block">
        Severity
        <select
          className="mt-1 block w-full border border-border bg-surface px-2"
          aria-label="Manual severity"
          value={alert.severity}
          onChange={(event) =>
            session.updateManual(alert.id, { severity: event.target.value as Severity })
          }
        >
          {["critical", "high", "medium", "low", "info"].map((item) => (
            <option key={item}>{item}</option>
          ))}
        </select>
      </label>
      <label className="block">
        Note
        <textarea
          className="mt-1 block w-full min-h-16 border border-border bg-surface p-2"
          aria-label="Manual note"
          value={state.note}
          onChange={(event) => session.act(alert.key, { type: "note", note: event.target.value })}
        />
      </label>
      <button className="hit px-3" type="button" onClick={onDelete}>
        Delete manual alert
      </button>
    </div>
  );
}

function Scorecard() {
  const session = useSession();
  const rows = session.alerts.filter((alert) => !alert.manual && !alert.imported);
  const matched = rows.filter(
    (alert) =>
      session.triageOf(alert.key).verdict === referenceVerdict(alert.ruleId, alert.primary).verdict,
  );
  return (
    <section
      className="mt-3 border border-border bg-surface p-3 text-sm"
      aria-label="Reference scorecard"
    >
      <p>
        {matched.length} of {rows.length} match the reference.
      </p>
      {session.persisted.reveal ? (
        <ul className="mt-2 list-disc pl-5">
          {rows.map((alert) => {
            const reference = referenceVerdict(alert.ruleId, alert.primary);
            const yours = session.triageOf(alert.key).verdict;
            return (
              <li key={alert.id}>
                {alert.id} {yours === reference.verdict ? "matches" : "differs"}: yours{" "}
                {verdictLabel(yours)}. Reference: {verdictLabel(reference.verdict)}.{" "}
                {reference.note}
              </li>
            );
          })}
        </ul>
      ) : (
        <p>Reference verdicts stay hidden until you choose Reveal reference answers.</p>
      )}
    </section>
  );
}
