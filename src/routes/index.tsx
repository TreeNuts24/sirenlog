import { createFileRoute, Link } from "@tanstack/react-router";
import { useMemo, useState } from "react";
import { SeverityBadge } from "@/components/siren/bits";
import { useSession } from "@/components/siren/state";
import { plural } from "@/lib/siren/format";
import { OFFICIAL_TACTICS, RULE_BY_ID, TECHNIQUE_TACTICS } from "@/lib/siren/rules";
import { ATTACK_VERSION, type Severity } from "@/lib/siren/types";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "Sirenlog" },
      {
        name: "description",
        content:
          "Triage a fictional company's security alerts in your browser. No install, no login.",
      },
    ],
    links: [{ rel: "canonical", href: "https://sirenlog.zighresume.com/" }],
  }),
  component: Overview,
});

const TACTICS = OFFICIAL_TACTICS;

function Overview() {
  const session = useSession();
  const [table, setTable] = useState(false);
  const open = session.alerts.filter((alert) => session.triageOf(alert.key).status !== "closed");
  const counts = (["critical", "high", "medium", "low", "info"] as Severity[]).map((severity) => ({
    severity,
    count: open.filter((alert) => alert.severity === severity).length,
  }));
  const top = [...session.alerts]
    .sort((a, b) => b.risk - a.risk || a.id.localeCompare(b.id))
    .slice(0, 3);
  const hours = useMemo(
    () => bucket(session.seedEvents.map((event) => event.timestamp)),
    [session.seedEvents],
  );
  const techniques = new Map<string, { tactics: string[]; name: string }>();
  for (const alert of session.alerts) {
    for (const attack of RULE_BY_ID.get(alert.ruleId)?.attack ?? []) {
      techniques.set(attack.id, {
        tactics: [...(TECHNIQUE_TACTICS[attack.id] ?? [])],
        name: attack.name,
      });
    }
  }
  const slot = 240 / Math.max(hours.length, 1);
  return (
    <div className="space-y-4">
      <div data-tour="intro">
        <h1 className="text-2xl font-semibold leading-tight">Sirenlog</h1>
        <p className="max-w-3xl text-sm">
          Triage a fictional company's security alerts in your browser — no install, no login.
        </p>
      </div>
      <ol className="flex flex-wrap gap-x-4 gap-y-1 text-sm">
        <li>1 Logs come in</li>
        <li>2 Rules raise alerts</li>
        <li>3 You decide: true positive, false positive, or escalate</li>
      </ol>
      <div className="flex flex-wrap gap-2">
        <button
          className="hit bg-accent px-3 text-sm text-accent-fg"
          onClick={() => session.setTour(0)}
        >
          Start the guided case (2 min)
        </button>
        <Link
          to="/alerts"
          className="hit inline-flex items-center border border-border px-3 text-sm"
        >
          Explore on my own
        </Link>
      </div>
      <div className="flex flex-wrap gap-2" aria-label="Open alerts by severity">
        {counts.map((item) => (
          <span key={item.severity} className="inline-flex items-center gap-2 text-sm">
            <SeverityBadge severity={item.severity} />
            <span>{item.count} open</span>
          </span>
        ))}
      </div>
      <section>
        <h2 className="text-base font-semibold" data-tour="queue">
          Top alerts by risk
        </h2>
        <ol className="mt-1 divide-y divide-border border border-border bg-surface">
          {top.map((alert) => (
            <li key={alert.id}>
              <Link
                to="/alerts"
                search={{ alert: alert.id }}
                className="hit flex items-center gap-3 px-3 text-sm"
              >
                <span className="whitespace-nowrap font-semibold">{alert.id}</span>
                <SeverityBadge severity={alert.severity} />
                <span className="whitespace-nowrap">{alert.risk}</span>
                <span className="min-w-0 truncate">{alert.title}</span>
              </Link>
            </li>
          ))}
        </ol>
      </section>
      <section className="grid gap-4 min-[1025px]:grid-cols-2">
        <div>
          <h2 className="text-base font-semibold">Dataset</h2>
          <p className="text-sm text-muted">
            Larkspur Outfitters Co. · Tuesday 2026-11-17 UTC, plus a quiet 16 November auth
            baseline. Case LS-2026-0042: the 3 a.m. login. Times in the seed are UTC.
          </p>
          <p className="text-sm">
            {plural(session.seedEvents.length, "event")} · {plural(session.alerts.length, "alert")}{" "}
            · {plural(session.incidents.length, "incident")}
          </p>
        </div>
        <div>
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-base font-semibold">Events by hour</h2>
            <button className="hit px-2 text-sm" onClick={() => setTable((value) => !value)}>
              {table ? "Show chart" : "Show table"}
            </button>
          </div>
          {table ? (
            <table className="mt-2 w-full text-left text-sm">
              <caption className="sr-only">Events per hour, including 16 November 2026 UTC</caption>
              <thead>
                <tr>
                  <th>Hour UTC</th>
                  <th>Events</th>
                </tr>
              </thead>
              <tbody>
                {hours.map((row) => (
                  <tr key={row.hour}>
                    <td>{row.hour}</td>
                    <td>{row.count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : hours.length ? (
            <svg
              role="img"
              aria-labelledby="hour-title"
              viewBox="0 0 240 80"
              className="mt-2 h-20 w-full"
            >
              <title id="hour-title">Events per hour</title>
              {hours.map((row, index) => {
                const max = Math.max(...hours.map((item) => item.count), 1);
                const h = (row.count / max) * 70;
                return (
                  <rect
                    key={row.hour}
                    x={index * slot}
                    y={75 - h}
                    width={Math.max(0.6, slot - 0.4)}
                    height={h}
                    fill="currentColor"
                  />
                );
              })}
            </svg>
          ) : (
            <div className="mt-2 h-20 w-full border border-border">No events yet.</div>
          )}
        </div>
      </section>
      <section>
        <h2 className="text-base font-semibold">ATT&CK coverage · version {ATTACK_VERSION}</h2>
        <div className="mt-2 grid gap-2 min-[1025px]:grid-cols-3">
          {TACTICS.map((tactic) => (
            <div key={tactic} className="border border-border bg-surface p-2">
              <h3 className="text-sm font-semibold">{tactic}</h3>
              <ul className="text-sm">
                {[...techniques.entries()]
                  .filter(([, value]) => value.tactics.includes(tactic))
                  .map(([id, value]) => (
                    <li key={id}>
                      {id} {value.name}
                    </li>
                  ))}
              </ul>
            </div>
          ))}
        </div>
      </section>
      <section>
        <h2 className="text-base font-semibold">What this demonstrates</h2>
        <ul className="list-disc pl-5 text-sm">
          <li>Log parsing across auth, web, firewall, and Windows JSON lines</li>
          <li>Detection logic with thresholds you can move</li>
          <li>ATT&CK mapping a recruiter can read</li>
          <li>A written incident, not a pile of rows</li>
        </ul>
      </section>
    </div>
  );
}

function bucket(stamps: string[]) {
  const map = new Map<string, number>();
  for (const stamp of stamps) {
    const hour = stamp.slice(0, 13);
    if (!hour || hour.length < 13) continue;
    map.set(hour, (map.get(hour) ?? 0) + 1);
  }
  return [...map.entries()].sort().map(([hour, count]) => ({
    hour: `${hour.slice(0, 10)} ${hour.slice(11)}:00`,
    count,
  }));
}
