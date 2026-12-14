import { createFileRoute } from "@tanstack/react-router";
import { Fragment, useLayoutEffect, useMemo, useRef, useState } from "react";
import { SeverityBadge } from "@/components/siren/bits";
import { Drawer } from "@/components/siren/chrome";
import { useSession } from "@/components/siren/state";
import { narrativeFor } from "@/lib/siren/report";
import { formatStamp } from "@/lib/siren/format";
import type { Alert, Severity } from "@/lib/siren/types";

export const Route = createFileRoute("/timeline")({
  head: () => ({
    meta: [
      { title: "Timeline · Sirenlog" },
      {
        name: "description",
        content: "Chronological view of the Larkspur case, pinned lines, and your notes.",
      },
    ],
    links: [{ rel: "canonical", href: "https://sirenlog.zighresume.com/timeline" }],
  }),
  component: TimelinePage,
});

type Lane = { label: string; alerts: Alert[] };

function TimelinePage() {
  const session = useSession();
  const [source, setSource] = useState("all");
  const [table, setTable] = useState(false);
  const [incidentId, setIncidentId] = useState("all");
  const [entity, setEntity] = useState("");
  const [severity, setSeverity] = useState("all");
  const [open, setOpen] = useState<Alert | null>(null);
  const items = useMemo(() => {
    const rows: { at: string; label: string; source: string; detail: string; id: string }[] = [];
    for (const alert of session.alerts) {
      rows.push({
        at: alert.firstSeen,
        id: alert.id,
        source: alert.source,
        label: `${alert.id} ${alert.ruleId}`,
        detail: alert.title,
      });
    }
    for (const pin of session.persisted.pins) {
      const event = session.eventById(pin.id);
      if (!event) continue;
      rows.push({
        at: event.timestamp,
        id: pin.id,
        source: event.source,
        label: "Pinned line",
        detail: pin.note || event.raw.slice(0, 160),
      });
    }
    for (const [key, record] of Object.entries(session.persisted.triage)) {
      for (const entry of record.history)
        rows.push({
          at: entry.at,
          id: `${key}-${entry.at}`,
          source: "note",
          label: key,
          detail: entry.action,
        });
    }
    return rows
      .filter((row) => source === "all" || row.source === source)
      .sort((a, b) => a.at.localeCompare(b.at));
  }, [session, source]);
  const incident = session.incidents.find((item) => item.id === incidentId) ?? session.incidents[0];
  const narrative = incident
    ? session.persisted.narratives[incident.id] || narrativeFor(incident, session.alerts)
    : "";
  const filtered = session.alerts.filter((alert) => {
    if (incidentId !== "all") {
      const group = session.incidents.find((item) => item.id === incidentId);
      if (!group?.alertIds.includes(alert.id)) return false;
    }
    if (severity !== "all" && alert.severity !== severity) return false;
    return true;
  });
  const lanes = useMemo(() => buildLanes(filtered, entity), [filtered, entity]);
  const span = laneSpan(lanes);
  return (
    <div>
      <h1 className="text-2xl font-semibold" data-tour="report">
        Timeline
      </h1>
      <div className="mt-2 flex flex-wrap gap-2">
        {["all", "auth", "web", "firewall", "windows", "note"].map((item) => (
          <button
            key={item}
            className="hit px-2 text-sm"
            aria-pressed={source === item}
            onClick={() => setSource(item)}
          >
            {item}
          </button>
        ))}
        <label className="text-sm">
          Incident
          <select
            className="ml-2 border border-border bg-surface px-2"
            aria-label="Incident filter"
            value={incidentId}
            onChange={(event) => setIncidentId(event.target.value)}
          >
            <option value="all">All incidents</option>
            {session.incidents.map((item) => (
              <option key={item.id} value={item.id}>
                {item.id}
              </option>
            ))}
          </select>
        </label>
        <label className="text-sm">
          Entity
          <input
            className="ml-2 border border-border bg-surface px-2"
            aria-label="Entity filter"
            value={entity}
            onChange={(event) => setEntity(event.target.value)}
          />
        </label>
        <label className="text-sm">
          Severity
          <select
            className="ml-2 border border-border bg-surface px-2"
            aria-label="Timeline severity"
            value={severity}
            onChange={(event) => setSeverity(event.target.value)}
          >
            <option value="all">All</option>
            {(["critical", "high", "medium", "low", "info"] as Severity[]).map((item) => (
              <option key={item}>{item}</option>
            ))}
          </select>
        </label>
        <button className="hit px-2 text-sm" onClick={() => setTable((value) => !value)}>
          {table ? "Show lanes" : "Show table"}
        </button>
      </div>
      {table ? (
        <table className="mt-3 w-full text-left text-sm">
          <caption>One row per entity</caption>
          <thead>
            <tr>
              <th>Entity</th>
              <th>First</th>
              <th>Last</th>
              <th>Alerts</th>
            </tr>
          </thead>
          <tbody>
            {lanes.map((lane) => (
              <tr key={lane.label}>
                <td>{lane.label}</td>
                <td>{formatStamp(earliest(lane), session.persisted.clock)}</td>
                <td>{formatStamp(latest(lane), session.persisted.clock)}</td>
                <td>{lane.alerts.map((alert) => alert.id).join(", ")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <div
          className="mt-3 overflow-x-auto border border-border bg-surface p-2"
          aria-label="Entity swim lanes"
        >
          <div className="mb-2 flex justify-between text-xs text-muted">
            <span>{formatStamp(new Date(span.start).toISOString(), session.persisted.clock)}</span>
            <span>{formatStamp(new Date(span.end).toISOString(), session.persisted.clock)}</span>
          </div>
          <div className="relative mb-2 h-4">
            {span.ticks.map((tick) => (
              <span
                key={tick.at}
                className="absolute text-[10px] text-muted"
                style={{ left: `${tick.left}%` }}
              >
                {tick.label}
              </span>
            ))}
          </div>
          <ul className="space-y-1">
            {lanes.map((lane) => (
              <li key={lane.label} className="grid grid-cols-[9rem_1fr] items-center gap-2 text-xs">
                <span className="lane-label truncate">{lane.label}</span>
                <LaneTrack lane={lane} span={span} onOpen={setOpen} />
              </li>
            ))}
          </ul>
        </div>
      )}
      <ol className="mt-4 space-y-2">
        {items.slice(0, 80).map((item) => (
          <li key={item.id} className="border-t border-border py-2 text-sm">
            <p className="text-xs text-muted">
              {formatStamp(item.at, session.persisted.clock)} · {item.source}
            </p>
            <p className="font-semibold">{item.label}</p>
            <p className="break-all">{item.detail}</p>
            {session.persisted.pins.some((pin) => pin.id === item.id) ? (
              <label className="mt-1 block text-xs">
                Annotation
                <input
                  className="ml-2 border border-border bg-surface px-2"
                  defaultValue={
                    session.persisted.pins.find((pin) => pin.id === item.id)?.note ?? ""
                  }
                  onBlur={(event) => session.annotatePin(item.id, event.target.value)}
                />
                <button className="hit px-2" onClick={() => session.unpin(item.id)}>
                  Unpin
                </button>
              </label>
            ) : null}
          </li>
        ))}
      </ol>
      <section className="mt-4">
        <h2 id="narrative-label" className="text-base font-semibold">
          Incident narrative
        </h2>
        {incident ? (
          <p className="text-sm">
            <SeverityBadge severity={incident.severity} /> {incident.id}
          </p>
        ) : null}
        <textarea
          aria-labelledby="narrative-label"
          className="mt-2 w-full min-h-28 border border-border bg-surface p-2 text-sm"
          value={incident ? (session.persisted.narratives[incident.id] ?? narrative) : ""}
          onChange={(event) => incident && session.setNarrative(incident.id, event.target.value)}
        />
      </section>
      {open ? (
        <Drawer title={`${open.id} · ${open.title}`} onClose={() => setOpen(null)}>
          <p className="text-sm">
            {formatStamp(open.firstSeen, session.persisted.clock)} to{" "}
            {formatStamp(open.lastSeen, session.persisted.clock)}
          </p>
          <a className="drawer-link text-accent underline" href={`/alerts?alert=${open.id}`}>
            Open {open.id}
          </a>
        </Drawer>
      ) : null}
    </div>
  );
}

function LaneTrack({
  lane,
  span,
  onOpen,
}: {
  lane: Lane;
  span: { start: number; span: number };
  onOpen: (alert: Alert) => void;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [track, setTrack] = useState(0);
  useLayoutEffect(() => {
    const node = ref.current;
    if (!node) return;
    const next = node.clientWidth;
    if (next !== track) setTrack(next);
  }, [track, lane.alerts]);
  useLayoutEffect(() => {
    const node = ref.current;
    if (!node || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(() => {
      const next = node.clientWidth;
      setTrack((prev) => (prev === next ? prev : next));
    });
    observer.observe(node);
    return () => observer.disconnect();
  }, []);
  const placed = placeMarkers(lane.alerts, span, track);
  return (
    <div
      ref={ref}
      className="relative w-full bg-bg"
      data-lane-track=""
      data-laid={track > 0 ? "1" : "0"}
      style={{ height: placed.rows * HIT }}
    >
      {placed.boxes.map((box) => (
        <Fragment key={box.alert.id}>
          <span
            aria-hidden
            className="pointer-events-none absolute truncate bg-accent px-1 text-[10px] leading-6 text-accent-fg"
            style={{
              left: box.visLeft,
              width: box.visWidth,
              top: box.row * HIT,
              height: HIT,
            }}
          >
            {box.alert.id}
          </span>
          <button
            className="lane-bar absolute bg-transparent p-0"
            style={{
              left: box.hitLeft,
              width: box.hitWidth,
              top: box.row * HIT,
              height: HIT,
            }}
            aria-label={box.alert.id}
            onClick={() => onOpen(box.alert)}
          />
        </Fragment>
      ))}
    </div>
  );
}

const HIT = 24;

function placeMarkers(
  alerts: Alert[],
  span: { start: number; span: number },
  track: number,
): { boxes: MarkerBox[]; rows: number } {
  const width = Math.max(0, track);
  const boxes: MarkerBox[] = alerts.map((alert) => {
    const start = Date.parse(alert.firstSeen);
    const end = Date.parse(alert.lastSeen);
    const leftPct = ((start - span.start) / span.span) * 100;
    const widthPct = Math.max(((end - start) / span.span) * 100, 1.2);
    let visLeft = (leftPct / 100) * width;
    let visWidth = (widthPct / 100) * width;
    if (width > 0) {
      visLeft = Math.max(0, Math.min(width - 1, Math.round(visLeft)));
      visWidth = Math.max(1, Math.min(width - visLeft, Math.round(visWidth)));
    }
    const hitWidth = Math.max(HIT, visWidth);
    const center = visLeft + visWidth / 2;
    let hitLeft = Math.round(center - hitWidth / 2);
    if (width >= hitWidth) hitLeft = Math.max(0, Math.min(width - hitWidth, hitLeft));
    else hitLeft = 0;
    return { alert, visLeft, visWidth, hitLeft, hitWidth, row: 0 };
  });
  const rows: MarkerBox[][] = [];
  const ordered = [...boxes].sort(
    (a, b) =>
      a.hitLeft - b.hitLeft || a.visLeft - b.visLeft || a.alert.id.localeCompare(b.alert.id),
  );
  for (const item of ordered) {
    const hitRight = item.hitLeft + item.hitWidth;
    const visRight = item.visLeft + item.visWidth;
    let row = 0;
    for (; row < rows.length; row += 1) {
      const clash = (rows[row] ?? []).some(
        (other) =>
          overlap(item.hitLeft, hitRight, other.hitLeft, other.hitLeft + other.hitWidth) ||
          overlap(item.visLeft, visRight, other.visLeft, other.visLeft + other.visWidth),
      );
      if (!clash) break;
    }
    if (row === rows.length) rows.push([]);
    item.row = row;
    rows[row]?.push(item);
  }
  return { boxes, rows: Math.max(1, rows.length) };
}

function overlap(a0: number, a1: number, b0: number, b1: number): boolean {
  return a0 < b1 && b0 < a1;
}

type MarkerBox = {
  alert: Alert;
  visLeft: number;
  visWidth: number;
  hitLeft: number;
  hitWidth: number;
  row: number;
};

function buildLanes(alerts: Alert[], query: string): Lane[] {
  const map = new Map<string, Lane>();
  const add = (value: string | undefined, alert: Alert) => {
    if (!value || value === "-" || value === "unknown") return;
    const lane = map.get(value) ?? { label: value, alerts: [] };
    if (!lane.alerts.some((item) => item.id === alert.id)) lane.alerts.push(alert);
    map.set(value, lane);
  };
  for (const alert of alerts) {
    for (const ip of alert.entities.ips) add(ip, alert);
    for (const user of alert.entities.users) add(user, alert);
    for (const host of alert.entities.hosts) add(host, alert);
  }
  const needle = query.trim().toLowerCase();
  return [...map.values()]
    .filter((lane) => !needle || lane.label.toLowerCase().includes(needle))
    .sort((a, b) => a.label.localeCompare(b.label));
}

function earliest(lane: Lane): string {
  return lane.alerts.map((alert) => alert.firstSeen).sort()[0] ?? "";
}

function latest(lane: Lane): string {
  return (
    lane.alerts
      .map((alert) => alert.lastSeen)
      .sort()
      .at(-1) ?? ""
  );
}

function laneSpan(lanes: Lane[]): {
  start: number;
  end: number;
  span: number;
  ticks: { at: number; left: number; label: string }[];
} {
  const stamps = lanes.flatMap((lane) =>
    lane.alerts.flatMap((alert) => [alert.firstSeen, alert.lastSeen]),
  );
  const start = stamps.length
    ? Math.min(...stamps.map((stamp) => Date.parse(stamp)))
    : Date.parse("2026-11-17T00:00:00.000Z");
  const end = stamps.length
    ? Math.max(...stamps.map((stamp) => Date.parse(stamp)))
    : start + 3600000;
  const span = Math.max(end - start, 60_000);
  const ticks: { at: number; left: number; label: string }[] = [];
  const step = span > 12 * 3600000 ? 6 * 3600000 : span > 6 * 3600000 ? 2 * 3600000 : 3600000;
  for (let at = start; at <= end; at += step) {
    const date = new Date(at);
    ticks.push({
      at,
      left: ((at - start) / span) * 100,
      label: `${String(date.getUTCHours()).padStart(2, "0")}:00`,
    });
  }
  return { start, end, span, ticks };
}
