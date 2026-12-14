import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { useEffect, useMemo, useRef, useState } from "react";
import { Confirm, Drawer, Tabs } from "@/components/siren/chrome";
import { useSession } from "@/components/siren/state";
import { agree, formatStamp } from "@/lib/siren/format";
import { highlightTerms, matchQuery, parseQuery } from "@/lib/siren/query";
import { logSearchSchema, readSearch } from "@/lib/siren/search";
import type { Alert, NormalizedEvent } from "@/lib/siren/types";

export const Route = createFileRoute("/logs")({
  validateSearch: (search) => readSearch(logSearchSchema, search),
  head: () => ({
    meta: [
      { title: "Logs · Sirenlog" },
      {
        name: "description",
        content:
          "Search the Larkspur lab logs with a small field:value language. Nothing leaves the browser.",
      },
    ],
    links: [{ rel: "canonical", href: "https://sirenlog.zighresume.com/logs" }],
  }),
  component: LogsPage,
});

const SOURCES = ["all", "auth", "web", "firewall", "windows", "imported"] as const;

function clockToUtc(value: string): string | undefined {
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/.exec(value);
  if (!match) return undefined;
  return new Date(
    Date.UTC(
      Number(match[1]),
      Number(match[2]) - 1,
      Number(match[3]),
      Number(match[4]),
      Number(match[5]),
    ),
  ).toISOString();
}

function usable(value: string | undefined): string | undefined {
  if (!value || Number.isNaN(Date.parse(value))) return undefined;
  return value;
}

function LogsPage() {
  const search = Route.useSearch();
  const navigate = useNavigate({ from: "/logs" });
  const session = useSession();
  const [wrap, setWrap] = useState(true);
  const [table, setTable] = useState(false);
  const [picked, setPicked] = useState<string[]>([]);
  const [draftTitle, setDraftTitle] = useState("");
  const [formError, setFormError] = useState("");
  const [sortKey, setSortKey] = useState<"time" | "source" | "host">("time");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("asc");
  const [searchName, setSearchName] = useState("");
  const [custom, setCustom] = useState(false);
  const [fromDraft, setFromDraft] = useState("");
  const [toDraft, setToDraft] = useState("");
  const [timeError, setTimeError] = useState("");
  const [ignoredNotice, setIgnoredNotice] = useState("");
  const [dropSearch, setDropSearch] = useState<string | null>(null);
  const dragRef = useRef<{ start: number; moved: boolean } | null>(null);
  const suppressClick = useRef(false);
  const anchorRef = useRef(0);
  const cursorRef = useRef(0);
  const shiftFocus = useRef(false);
  const barRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const [hourFocus, setHourFocus] = useState(0);
  const compactTime = useCompactTime();
  const [draftSeverity, setDraftSeverity] = useState<Alert["severity"]>("medium");
  const [draftNote, setDraftNote] = useState("");
  const titleRef = useRef<HTMLInputElement>(null);
  const good = useRef<ReturnType<typeof parseQuery>["ast"]>(null);
  const parsed = parseQuery(search.q ?? "");
  if (!parsed.error) good.current = parsed.ast;
  const ast = parsed.error ? good.current : parsed.ast;
  const terms = highlightTerms(ast);
  const from = usable(search.from);
  const to = usable(search.to);

  const sourceOk =
    search.source && (SOURCES as readonly string[]).includes(search.source)
      ? search.source
      : undefined;

  const matched = useMemo(() => {
    return session.events.filter((event) => {
      if (search.evidence) {
        const alert = session.alerts.find((item) => item.id === search.evidence);
        if (!alert?.evidenceIds.includes(event.id)) return false;
      }
      if (sourceOk === "imported" && !event.imported) return false;
      if (sourceOk && sourceOk !== "all" && sourceOk !== "imported" && event.source !== sourceOk)
        return false;
      if (!matchQuery(event, ast)) return false;
      return true;
    });
  }, [session.events, session.alerts, sourceOk, search.evidence, ast]);
  const ranged = useMemo(() => {
    return matched.filter((event) => {
      if (from && event.timestamp < from) return false;
      if (to && event.timestamp > to) return false;
      return true;
    });
  }, [matched, from, to]);

  const page = Math.max(1, Number(search.page || "1") || 1);
  const sortedRows = useMemo(() => {
    const copy = [...ranged];
    copy.sort((a, b) => {
      const left = sortKey === "time" ? a.timestamp : sortKey === "source" ? a.source : a.host;
      const right = sortKey === "time" ? b.timestamp : sortKey === "source" ? b.source : b.host;
      const empty = (value: string) => value === "" || value === "-";
      if (empty(left) && empty(right)) return 0;
      if (empty(left)) return 1;
      if (empty(right)) return -1;
      const cmp = left.localeCompare(right);
      return sortDir === "asc" ? cmp : -cmp;
    });
    return copy;
  }, [ranged, sortKey, sortDir]);
  const pageRows = sortedRows.slice((page - 1) * 100, page * 100);
  const selected = session.events.find((event) => event.id === search.log);
  const hours = bucket(matched, session.persisted.clock);
  const maxHour = Math.max(...hours.map((item) => item.count), 1);
  const setSearch = (next: Record<string, string | undefined>) => {
    void navigate({ search: { ...search, ...next } });
  };
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const ignored: string[] = [];
    for (const key of ["from", "to"] as const) {
      const value = params.get(key);
      if (value && Number.isNaN(Date.parse(value))) ignored.push(key);
    }
    const source = params.get("source");
    if (source && !SOURCES.includes(source as (typeof SOURCES)[number])) ignored.push("source");
    const query = params.get("q");
    if (query && query.length > 500) ignored.push("q");
    if (ignored.length) setIgnoredNotice(`Ignored invalid ${ignored.join(", ")}.`);
  }, []);

  const sortHeader = (key: "time" | "source" | "host", label: string) => {
    const active = sortKey === key;
    const dir = active ? sortDir : undefined;
    return (
      <th aria-sort={active ? (dir === "asc" ? "ascending" : "descending") : "none"}>
        <button
          className="hit px-1"
          onClick={() => {
            if (!active) {
              setSortKey(key);
              setSortDir("asc");
              return;
            }
            setSortDir((current) => (current === "asc" ? "desc" : "asc"));
          }}
        >
          {label}
        </button>
      </th>
    );
  };

  const applyCustom = (fromValue: string, toValue: string) => {
    if (!fromValue || !toValue) {
      setTimeError("");
      return;
    }
    const start = clockToUtc(fromValue);
    const end = clockToUtc(toValue);
    if (!start || !end || end <= start) {
      setTimeError("To must be after From");
      return;
    }
    setTimeError("");
    setSearch({ from: start, to: end, page: undefined });
  };

  return (
    <div>
      <h1 className="text-2xl font-semibold" data-tour="logs">
        Log explorer
      </h1>
      <p className="sr-only" aria-live="polite">
        {agree(ranged.length, "event matches", "events match")}
      </p>
      <div className="source-tabs">
        <Tabs
          label="Source"
          tabs={SOURCES.map((id) => ({
            id,
            label: id === "all" ? "All" : id[0]!.toUpperCase() + id.slice(1),
          }))}
          value={sourceOk || "all"}
          onChange={(source) =>
            setSearch({ source: source === "all" ? undefined : source, page: undefined })
          }
        />
      </div>
      {ignoredNotice ? (
        <p className="mt-2 flex items-center justify-between text-sm" role="status">
          <span>{ignoredNotice}</span>
          <button className="hit px-2" onClick={() => setIgnoredNotice("")}>
            Dismiss
          </button>
        </p>
      ) : null}
      <div className="mt-2 flex flex-wrap gap-2">
        <label className="text-sm">
          Query
          <input
            id="search"
            className="ml-2 w-full min-w-64 border border-border bg-surface px-2 max-[1024px]:min-h-11 min-[1025px]:min-h-8"
            placeholder="Search logs: field:value"
            value={search.q ?? ""}
            onChange={(event) => setSearch({ q: event.target.value || undefined, page: undefined })}
            aria-invalid={parsed.error ? true : undefined}
            aria-describedby={parsed.error ? "query-error" : undefined}
          />
        </label>
        <button className="hit px-2 text-sm" onClick={() => setSearch({ q: undefined })}>
          Reset query
        </button>
        <button
          className="hit px-2 text-sm"
          onClick={() =>
            setSearch({ from: "2026-11-17T01:00:00.000Z", to: "2026-11-17T06:00:00.000Z" })
          }
        >
          Incident window
        </button>
        <button
          className="hit px-2 text-sm"
          onClick={() =>
            setSearch({ from: "2026-11-17T23:00:00.000Z", to: "2026-11-18T00:00:00.000Z" })
          }
        >
          Last hour of data
        </button>
        <button
          className="hit px-2 text-sm"
          onClick={() => {
            setCustom(false);
            setTimeError("");
            setSearch({ from: undefined, to: undefined });
          }}
        >
          Whole dataset
        </button>
        <button className="hit px-2 text-sm" onClick={() => setCustom((value) => !value)}>
          Custom
        </button>
        <button
          className="hit px-2 text-sm"
          onClick={() =>
            setSearch({
              q: undefined,
              source: undefined,
              from: undefined,
              to: undefined,
              page: undefined,
              log: undefined,
              evidence: undefined,
            })
          }
        >
          Reset all
        </button>
        <button className="hit px-2 text-sm" onClick={() => setWrap((value) => !value)}>
          {wrap ? "Wrap lines" : "Scroll lines"}
        </button>
      </div>
      {custom ? (
        <div className="mt-2 flex flex-wrap items-end gap-2 text-sm">
          <label>
            From UTC
            <input
              className="ml-2 border border-border bg-surface px-2"
              type="datetime-local"
              value={fromDraft}
              aria-invalid={timeError ? true : undefined}
              onChange={(event) => {
                const next = event.target.value;
                setFromDraft(next);
                applyCustom(next, toDraft);
              }}
            />
          </label>
          <label>
            To UTC
            <input
              className="ml-2 border border-border bg-surface px-2"
              type="datetime-local"
              value={toDraft}
              aria-invalid={timeError ? true : undefined}
              onChange={(event) => {
                const next = event.target.value;
                setToDraft(next);
                applyCustom(fromDraft, next);
              }}
            />
          </label>
          {timeError ? (
            <p role="alert" id="time-error">
              {timeError}
            </p>
          ) : null}
        </div>
      ) : null}
      <form
        className="mt-2 flex flex-wrap items-end gap-2 text-sm"
        onSubmit={(event) => {
          event.preventDefault();
          const error = session.saveSearch(searchName, search.q ?? "");
          setFormError(error ?? "");
          if (!error) setSearchName("");
        }}
      >
        <label>
          Save this search
          <input
            className="ml-2 border border-border bg-surface px-2"
            aria-label="Saved search name"
            value={searchName}
            onChange={(event) => setSearchName(event.target.value)}
          />
        </label>
        <button className="hit px-2" type="submit">
          Save search
        </button>
      </form>
      {formError && !picked.length ? <p role="alert">{formError}</p> : null}
      <ul className="mt-1 flex flex-wrap gap-2 text-sm">
        {session.persisted.searches.map((item) => (
          <SavedSearchRow
            key={item.id}
            item={item}
            onRun={() => setSearch({ q: item.query })}
            onDelete={() => setDropSearch(item.id)}
          />
        ))}
      </ul>
      {search.evidence ? (
        <p className="mt-2 flex items-center gap-2 text-sm">
          <span className="border border-border bg-surface px-2 py-1">
            Evidence for {search.evidence}
          </span>
          <button className="hit px-2" onClick={() => setSearch({ evidence: undefined })}>
            Remove evidence filter
          </button>
        </p>
      ) : null}
      {parsed.error ? (
        <p id="query-error" className="mt-1 text-sm" role="alert">
          {parsed.error}
        </p>
      ) : null}
      <div className="mt-2 flex items-center justify-between">
        <h2 className="text-sm font-semibold">Events over time</h2>
        <button className="hit px-2 text-sm" onClick={() => setTable((value) => !value)}>
          {table ? "Show chart" : "Show table"}
        </button>
      </div>
      {table ? (
        <table className="text-sm">
          <caption>Events by hour</caption>
          <thead>
            <tr>
              <th>Hour</th>
              <th>Count</th>
            </tr>
          </thead>
          <tbody>
            {hours.map((row) => (
              <tr key={row.label}>
                <td>{row.label}</td>
                <td>{row.count}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <div
          className="table-scroll"
          role="group"
          aria-label="Events over time chart"
          onKeyDown={(event) => {
            if (event.key !== "ArrowRight" && event.key !== "ArrowLeft" && event.key !== "Enter")
              return;
            if (!hours.length) return;
            event.preventDefault();
            if (event.key === "Enter") {
              const start = Math.min(anchorRef.current, cursorRef.current);
              const end = Math.max(anchorRef.current, cursorRef.current);
              const first = hours[start];
              const last = hours[end];
              if (first && last) setSearch({ from: first.start, to: last.end });
              return;
            }
            const dir = event.key === "ArrowRight" ? 1 : -1;
            const next = Math.min(hours.length - 1, Math.max(0, cursorRef.current + dir));
            cursorRef.current = next;
            setHourFocus(next);
            shiftFocus.current = event.shiftKey;
            barRefs.current[next]?.focus();
            shiftFocus.current = false;
            if (event.shiftKey) return;
            anchorRef.current = next;
            const row = hours[next];
            if (row) setSearch({ from: row.start, to: row.end });
          }}
        >
          <p className="text-xs text-muted">
            {hours[0] ? hours[0].label.slice(0, 10) : "No events"} ·{" "}
            {session.persisted.clock === "utc"
              ? "Times are UTC."
              : `Times are local (${hours[0]?.label.split(" ").at(-1) ?? "local"}).`}{" "}
            Bar height is the share of the busiest hour. Arrow keys move the hour.
          </p>
          <div
            className="hour-chart flex h-24 w-full items-end gap-px overflow-x-auto"
            onPointerDown={(event) => {
              if (event.button !== 0) return;
              const index = hourIndex(event.currentTarget, event.clientX, hours.length);
              if (index === null) return;
              dragRef.current = { start: index, moved: false };
              cursorRef.current = index;
              event.currentTarget.setPointerCapture(event.pointerId);
            }}
            onPointerMove={(event) => {
              const drag = dragRef.current;
              if (!drag) return;
              const index = hourIndex(event.currentTarget, event.clientX, hours.length);
              if (index === null) return;
              cursorRef.current = index;
              if (index !== drag.start) drag.moved = true;
            }}
            onPointerUp={() => {
              const drag = dragRef.current;
              dragRef.current = null;
              if (!drag) return;
              const end = drag.moved ? cursorRef.current : drag.start;
              const start = Math.min(drag.start, end);
              const lastIndex = Math.max(drag.start, end);
              anchorRef.current = start;
              cursorRef.current = lastIndex;
              setHourFocus(drag.moved ? lastIndex : start);
              if (drag.moved) suppressClick.current = true;
              const first = hours[start];
              const last = hours[lastIndex];
              if (first && last) setSearch({ from: first.start, to: last.end });
            }}
          >
            {hours.map((row, index) => (
              <button
                key={row.label}
                ref={(node) => {
                  barRefs.current[index] = node;
                }}
                type="button"
                tabIndex={index === Math.min(hourFocus, hours.length - 1) ? 0 : -1}
                className="hour-bar relative h-full"
                aria-label={`${agree(row.count, "event", "events")}, ${row.label}`}
                onFocus={() => {
                  cursorRef.current = index;
                  if (!shiftFocus.current) anchorRef.current = index;
                }}
                onClick={() => {
                  if (suppressClick.current) {
                    suppressClick.current = false;
                    return;
                  }
                  anchorRef.current = index;
                  cursorRef.current = index;
                  setHourFocus(index);
                  setSearch({ from: row.start, to: row.end });
                }}
              >
                <span
                  className="absolute inset-x-0 bottom-4 bg-accent"
                  style={{ height: `${row.count ? (row.count / maxHour) * 80 : 0}%` }}
                />
                <span className="absolute inset-x-0 bottom-0 truncate text-[10px] leading-4">
                  {row.label.slice(11, 13)}
                </span>
              </button>
            ))}
          </div>
        </div>
      )}
      <div className="mt-3 grid gap-3 min-[1025px]:grid-cols-[14rem_1fr]">
        <aside className="max-[1025px]:order-2">
          <h2 className="text-sm font-semibold">Fields</h2>
          <FieldList
            events={ranged}
            onAdd={(clause) => setSearch({ q: [search.q, clause].filter(Boolean).join(" ") })}
          />
        </aside>
        <div
          className="min-w-0 max-w-full max-[1025px]:order-1"
          tabIndex={0}
          aria-label="Log results"
        >
          <table className="log-table w-full table-fixed text-left text-sm">
            <colgroup>
              <col className="w-10" />
              <col className="w-[5.5rem] min-[641px]:w-[13rem]" />
              <col className="w-[18%]" />
              <col className="w-[24%]" />
            </colgroup>
            <thead className="sticky-head bg-surface">
              <tr>
                <th></th>
                {sortHeader("time", "Time")}
                {sortHeader("source", "Source")}
                {sortHeader("host", "Host")}
                <th className="whitespace-nowrap px-2">Line</th>
              </tr>
            </thead>
            <tbody>
              {pageRows.map((event) => {
                const stamp = formatStamp(event.timestamp, session.persisted.clock);
                return (
                  <tr key={event.id} className="border-t border-border">
                    <td>
                      <label className="check-hit">
                        <input
                          aria-label={`Select ${event.id}`}
                          type="checkbox"
                          checked={picked.includes(event.id)}
                          onChange={() =>
                            setPicked((current) =>
                              current.includes(event.id)
                                ? current.filter((id) => id !== event.id)
                                : [...current, event.id],
                            )
                          }
                        />
                      </label>
                    </td>
                    <td className="whitespace-nowrap px-2" title={stamp}>
                      <span className="clock-time">{compactTime ? clockTime(stamp) : stamp}</span>
                    </td>
                    <td className="px-2 break-words">
                      {event.source}
                      {event.imported ? " imported" : ""}
                    </td>
                    <td className="truncate px-2" title={event.host}>
                      {event.host}
                    </td>
                    <td className="overflow-hidden">
                      <button
                        className="hit block w-full max-w-full truncate text-left"
                        onClick={() => setSearch({ log: event.id })}
                      >
                        <Highlight text={event.raw} terms={terms} wrap={wrap} />
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {ranged.length === 0 ? <p>No events match. Clear filters.</p> : null}
          <div className="mt-2 flex gap-2">
            <button
              className="hit px-2"
              disabled={page <= 1}
              onClick={() => setSearch({ page: String(page - 1) })}
            >
              Previous page
            </button>
            <span className="text-sm">Page {page}</span>
            <button
              className="hit px-2"
              disabled={page * 100 >= ranged.length}
              onClick={() => setSearch({ page: String(page + 1) })}
            >
              Next page
            </button>
          </div>
        </div>
      </div>
      <form
        className="mt-3 flex flex-wrap gap-2"
        noValidate
        onSubmit={(event) => {
          event.preventDefault();
          if (!picked.length) {
            setFormError("Select at least one line.");
            titleRef.current?.focus();
            return;
          }
          if (draftTitle.trim().length < 3) {
            setFormError("Give the alert a title of at least 3 characters.");
            titleRef.current?.focus();
            return;
          }
          const chosen = picked
            .map((id) => session.eventById(id))
            .filter((item): item is NormalizedEvent => Boolean(item));
          const ips = [
            ...new Set(chosen.flatMap((item) => [item.fields.ip, item.fields.src]).filter(Boolean)),
          ] as string[];
          const users = [
            ...new Set(chosen.map((item) => item.fields.user).filter(Boolean)),
          ] as string[];
          const hosts = [
            ...new Set(chosen.map((item) => item.host).filter((host) => host !== "-")),
          ];
          const n = session.persisted.manual.length + 1;
          const alert: Alert = {
            id: `M-${String(n).padStart(3, "0")}`,
            key: `manual|${picked.join(",")}`,
            ruleId: "MANUAL",
            title: draftTitle.trim(),
            severity: draftSeverity,
            confidence: "Low",
            risk: { critical: 90, high: 70, medium: 45, low: 20, info: 5 }[draftSeverity],
            entities: { ips, users, hosts },
            primary: ips[0] ?? users[0] ?? picked[0] ?? "manual",
            firstSeen: chosen[0]?.timestamp ?? "",
            lastSeen: chosen[chosen.length - 1]?.timestamp ?? "",
            eventCount: picked.length,
            evidenceIds: picked,
            success: false,
            source: "multi",
            tactic: "Recon",
            manual: true,
          };
          session.addManual(alert);
          if (draftNote.trim()) session.act(alert.key, { type: "note", note: draftNote.trim() });
          setFormError("");
          setDraftTitle("");
          setDraftNote("");
          session.pushNotice(`Created ${alert.id}.`);
        }}
      >
        <label className="text-sm">
          Manual alert title
          <input
            ref={titleRef}
            className="ml-2 border border-border bg-surface px-2 max-[1024px]:min-h-11 min-[1025px]:min-h-8"
            value={draftTitle}
            onChange={(event) => setDraftTitle(event.target.value)}
            aria-invalid={formError.includes("title") ? true : undefined}
          />
        </label>
        <label className="text-sm">
          Severity
          <select
            className="ml-2 border border-border bg-surface px-2"
            aria-label="Manual severity"
            value={draftSeverity}
            onChange={(event) => setDraftSeverity(event.target.value as Alert["severity"])}
          >
            {["critical", "high", "medium", "low", "info"].map((item) => (
              <option key={item}>{item}</option>
            ))}
          </select>
        </label>
        <label className="text-sm">
          Note
          <input
            className="ml-2 border border-border bg-surface px-2"
            aria-label="Manual note"
            value={draftNote}
            onChange={(event) => setDraftNote(event.target.value)}
          />
        </label>
        <button className="hit px-3 text-sm" type="submit">
          Create alert from selection
        </button>
        {formError && picked.length >= 0 && formError.includes("title") ? (
          <p role="alert">{formError}</p>
        ) : null}
        {formError.includes("Select") ? <p role="alert">{formError}</p> : null}
      </form>
      {search.log && !selected ? (
        <p role="status">
          No log matches {search.log}.{" "}
          <button className="underline" onClick={() => setSearch({ log: undefined })}>
            Dismiss
          </button>
        </p>
      ) : null}
      {selected ? (
        <Drawer title={`Log ${selected.id}`} onClose={() => setSearch({ log: undefined })}>
          <p className="text-sm">{formatStamp(selected.timestamp, session.persisted.clock)}</p>
          <pre
            className={`mono text-xs ${wrap ? "whitespace-pre-wrap break-words" : "overflow-x-auto"}`}
          >
            {selected.raw}
          </pre>
          <dl className="mt-2 text-sm">
            {Object.entries(selected.fields).map(([key, value]) => (
              <div key={key}>
                <dt className="inline font-semibold">{key}: </dt>
                <dd className="inline">{String(value)}</dd>
              </div>
            ))}
          </dl>
          <h3 className="mt-3 text-sm font-semibold">Alerts that reference this line</h3>
          <ul className="text-sm">
            {session.alerts
              .filter((alert) => alert.evidenceIds.includes(selected.id))
              .map((alert) => (
                <li key={alert.id}>
                  <a
                    className="drawer-link hit text-accent underline"
                    href={`/alerts?alert=${alert.id}`}
                  >
                    {alert.id} {alert.title}
                  </a>
                </li>
              ))}
          </ul>
          <div className="mt-2 flex flex-wrap gap-2">
            <button
              className="hit px-2 text-sm"
              onClick={() => void navigator.clipboard?.writeText(selected.raw)}
            >
              Copy raw
            </button>
            <button
              className="hit px-2 text-sm"
              onClick={() =>
                selected.fields.ip && setSearch({ q: `ip:${selected.fields.ip}`, log: undefined })
              }
            >
              Pivot IP
            </button>
            {selected.fields.user ? (
              <button
                className="hit px-2 text-sm"
                onClick={() => setSearch({ q: `user:${selected.fields.user}`, log: undefined })}
              >
                Pivot user
              </button>
            ) : null}
            <button
              className="hit px-2 text-sm"
              onClick={() => {
                if (selected.fields.ip) session.setFlag(`ip|${selected.fields.ip}`, "malicious");
                session.pushNotice("Flagged.");
              }}
            >
              Flag as IOC
            </button>
            <button
              className="hit px-2 text-sm"
              onClick={() => {
                session.pin(selected.id);
              }}
            >
              Pin to timeline
            </button>
            <button
              className="hit px-2 text-sm"
              onClick={() => {
                setPicked([selected.id]);
                setSearch({ log: undefined });
                titleRef.current?.focus();
              }}
            >
              Create alert from this line
            </button>
          </div>
        </Drawer>
      ) : null}
      {dropSearch ? (
        <Confirm
          title="Delete saved search?"
          body="You can undo this for 5 seconds."
          confirmLabel="Delete search"
          onCancel={() => setDropSearch(null)}
          onConfirm={() => {
            session.removeSearch(dropSearch);
            setDropSearch(null);
          }}
        />
      ) : null}
    </div>
  );
}

function FieldList({
  events,
  onAdd,
}: {
  events: NormalizedEvent[];
  onAdd: (clause: string) => void;
}) {
  const fields: Array<[string, (event: NormalizedEvent) => string | undefined]> = [
    ["ip", (event) => event.fields.ip],
    ["user", (event) => event.fields.user],
    [
      "status",
      (event) => (event.fields.status === undefined ? undefined : String(event.fields.status)),
    ],
    ["path", (event) => event.fields.path],
    ["action", (event) => event.fields.action],
  ];
  return (
    <div className="space-y-2 text-sm">
      {fields.map(([name, read]) => {
        const counts = new Map<string, number>();
        for (const event of events) {
          const value = read(event);
          if (!value) continue;
          counts.set(value, (counts.get(value) ?? 0) + 1);
        }
        const top = [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
        if (!top.length) return null;
        return (
          <div key={name}>
            <h3 className="font-semibold">{name}</h3>
            <ul>
              {top.map(([value, count]) => (
                <li key={value} className="flex items-center justify-between gap-2">
                  <button
                    className="hit truncate px-1 text-left"
                    onClick={() => onAdd(`${name}:${value.includes(" ") ? `"${value}"` : value}`)}
                  >
                    {value}
                  </button>
                  <button
                    className="hit px-1"
                    aria-label={`${count} exclude ${name} ${value}`}
                    onClick={() => onAdd(`NOT ${name}:${value}`)}
                  >
                    {count}
                  </button>
                </li>
              ))}
            </ul>
          </div>
        );
      })}
    </div>
  );
}

function SavedSearchRow({
  item,
  onRun,
  onDelete,
}: {
  item: { id: string; name: string; query: string };
  onRun: () => void;
  onDelete: () => void;
}) {
  const session = useSession();
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(item.name);
  const skip = useRef(false);
  useEffect(() => setDraft(item.name), [item.name]);
  const close = () => setEditing(false);
  return (
    <li className="flex items-center gap-1 border border-border px-1">
      {editing ? (
        <input
          id={`rename-${item.id}`}
          className="w-24 border border-border bg-surface px-1"
          value={draft}
          aria-label={`Rename ${item.name}`}
          autoFocus
          onChange={(event) => setDraft(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === "Enter") {
              event.preventDefault();
              const next = draft.trim();
              if (next.length >= 2) session.renameSearch(item.id, next);
              else setDraft(item.name);
              skip.current = true;
              close();
            } else if (event.key === "Escape") {
              event.preventDefault();
              setDraft(item.name);
              skip.current = true;
              close();
            }
          }}
          onBlur={() => {
            if (skip.current) {
              skip.current = false;
              return;
            }
            const next = draft.trim();
            if (next.length >= 2 && next !== item.name) session.renameSearch(item.id, next);
            else setDraft(item.name);
            close();
          }}
        />
      ) : (
        <>
          <button className="hit px-1" onClick={onRun}>
            {item.name}
          </button>
          <button
            className="hit px-1"
            type="button"
            aria-label={`Rename ${item.name}`}
            onClick={() => setEditing(true)}
          >
            Rename
          </button>
        </>
      )}
      <button
        className="hit px-1"
        aria-label={`Delete saved search: ${item.name}`}
        onClick={onDelete}
      >
        Delete
      </button>
    </li>
  );
}

function Highlight({ text, terms, wrap }: { text: string; terms: string[]; wrap: boolean }) {
  const klass = wrap ? "break-words" : "whitespace-nowrap";
  if (!terms.length) return <span className={klass}>{text.slice(0, 180)}</span>;
  const lower = text.toLowerCase();
  const hits = terms
    .map((term) => term.toLowerCase())
    .filter((term) => term && lower.includes(term));
  if (!hits[0]) return <span className={klass}>{text.slice(0, 180)}</span>;
  const index = lower.indexOf(hits[0]);
  return (
    <span className={klass}>
      {text.slice(Math.max(0, index - 40), index)}
      <mark>{text.slice(index, index + hits[0].length)}</mark>
      {text.slice(index + hits[0].length, index + 120)}
    </span>
  );
}

function useCompactTime() {
  const [compact, setCompact] = useState(false);
  useEffect(() => {
    const query = window.matchMedia("(max-width: 640px)");
    const apply = () => setCompact(query.matches);
    apply();
    query.addEventListener("change", apply);
    return () => query.removeEventListener("change", apply);
  }, []);
  return compact;
}

function clockTime(stamp: string): string {
  return /(\d{2}:\d{2}:\d{2})/.exec(stamp)?.[1] ?? stamp;
}

function hourIndex(root: HTMLElement, clientX: number, count: number): number | null {
  if (!count) return null;
  const buttons = [...root.querySelectorAll<HTMLElement>(".hour-bar")];
  if (!buttons.length) return null;
  let index = 0;
  for (let i = 0; i < buttons.length; i += 1) {
    const rect = buttons[i]?.getBoundingClientRect();
    if (rect && clientX >= rect.left) index = i;
  }
  return Math.min(count - 1, index);
}

function bucket(events: NormalizedEvent[], zone: "utc" | "local") {
  const map = new Map<string, number>();
  for (const event of events) {
    const hour = event.timestamp.slice(0, 13);
    map.set(hour, (map.get(hour) ?? 0) + 1);
  }
  return [...map.entries()].sort().map(([hour, count]) => ({
    label: formatStamp(`${hour}:00:00.000Z`, zone),
    count,
    start: `${hour}:00:00.000Z`,
    end: `${hour}:59:59.000Z`,
  }));
}
