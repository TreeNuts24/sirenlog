import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { useMemo, useState } from "react";
import { ariaSort, sortRows } from "@/lib/siren/sort";
import { Drawer } from "@/components/siren/chrome";
import { useSession } from "@/components/siren/state";
import { classify, defang, extractIocs, attachAlerts } from "@/lib/siren/ioc";
import { formatStamp } from "@/lib/siren/format";
import { iocCsv, tagIocs } from "@/lib/siren/report";
import { applyMaskMap, maskMapForEvents } from "@/lib/siren/mask";
import { iocSearchSchema, readSearch } from "@/lib/siren/search";
import { GEO } from "@/lib/siren/geo";

export const Route = createFileRoute("/iocs")({
  validateSearch: (search) => readSearch(iocSearchSchema, search),
  head: () => ({
    meta: [
      { title: "Indicators · Sirenlog" },
      {
        name: "description",
        content: "Indicators from the fictional Larkspur logs. No network lookups.",
      },
    ],
    links: [{ rel: "canonical", href: "https://sirenlog.zighresume.com/iocs" }],
  }),
  component: IocPage,
});

function IocPage() {
  const search = Route.useSearch();
  const navigate = useNavigate({ from: "/iocs" });
  const session = useSession();
  const [defanged, setDefanged] = useState(false);
  const rows = useMemo(() => {
    return attachAlerts(extractIocs(session.events), session.alerts);
  }, [session.events, session.alerts]);
  const filtered = rows.filter((row) => {
    if (search.type && row.type !== search.type) return false;
    if (search.flagged === "yes" && !session.persisted.flags[`${row.type}|${row.value}`])
      return false;
    if (search.q && !`${row.type} ${row.value}`.toLowerCase().includes(search.q.toLowerCase()))
      return false;
    return true;
  });
  const sorted = sortRows(filtered, search.sort || "count", search.dir || "desc", (row, key) => {
    if (key === "count") return row.count;
    if (key === "value") return row.value;
    if (key === "first") return row.firstSeen;
    return row.type;
  });
  const selected = rows.find((row) => `${row.type}|${row.value}` === search.ioc);
  const setSearch = (next: Record<string, string | undefined>) =>
    void navigate({ search: { ...search, ...next } });
  const download = (kind: "csv" | "json" | "list") => {
    const flagged = rows.filter((row) => session.persisted.flags[`${row.type}|${row.value}`]);
    const tagged = tagIocs(flagged, session.persisted.flags);
    const raw =
      kind === "csv"
        ? iocCsv(flagged, session.persisted.flags)
        : kind === "json"
          ? JSON.stringify(tagged, null, 2)
          : flagged.map((row) => row.value).join("\n");
    const body = session.persisted.maskExports
      ? applyMaskMap(raw, maskMapForEvents(session.events))
      : raw;
    const blob = new Blob([body], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download =
      kind === "csv"
        ? "sirenlog-iocs.csv"
        : kind === "json"
          ? "sirenlog-iocs.json"
          : "sirenlog-iocs.txt";
    anchor.click();
    URL.revokeObjectURL(url);
  };
  return (
    <div>
      <h1 className="text-2xl font-semibold" data-tour="iocs">
        Indicators
      </h1>
      <p className="text-sm text-muted">
        Geolocation is illustrative. Documentation ranges have no real location. Nothing is looked
        up on the network.
      </p>
      <div className="mt-2 flex flex-wrap gap-2">
        <input
          id="search"
          className="w-full min-w-64 border border-border bg-surface px-2 max-[1024px]:min-h-11 min-[1025px]:min-h-8"
          placeholder="Search indicators"
          value={search.q ?? ""}
          onChange={(event) => setSearch({ q: event.target.value || undefined })}
          aria-label="Search indicators"
        />
        <label className="text-sm">
          Type
          <select
            className="ml-2 border border-border bg-surface px-2"
            aria-label="Indicator type"
            value={search.type ?? ""}
            onChange={(event) =>
              setSearch({ type: event.target.value || undefined, page: undefined })
            }
          >
            <option value="">Any</option>
            {["ip", "user", "ua", "path", "host", "hash"].map((item) => (
              <option key={item}>{item}</option>
            ))}
          </select>
        </label>
        <button
          className="hit px-2 text-sm"
          aria-pressed={defanged}
          onClick={() => setDefanged((value) => !value)}
        >
          Defang
        </button>
        <button
          className="hit px-2 text-sm"
          onClick={() => setSearch({ flagged: search.flagged === "yes" ? undefined : "yes" })}
        >
          Flagged only
        </button>
        <button className="hit px-2 text-sm" onClick={() => download("csv")}>
          Export CSV
        </button>
        <button className="hit px-2 text-sm" onClick={() => download("json")}>
          Export JSON
        </button>
        <button className="hit px-2 text-sm" onClick={() => download("list")}>
          Export list
        </button>
      </div>
      <div className="table-scroll mt-3" tabIndex={0} aria-label="Indicator table">
        <table className="w-full table-fixed text-left text-sm">
          <thead>
            <tr>
              {[
                ["type", "Type"],
                ["value", "Value"],
                ["count", "Count"],
                ["first", "First seen"],
              ].map(([key, label]) => (
                <th
                  key={key}
                  aria-sort={ariaSort((search.sort || "count") === key, search.dir || "desc")}
                >
                  <button
                    className="hit px-1"
                    onClick={() =>
                      setSearch({
                        sort: key,
                        dir:
                          (search.sort || "count") === key
                            ? (search.dir || "desc") === "asc"
                              ? "desc"
                              : "asc"
                            : "asc",
                      })
                    }
                  >
                    {label}
                  </button>
                </th>
              ))}
              <th>Class</th>
              <th>Tag</th>
            </tr>
          </thead>
          <tbody>
            {sorted
              .slice(((Number(search.page) || 1) - 1) * 100, (Number(search.page) || 1) * 100)
              .map((row) => {
                const key = `${row.type}|${row.value}`;
                const flag = session.persisted.flags[key] ?? "unknown";
                const shown = defanged ? defang(row.value) : row.value;
                return (
                  <tr key={key} className="border-t border-border">
                    <td>{row.type}</td>
                    <td className="mono">
                      <button className="hit px-1" onClick={() => setSearch({ ioc: key })}>
                        {shown}
                      </button>
                    </td>
                    <td>{row.count}</td>
                    <td className="break-all">
                      {formatStamp(row.firstSeen, session.persisted.clock)}
                    </td>
                    <td>{classify(row.value, row.type)}</td>
                    <td>
                      <label className="hit inline-flex items-center gap-1">
                        <span className="sr-only">Tag {row.value}</span>
                        <select
                          className="border border-border bg-surface"
                          value={flag}
                          onChange={(event) =>
                            session.setFlag(key, event.target.value as typeof flag)
                          }
                        >
                          {["unknown", "malicious", "suspicious", "benign", "internal"].map(
                            (item) => (
                              <option key={item}>{item}</option>
                            ),
                          )}
                        </select>
                      </label>
                      {session.persisted.allowlist.includes(row.value) ? (
                        <span className="ml-1">Allowlisted</span>
                      ) : null}
                    </td>
                  </tr>
                );
              })}
          </tbody>
        </table>
        <p className="mt-2 text-sm">
          Showing {(Number(search.page) || 1) * 100 - 99}-
          {Math.min((Number(search.page) || 1) * 100, sorted.length)} of {sorted.length}
        </p>
        <div className="mt-2 flex gap-2">
          <button
            className="hit px-2"
            disabled={(Number(search.page) || 1) <= 1}
            onClick={() => setSearch({ page: String((Number(search.page) || 1) - 1) })}
          >
            Previous page
          </button>
          <button
            className="hit px-2"
            disabled={(Number(search.page) || 1) * 100 >= sorted.length}
            onClick={() => setSearch({ page: String((Number(search.page) || 1) + 1) })}
          >
            Next page
          </button>
        </div>
      </div>
      {selected ? (
        <Drawer
          title={defanged ? defang(selected.value) : selected.value}
          onClose={() => setSearch({ ioc: undefined })}
        >
          <p className="text-sm">
            {classify(selected.value, selected.type)}. Seen {selected.count} times from{" "}
            {formatStamp(selected.firstSeen, session.persisted.clock)} to{" "}
            {formatStamp(selected.lastSeen, session.persisted.clock)}.
          </p>
          <p className="text-sm">Sources: {selected.sources.join(", ")}</p>
          <RelatedFacts value={selected.value} type={selected.type} />
          <h3 className="mt-2 text-sm font-semibold">Associated alerts</h3>
          <ul className="text-sm">
            {selected.alerts.map((id) => (
              <li key={id}>
                <a className="drawer-link hit text-accent underline" href={`/alerts?alert=${id}`}>
                  {id}
                </a>
              </li>
            ))}
          </ul>
          {GEO[selected.value] ? (
            <p className="text-sm">{GEO[selected.value]?.city}. Illustrative only.</p>
          ) : null}
          <div className="mt-2 flex flex-wrap gap-2">
            <button
              className="hit px-2 text-sm"
              onClick={() => void navigator.clipboard?.writeText(selected.value)}
            >
              Copy raw
            </button>
            <button
              className="hit px-2 text-sm"
              onClick={() => void navigator.clipboard?.writeText(defang(selected.value))}
            >
              Copy defanged
            </button>
            <button
              className="hit px-2 text-sm"
              onClick={() => session.toggleAllow(selected.value)}
            >
              {session.persisted.allowlist.includes(selected.value)
                ? "Remove allowlist"
                : "Allowlist"}
            </button>
            <a
              className="drawer-link hit text-accent underline"
              href={`/logs?q=${encodeURIComponent(`${selected.type}:${selected.value}`)}`}
            >
              Pivot in logs
            </a>
          </div>
        </Drawer>
      ) : null}
    </div>
  );
}

function topValues(values: Array<string | undefined>, limit = 5): string[] {
  const counts = new Map<string, number>();
  for (const value of values) {
    if (!value || value === "-") continue;
    counts.set(value, (counts.get(value) ?? 0) + 1);
  }
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, limit)
    .map(([value, count]) => `${value} (${count})`);
}

function RelatedFacts({ value, type }: { value: string; type: string }) {
  const session = useSession();
  const related = session.events.filter((event) => {
    if (type === "ip")
      return event.fields.ip === value || event.fields.src === value || event.fields.dst === value;
    if (type === "user") return event.fields.user === value;
    if (type === "host") return event.host === value;
    if (type === "path") return event.fields.path === value;
    return false;
  });
  const paths = topValues(related.map((event) => event.fields.path));
  const users = topValues(related.map((event) => event.fields.user));
  return (
    <div className="mt-2 text-sm">
      <h3 className="font-semibold">Top paths</h3>
      <p>{paths.length ? paths.join(", ") : "None"}</p>
      <h3 className="mt-2 font-semibold">Top users</h3>
      <p>{users.length ? users.join(", ") : "None"}</p>
    </div>
  );
}
