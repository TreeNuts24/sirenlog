import { createFileRoute } from "@tanstack/react-router";
import { useMemo, useRef, useState } from "react";
import { SeverityBadge } from "@/components/siren/bits";
import { useSession } from "@/components/siren/state";
import { detectAlerts } from "@/lib/siren/engine";
import { ruleIsTuned, tunedSummary } from "@/lib/siren/filters";
import { RULES, defaultTuning } from "@/lib/siren/rules";

export const Route = createFileRoute("/detections")({
  head: () => ({
    meta: [
      { title: "Detections · Sirenlog" },
      {
        name: "description",
        content: "Tune Sirenlog detection thresholds and see which alerts appear or disappear.",
      },
    ],
    links: [{ rel: "canonical", href: "https://sirenlog.zighresume.com/detections" }],
  }),
  component: DetectionsPage,
});

function DetectionsPage() {
  const session = useSession();
  const defaults = useMemo(() => defaultTuning(), []);
  const baselineAlerts = useMemo(() => detectAlerts(session.seedEvents), [session.seedEvents]);
  const baseline = useMemo(
    () => new Set(baselineAlerts.map((alert) => alert.key)),
    [baselineAlerts],
  );
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const [numError, setNumError] = useState<Record<string, string>>({});
  const draftRef = useRef<Record<string, string>>({});
  const current = new Set(
    session.alerts.filter((alert) => !alert.manual).map((alert) => alert.key),
  );
  const appeared = [...current].filter((key) => !baseline.has(key));
  const gone = [...baseline].filter((key) => !current.has(key));
  return (
    <div>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="text-2xl font-semibold">Detections</h1>
        <button className="hit px-3 text-sm" onClick={session.resetAllRules}>
          Reset all detections
        </button>
      </div>
      <p className="text-sm" aria-live="polite">
        Now fires {current.size} alerts (was {baseline.size}).{" "}
        {session.running ? "Recalculating." : "Ready."}
      </p>
      {session.running ? (
        <button className="hit px-2 text-sm" onClick={session.cancelDetect}>
          Cancel
        </button>
      ) : null}
      {tunedSummary(session.persisted.tuning) ? (
        <p className="text-sm">Tuned: {tunedSummary(session.persisted.tuning)}</p>
      ) : null}
      <div className="mt-2 grid gap-3 text-sm min-[1025px]:grid-cols-2">
        <section>
          <h2 className="font-semibold">Appeared</h2>
          <ul>
            {appeared.map((key) => {
              const alert = session.alerts.find((item) => item.key === key);
              return <li key={key}>{alert ? `${alert.id} ${alert.title}` : key}</li>;
            })}
          </ul>
        </section>
        <section>
          <h2 className="font-semibold">Disappeared</h2>
          <ul>
            {gone.map((key) => {
              const alert = baselineAlerts.find((item) => item.key === key);
              return <li key={key}>{alert ? `${alert.id} ${alert.title}` : key}</li>;
            })}
          </ul>
        </section>
      </div>
      <div className="mt-4 space-y-4">
        {RULES.map((rule) => (
          <section key={rule.id} className="border border-border bg-surface p-3">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="font-semibold">
                {rule.id} {rule.name}
              </h2>
              <SeverityBadge severity={rule.severity} />
              {ruleIsTuned(session.persisted.tuning, rule.id) ? <span>Tuned</span> : null}
              <label className="hit inline-flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={session.persisted.enabled[rule.id] !== false}
                  onChange={(event) => session.toggleRule(rule.id, event.target.checked)}
                />
                Enabled
              </label>
              <button className="hit px-2" onClick={() => session.resetRule(rule.id)}>
                Reset {rule.id}
              </button>
            </div>
            <p className="mt-1">{rule.summary}</p>
            <p>Source: {rule.source}</p>
            <p className="text-muted">{rule.why}</p>
            <p>False positive guidance: {rule.falsePositive}</p>
            <p>
              This rule now fires{" "}
              {session.alerts.filter((alert) => alert.ruleId === rule.id).length}.
            </p>
            {rule.id === "FW-01" ? (
              <p>T1046 is added only when the source is inside RFC1918.</p>
            ) : null}
            <ul className="mt-2 list-disc pl-5">
              {rule.playbook.map((step) => (
                <li key={step}>{step}</li>
              ))}
            </ul>
            {rule.params.map((param) => {
              const value = session.persisted.tuning[param.key] ?? param.default;
              return (
                <label key={param.key} className="mt-2 block">
                  {param.label} ({param.unit}) {value !== defaults[param.key] ? "Tuned" : ""}
                  <input
                    className="mt-1 block w-full"
                    type="range"
                    min={param.min}
                    max={param.max}
                    value={value}
                    aria-label={param.label}
                    onChange={(event) => {
                      delete draftRef.current[param.key];
                      setDrafts((current) => {
                        const copy = { ...current };
                        delete copy[param.key];
                        return copy;
                      });
                      setNumError((current) => {
                        const copy = { ...current };
                        delete copy[param.key];
                        return copy;
                      });
                      session.setParam(param.key, Number(event.target.value));
                    }}
                  />
                  <input
                    className="mt-1 w-24 border border-border bg-bg px-2 max-[1024px]:min-h-11 min-[1025px]:min-h-8"
                    type="text"
                    inputMode="numeric"
                    value={drafts[param.key] ?? String(value)}
                    aria-label={`${param.label} number`}
                    aria-invalid={numError[param.key] ? true : undefined}
                    aria-describedby={numError[param.key] ? `${param.key}-error` : undefined}
                    onChange={(event) => {
                      const raw = event.target.value;
                      draftRef.current[param.key] = raw;
                      setDrafts((current) => ({ ...current, [param.key]: raw }));
                      if (!/^(0|[1-9]\d*)$/.test(raw)) {
                        setNumError((current) => ({
                          ...current,
                          [param.key]: "Enter an integer with no leading zero.",
                        }));
                        return;
                      }
                      const next = Number(raw);
                      if (next < param.min || next > param.max) {
                        setNumError((current) => ({
                          ...current,
                          [param.key]: `Enter a number from ${param.min} to ${param.max}.`,
                        }));
                        return;
                      }
                      setNumError((current) => {
                        const copy = { ...current };
                        delete copy[param.key];
                        return copy;
                      });
                    }}
                    onBlur={() => {
                      const raw = draftRef.current[param.key];
                      if (raw === undefined) return;
                      if (!/^(0|[1-9]\d*)$/.test(raw)) return;
                      const next = Number(raw);
                      if (next < param.min || next > param.max) return;
                      delete draftRef.current[param.key];
                      setDrafts((current) => {
                        const copy = { ...current };
                        delete copy[param.key];
                        return copy;
                      });
                      session.setParam(param.key, next);
                    }}
                    onKeyDown={(event) => {
                      if (event.key === "Enter") event.currentTarget.blur();
                    }}
                  />
                  {numError[param.key] ? (
                    <p id={`${param.key}-error`} role="alert">
                      {numError[param.key]}
                    </p>
                  ) : null}
                </label>
              );
            })}
            <ul className="mt-2">
              {rule.attack.map((attack) => (
                <li key={attack.id}>
                  <a
                    className="hit inline-flex text-accent underline"
                    href={attack.url}
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    {attack.id} {attack.name}
                  </a>
                </li>
              ))}
            </ul>
            {rule.cwe ? (
              <a
                className="hit inline-flex text-accent underline"
                href={rule.cwe.url}
                target="_blank"
                rel="noopener noreferrer"
              >
                {rule.cwe.id}
              </a>
            ) : null}
            {rule.capec ? (
              <a
                className="hit inline-flex text-accent underline"
                href={rule.capec.url}
                target="_blank"
                rel="noopener noreferrer"
              >
                {rule.capec.id}
              </a>
            ) : null}
          </section>
        ))}
        <section className="border border-border bg-surface p-3">
          <h2 className="font-semibold">CORR-01 Correlation</h2>
          <p className="mt-1">
            CORR-01 is not a separate alert. It groups alerts that share an IP or a user inside six
            hours and adds a risk bonus when more than one source is involved.
          </p>
          <p>Source: multi</p>
          <p>False positive guidance: two unrelated people who happen to use the same jump host.</p>
        </section>
      </div>
    </div>
  );
}
