import { buildIncidents, detectAlerts } from "./engine.ts";
import type { Alert, Incident, NormalizedEvent, RuleToggle, Tuning } from "./types.ts";

type Job = {
  events: NormalizedEvent[];
  tuning?: Tuning;
  enabled?: RuleToggle;
  allowlist?: string[];
};

self.onmessage = (event: MessageEvent<Job>) => {
  const job = event.data;
  const alerts: Alert[] = detectAlerts(job.events, {
    tuning: job.tuning,
    enabled: job.enabled,
    allowlist: job.allowlist,
  });
  const incidents: Incident[] = buildIncidents(alerts);
  self.postMessage({ alerts, incidents });
};
