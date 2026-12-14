import { mkdirSync, writeFileSync } from "node:fs";
import { referenceVerdict } from "../src/lib/siren/engine.ts";
import { GEO } from "../src/lib/siren/geo.ts";
import { RULE_BY_ID } from "../src/lib/siren/rules.ts";
import { buildSeed, resetSeedCache } from "../src/lib/siren/seed.ts";

resetSeedCache();
const seed = buildSeed();
mkdirSync("data/seed", { recursive: true });
writeFileSync("data/seed/auth.log", `${seed.authText}\n`);
writeFileSync("data/seed/web.log", `${seed.webText}\n`);
writeFileSync("data/seed/firewall.log", `${seed.firewallText}\n`);
writeFileSync("data/seed/windows.jsonl", `${seed.windowsText}\n`);
writeFileSync("data/geo-illustrative.json", `${JSON.stringify(GEO, null, 2)}\n`);

const alerts = seed.alerts.map((alert) => {
  const reference = referenceVerdict(alert.ruleId, alert.primary);
  return {
    id: alert.id,
    key: alert.key,
    ruleId: alert.ruleId,
    primary: alert.primary,
    severity: alert.severity,
    risk: alert.risk,
    eventCount: alert.eventCount,
    attack: (RULE_BY_ID.get(alert.ruleId)?.attack ?? []).map((item) => item.id),
    verdict: reference.verdict,
    status: reference.status,
  };
});

writeFileSync(
  "data/scenario-truth.json",
  `${JSON.stringify({ caseId: "LS-2026-0042", eventCount: seed.events.length, alerts, incidents: seed.incidents.map((item) => ({ id: item.id, severity: item.severity, alertIds: item.alertIds, sources: item.sources })) }, null, 2)}\n`,
);

console.log(
  `events ${seed.events.length} alerts ${seed.alerts.length} incidents ${seed.incidents.length}`,
);
