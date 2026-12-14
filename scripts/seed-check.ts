import { readFileSync } from "node:fs";
import { referenceVerdict } from "../src/lib/siren/engine.ts";
import { GEO } from "../src/lib/siren/geo.ts";
import { RULE_BY_ID } from "../src/lib/siren/rules.ts";
import { buildSeed, resetSeedCache } from "../src/lib/siren/seed.ts";

resetSeedCache();
const seed = buildSeed();
const files: Array<[string, string]> = [
  ["data/seed/auth.log", `${seed.authText}\n`],
  ["data/seed/web.log", `${seed.webText}\n`],
  ["data/seed/firewall.log", `${seed.firewallText}\n`],
  ["data/seed/windows.jsonl", `${seed.windowsText}\n`],
  ["data/geo-illustrative.json", `${JSON.stringify(GEO, null, 2)}\n`],
];
let failed = false;
for (const [path, expected] of files) {
  const actual = readFileSync(path, "utf8");
  if (actual !== expected) {
    console.error(`seed drift: ${path}`);
    failed = true;
  }
}
const committed = JSON.parse(readFileSync("data/scenario-truth.json", "utf8")) as {
  alerts: Array<{ key: string; id: string; risk: number }>;
};
const live = seed.alerts.map(
  (alert) =>
    `${alert.id}|${alert.key}|${alert.risk}|${referenceVerdict(alert.ruleId, alert.primary).verdict}|${(RULE_BY_ID.get(alert.ruleId)?.attack ?? []).map((item) => item.id).join(",")}`,
);
const stored = committed.alerts.map((alert) => {
  const match = seed.alerts.find((item) => item.key === alert.key);
  return `${alert.id}|${alert.key}|${alert.risk}|${match ? referenceVerdict(match.ruleId, match.primary).verdict : "?"}|${(RULE_BY_ID.get(match?.ruleId ?? "")?.attack ?? []).map((item) => item.id).join(",")}`;
});
if (live.join("\n") !== stored.join("\n")) {
  console.error("scenario-truth.json does not match the generator");
  failed = true;
}
if (failed) process.exit(1);
console.log("seed check ok");
