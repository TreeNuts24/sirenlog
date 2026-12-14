import { defaultEnabled, defaultTuning, RULES } from "./rules.ts";

export type LogQuery = { source: string; q: string; from: string; to: string; log?: string };
export type AlertQuery = {
  q: string;
  severity: string;
  status: string;
  verdict: string;
  tactic: string;
  source: string;
  noted: string;
  view: string;
  alert?: string;
  sort: string;
  dir: string;
};

export const emptyLog = (): LogQuery => ({ source: "all", q: "", from: "", to: "" });
export const emptyAlert = (): AlertQuery => ({
  q: "",
  severity: "",
  status: "",
  verdict: "",
  tactic: "",
  source: "",
  noted: "",
  view: "alerts",
  sort: "risk",
  dir: "desc",
});

export function resetLogGroup(
  query: LogQuery,
  group: "source" | "time" | "query" | "all",
): LogQuery {
  if (group === "all") return { ...emptyLog(), log: query.log };
  if (group === "source") return { ...query, source: "all" };
  if (group === "time") return { ...query, from: "", to: "" };
  return { ...query, q: "" };
}

export function resetAlertGroup(
  query: AlertQuery,
  group: "severity" | "status" | "verdict" | "tactic" | "source" | "search" | "all",
): AlertQuery {
  if (group === "all") return { ...emptyAlert(), alert: query.alert };
  if (group === "search") return { ...query, q: "", noted: "" };
  return { ...query, [group]: "" };
}

export function tunedKeys(tuning: Record<string, number>): string[] {
  const defaults = defaultTuning();
  return Object.keys(defaults).filter((key) => tuning[key] !== defaults[key]);
}

export function tunedSummary(tuning: Record<string, number>): string {
  return tunedKeys(tuning)
    .map((key) => {
      const rule = RULES.find((item) => item.params.some((param) => param.key === key));
      const param = rule?.params.find((item) => item.key === key);
      return `${key.split(".")[0]} ${param?.label ?? key}`;
    })
    .filter((key, index, all) => all.indexOf(key) === index)
    .join(", ");
}

export function ruleIsTuned(tuning: Record<string, number>, ruleId: string): boolean {
  return tunedKeys(tuning).some((key) => key.startsWith(`${ruleId}.`));
}

export function resetRuleTuning(
  tuning: Record<string, number>,
  ruleId: string,
): Record<string, number> {
  const next = { ...tuning };
  const defaults = defaultTuning();
  for (const key of Object.keys(defaults)) {
    if (key.startsWith(`${ruleId}.`)) next[key] = defaults[key] ?? next[key] ?? 0;
  }
  return next;
}

export function resetAllTuning(): {
  tuning: Record<string, number>;
  enabled: Record<string, boolean>;
} {
  return { tuning: defaultTuning(), enabled: defaultEnabled() };
}

export function ruleIds(): string[] {
  return RULES.map((rule) => rule.id);
}
