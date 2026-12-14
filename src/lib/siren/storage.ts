import type { ClockZone } from "./format.ts";
import type { Alert } from "./types.ts";
import type { TriageRecord } from "./triage.ts";
import { defaultEnabled, defaultTuning } from "./rules.ts";

export const STORAGE_KEY = "sirenlog.v1";
export const THEME_KEY = "sirenlog.theme";

export type ThemeChoice = "light" | "dark" | "system";
export type IocFlag = "malicious" | "suspicious" | "benign" | "internal" | "unknown";

export type SavedSearch = { id: string; name: string; query: string };
export type Pin = { id: string; note: string };

export type Persisted = {
  version: 1;
  theme: ThemeChoice;
  tuning: Record<string, number>;
  enabled: Record<string, boolean>;
  triage: Record<string, TriageRecord>;
  flags: Record<string, IocFlag>;
  allowlist: string[];
  searches: SavedSearch[];
  pins: Pin[];
  manual: Alert[];
  tour: number | null;
  reveal: boolean;
  narratives: Record<string, string>;
  reportTitle: string;
  analyst: string;
  summary: string;
  printMode: "executive" | "full";
  maskExports: boolean;
  clock: ClockZone;
};

export type KeyValueStore = {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
};

export function defaultPersisted(): Persisted {
  return {
    version: 1,
    theme: "system",
    tuning: defaultTuning(),
    enabled: defaultEnabled(),
    triage: {},
    flags: {},
    allowlist: ["10.20.9.9"],
    searches: [],
    pins: [],
    manual: [],
    tour: null,
    reveal: false,
    narratives: {},
    reportTitle: "Sirenlog — Triage Report",
    analyst: "Analyst",
    summary: "",
    printMode: "full",
    maskExports: false,
    clock: "utc",
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function readPersisted(store: KeyValueStore): { state: Persisted; notice?: string } {
  let raw: string | null;
  try {
    raw = store.getItem(STORAGE_KEY);
  } catch {
    return {
      state: defaultPersisted(),
      notice:
        "This browser blocked saved data. Edits stay in this tab only and will not be kept after you leave.",
    };
  }
  if (!raw) return { state: defaultPersisted() };
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!isRecord(parsed) || parsed.version !== 1) {
      return {
        state: defaultPersisted(),
        notice: "Saved data was unreadable and has been reset to the demo case.",
      };
    }
    if (
      /"__proto__"\s*:/.test(raw) ||
      /"constructor"\s*:/.test(raw) ||
      /"prototype"\s*:/.test(raw)
    ) {
      return {
        state: defaultPersisted(),
        notice: "Saved data was unreadable and has been reset to the demo case.",
      };
    }
    const wrong =
      (parsed.tuning !== undefined && !isRecord(parsed.tuning)) ||
      (parsed.enabled !== undefined && !isRecord(parsed.enabled)) ||
      (parsed.triage !== undefined && !isRecord(parsed.triage)) ||
      (parsed.flags !== undefined && !isRecord(parsed.flags)) ||
      (parsed.allowlist !== undefined && !Array.isArray(parsed.allowlist)) ||
      (parsed.searches !== undefined && !Array.isArray(parsed.searches)) ||
      (parsed.pins !== undefined && !Array.isArray(parsed.pins)) ||
      (parsed.manual !== undefined && !Array.isArray(parsed.manual)) ||
      (parsed.narratives !== undefined && !isRecord(parsed.narratives)) ||
      (parsed.theme !== undefined &&
        parsed.theme !== "light" &&
        parsed.theme !== "dark" &&
        parsed.theme !== "system") ||
      (parsed.reportTitle !== undefined && typeof parsed.reportTitle !== "string") ||
      (parsed.analyst !== undefined && typeof parsed.analyst !== "string") ||
      (parsed.summary !== undefined && typeof parsed.summary !== "string");
    if (wrong) {
      return {
        state: defaultPersisted(),
        notice: "Saved data was unreadable and has been reset to the demo case.",
      };
    }
    const base = defaultPersisted();
    const theme =
      parsed.theme === "light" || parsed.theme === "dark" || parsed.theme === "system"
        ? parsed.theme
        : base.theme;
    return {
      state: {
        ...base,
        theme,
        tuning: {
          ...base.tuning,
          ...(isRecord(parsed.tuning) ? (parsed.tuning as Record<string, number>) : {}),
        },
        enabled: {
          ...base.enabled,
          ...(isRecord(parsed.enabled) ? (parsed.enabled as Record<string, boolean>) : {}),
        },
        triage: isRecord(parsed.triage) ? (parsed.triage as Persisted["triage"]) : {},
        flags: isRecord(parsed.flags) ? (parsed.flags as Persisted["flags"]) : {},
        allowlist: Array.isArray(parsed.allowlist)
          ? parsed.allowlist.filter((item): item is string => typeof item === "string")
          : base.allowlist,
        searches: Array.isArray(parsed.searches) ? (parsed.searches as SavedSearch[]) : [],
        pins: Array.isArray(parsed.pins) ? (parsed.pins as Pin[]) : [],
        manual: Array.isArray(parsed.manual) ? (parsed.manual as Alert[]) : [],
        tour:
          typeof parsed.tour === "number" || parsed.tour === null
            ? (parsed.tour as number | null)
            : null,
        reveal: parsed.reveal === true,
        narratives: isRecord(parsed.narratives)
          ? (parsed.narratives as Record<string, string>)
          : {},
        reportTitle: typeof parsed.reportTitle === "string" ? parsed.reportTitle : base.reportTitle,
        analyst: typeof parsed.analyst === "string" ? parsed.analyst : base.analyst,
        summary: typeof parsed.summary === "string" ? parsed.summary : "",
        printMode: parsed.printMode === "executive" ? "executive" : "full",
        maskExports: parsed.maskExports === true,
        clock: parsed.clock === "local" ? "local" : "utc",
      },
    };
  } catch {
    return {
      state: defaultPersisted(),
      notice: "Saved data was unreadable and has been reset to the demo case.",
    };
  }
}

export function writePersisted(
  store: KeyValueStore,
  state: Persisted,
): { ok: boolean; notice?: string } {
  try {
    store.setItem(STORAGE_KEY, JSON.stringify(state));
    store.setItem(THEME_KEY, state.theme);
    return { ok: true };
  } catch {
    return {
      ok: false,
      notice:
        "This browser blocked saved data. Edits stay in this tab only and will not be kept after you leave.",
    };
  }
}
