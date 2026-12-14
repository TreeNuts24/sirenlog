/* eslint-disable react-refresh/only-export-components */
import {
  createContext,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { buildIncidents, detectAlerts, stabilizeIds } from "@/lib/siren/engine";
import { buildSeed } from "@/lib/siren/seed";
import {
  applyTriage,
  EMPTY_TRIAGE,
  type TriageAction,
  type TriageRecord,
} from "@/lib/siren/triage";
import { defaultEnabled, defaultTuning } from "@/lib/siren/rules";
import {
  defaultPersisted,
  readPersisted,
  STORAGE_KEY,
  writePersisted,
  type IocFlag,
  type KeyValueStore,
  type Persisted,
  type SavedSearch,
  type ThemeChoice,
} from "@/lib/siren/storage";
import { AnalyzeCancelled, analyzeText, rejectUpload } from "@/lib/siren/analyze";
import { clearImportedStore, loadImported, saveImported } from "@/lib/siren/idb";
import { agree, formatStamp, plural, type ClockZone } from "@/lib/siren/format";
import type { Alert, Incident, NormalizedEvent, SourceType } from "@/lib/siren/types";

type Notice = { id: number; text: string };

type SessionValue = {
  persisted: Persisted;
  notice: Notice | null;
  dismissNotice: () => void;
  pushNotice: (text: string) => void;
  events: NormalizedEvent[];
  alerts: Alert[];
  incidents: Incident[];
  seedEvents: NormalizedEvent[];
  running: boolean;
  cancelDetect: () => void;
  setTheme: (theme: ThemeChoice) => void;
  setClock: (clock: ClockZone) => void;
  setParam: (key: string, value: number) => void;
  toggleRule: (ruleId: string, on: boolean) => void;
  resetRule: (ruleId: string) => void;
  resetAllRules: () => void;
  triageOf: (key: string) => TriageRecord;
  act: (key: string, action: TriageAction) => string | undefined;
  setFlag: (key: string, flag: IocFlag) => void;
  toggleAllow: (value: string) => void;
  saveSearch: (name: string, query: string) => string | undefined;
  renameSearch: (id: string, name: string) => void;
  removeSearch: (id: string) => void;
  undo: () => void;
  undoLabel: string | null;
  pin: (id: string) => void;
  unpin: (id: string) => void;
  annotatePin: (id: string, note: string) => void;
  setTour: (step: number | null) => void;
  setReveal: (value: boolean) => void;
  setNarrative: (id: string, text: string) => void;
  setReportField: (
    field: "reportTitle" | "analyst" | "summary" | "printMode" | "maskExports",
    value: string | boolean,
  ) => void;
  importProgress: number | null;
  importSummary: string | null;
  runImport: (
    text: string,
    format: SourceType | "auto",
    mode: "replace" | "add",
    bytes?: number,
    options?: { year?: number; zone?: string },
  ) => Promise<void>;
  cancelImport: () => void;
  clearImported: () => void;
  applyTriageFile: (triage: Record<string, TriageRecord> | undefined) => void;
  addManual: (alert: Alert) => void;
  updateManual: (id: string, patch: Partial<Alert>) => void;
  removeManual: (id: string) => void;
  resetDemo: () => void;
  eventById: (id: string) => NormalizedEvent | undefined;
};

const SessionContext = createContext<SessionValue | null>(null);

function browserStore(): KeyValueStore {
  return {
    getItem: (key) => localStorage.getItem(key),
    setItem: (key, value) => localStorage.setItem(key, value),
    removeItem: (key) => localStorage.removeItem(key),
  };
}

function sameTuning(a: Record<string, number>, b: Record<string, number>): boolean {
  const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
  for (const key of keys) if (a[key] !== b[key]) return false;
  return true;
}

export function SessionProvider({ children }: { children: ReactNode }) {
  const seed = useMemo(() => buildSeed(), []);
  const [persisted, setPersisted] = useState<Persisted>(() => defaultPersisted());
  const [hydrated, setHydrated] = useState(false);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [imported, setImported] = useState<NormalizedEvent[]>([]);
  const [importProgress, setImportProgress] = useState<number | null>(null);
  const [importSummary, setImportSummary] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  const [detected, setDetected] = useState<{ alerts: Alert[]; incidents: Incident[] } | null>(null);
  const importAbort = useRef(false);
  const detectAbort = useRef<Worker | null>(null);
  const undoRef = useRef<
    null | { kind: "search"; item: SavedSearch } | { kind: "manual"; item: Alert }
  >(null);
  const [undoLabel, setUndoLabel] = useState<string | null>(null);
  const noticeId = useRef(1);
  const writeReady = useRef(false);

  const pushNotice = (text: string) => {
    noticeId.current += 1;
    setNotice({ id: noticeId.current, text });
  };

  useEffect(() => {
    let store: KeyValueStore;
    try {
      store = browserStore();
      const probe = store.getItem(STORAGE_KEY);
      void probe;
    } catch {
      pushNotice(
        "This browser blocked saved data. Edits stay in this tab only and will not be kept after you leave.",
      );
      setHydrated(true);
      return;
    }
    const read = readPersisted(store);
    setPersisted(read.state);
    if (read.notice) pushNotice(read.notice);
    setHydrated(true);
    void loadImported()
      .then((events) => {
        if (events.length) setImported(events);
      })
      .catch(() => {
        pushNotice("Imported logs could not be restored.");
      });
  }, []);

  useEffect(() => {
    if (!hydrated) return;
    if (!writeReady.current) {
      writeReady.current = true;
      return;
    }
    try {
      const result = writePersisted(browserStore(), persisted);
      if (result.notice) pushNotice(result.notice);
    } catch {
      pushNotice(
        "This browser blocked saved data. Edits stay in this tab only and will not be kept after you leave.",
      );
    }
  }, [persisted, hydrated]);

  useEffect(() => {
    const onStorage = (event: StorageEvent) => {
      if (event.key !== STORAGE_KEY || !event.newValue) return;
      const read = readPersisted({
        getItem: () => event.newValue,
        setItem: () => undefined,
        removeItem: () => undefined,
      });
      writeReady.current = false;
      setPersisted(read.state);
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  useEffect(() => {
    const root = document.documentElement;
    if (persisted.theme === "system") root.removeAttribute("data-theme");
    else root.setAttribute("data-theme", persisted.theme);
  }, [persisted.theme]);

  const optionsKey = JSON.stringify({
    tuning: persisted.tuning,
    enabled: persisted.enabled,
    allowlist: persisted.allowlist,
    imported: imported.length,
  });

  useEffect(() => {
    const tuningSame = sameTuning(persisted.tuning, defaultTuning());
    const enabledSame = Object.entries(defaultEnabled()).every(
      ([key, value]) => persisted.enabled[key] !== false && value,
    );
    const allowSame = persisted.allowlist.length === 1 && persisted.allowlist[0] === "10.20.9.9";
    if (tuningSame && enabledSame && allowSame && imported.length === 0) {
      setDetected(null);
      setRunning(false);
      return;
    }
    const events = [...seed.events, ...imported];
    const options = {
      tuning: persisted.tuning,
      enabled: persisted.enabled,
      allowlist: persisted.allowlist,
    };
    let cancelled = false;
    setRunning(true);
    const finish = (alerts: Alert[], _incidents: Incident[]) => {
      if (cancelled) return;
      const stable = stabilizeIds(alerts, seed.alerts);
      setDetected({ alerts: stable, incidents: buildIncidents(stable) });
      setRunning(false);
    };
    let worker: Worker | null = null;
    try {
      worker = new Worker(new URL("../../lib/siren/detect.worker.ts", import.meta.url), {
        type: "module",
      });
      detectAbort.current = worker;
      worker.onmessage = (event: MessageEvent<{ alerts: Alert[]; incidents: Incident[] }>) =>
        finish(event.data.alerts, event.data.incidents);
      worker.onerror = () => {
        const alerts = detectAlerts(events, options);
        finish(alerts, buildIncidents(alerts));
      };
      worker.postMessage(JSON.parse(JSON.stringify({ events, ...options })) as object);
    } catch {
      const alerts = detectAlerts(events, options);
      finish(alerts, buildIncidents(alerts));
    }
    return () => {
      cancelled = true;
      worker?.terminate();
      if (detectAbort.current === worker) detectAbort.current = null;
    };
  }, [optionsKey, seed, imported, persisted.allowlist, persisted.enabled, persisted.tuning]);

  const baseAlerts = detected?.alerts ?? seed.alerts;
  const alerts = useMemo(
    () => [...baseAlerts, ...persisted.manual],
    [baseAlerts, persisted.manual],
  );
  const incidents = detected?.incidents ?? seed.incidents;
  const events = useMemo(() => [...seed.events, ...imported], [seed, imported]);

  const patch = (next: Partial<Persisted>) => setPersisted((current) => ({ ...current, ...next }));

  const value: SessionValue = {
    persisted,
    notice,
    dismissNotice: () => setNotice(null),
    pushNotice,
    events,
    alerts,
    incidents,
    seedEvents: seed.events,
    running,
    cancelDetect: () => {
      detectAbort.current?.terminate();
      setRunning(false);
    },
    setTheme: (theme) => patch({ theme }),
    setClock: (clock) => patch({ clock }),
    setParam: (key, number) => patch({ tuning: { ...persisted.tuning, [key]: number } }),
    toggleRule: (ruleId, on) => patch({ enabled: { ...persisted.enabled, [ruleId]: on } }),
    resetRule: (ruleId) => {
      const tuning = { ...persisted.tuning };
      for (const [key, number] of Object.entries(defaultTuning())) {
        if (key.startsWith(`${ruleId}.`)) tuning[key] = number;
      }
      patch({ tuning, enabled: { ...persisted.enabled, [ruleId]: true } });
    },
    resetAllRules: () =>
      patch({ tuning: defaultTuning(), enabled: defaultEnabled(), allowlist: ["10.20.9.9"] }),
    triageOf: (key) => persisted.triage[key] ?? EMPTY_TRIAGE,
    act: (key, action) => {
      const current = persisted.triage[key] ?? EMPTY_TRIAGE;
      const result = applyTriage(current, action, new Date().toISOString());
      if (result.error) return result.error;
      patch({ triage: { ...persisted.triage, [key]: result.record } });
      return undefined;
    },
    setFlag: (key, flag) => patch({ flags: { ...persisted.flags, [key]: flag } }),
    toggleAllow: (ip) => {
      const has = persisted.allowlist.includes(ip);
      patch({
        allowlist: has
          ? persisted.allowlist.filter((item) => item !== ip)
          : [...persisted.allowlist, ip],
      });
    },
    saveSearch: (name, query) => {
      const trimmed = name.trim();
      if (trimmed.length < 2) return "Name the search with at least 2 characters.";
      if (!query.trim()) return "Enter a query before saving.";
      const item: SavedSearch = {
        id: `s-${trimmed.toLowerCase().replace(/\s+/g, "-")}-${persisted.searches.length + 1}`,
        name: trimmed,
        query,
      };
      patch({ searches: [...persisted.searches, item] });
      return undefined;
    },
    renameSearch: (id, name) =>
      patch({
        searches: persisted.searches.map((item) => (item.id === id ? { ...item, name } : item)),
      }),
    removeSearch: (id) => {
      const item = persisted.searches.find((search) => search.id === id);
      if (!item) return;
      undoRef.current = { kind: "search", item };
      setUndoLabel(`Removed saved search: ${item.name}`);
      patch({ searches: persisted.searches.filter((search) => search.id !== id) });
      window.setTimeout(() => setUndoLabel(null), 5000);
    },
    undo: () => {
      const item = undoRef.current;
      undoRef.current = null;
      setUndoLabel(null);
      if (!item) return;
      if (item.kind === "search") patch({ searches: [...persisted.searches, item.item] });
      else patch({ manual: [...persisted.manual, item.item] });
    },
    undoLabel,
    pin: (id) => {
      if (persisted.pins.some((pin) => pin.id === id)) return;
      patch({ pins: [...persisted.pins, { id, note: "" }] });
      pushNotice("Pinned.");
    },
    unpin: (id) => patch({ pins: persisted.pins.filter((pin) => pin.id !== id) }),
    annotatePin: (id, note) =>
      patch({ pins: persisted.pins.map((pin) => (pin.id === id ? { ...pin, note } : pin)) }),
    setTour: (tour) => patch({ tour }),
    setReveal: (reveal) => patch({ reveal }),
    setNarrative: (id, text) => patch({ narratives: { ...persisted.narratives, [id]: text } }),
    setReportField: (field, fieldValue) => patch({ [field]: fieldValue } as Partial<Persisted>),
    importProgress,
    importSummary,
    runImport: async (text, format, mode, bytes, options) => {
      if (!text.trim()) {
        pushNotice("Nothing to import.");
        return;
      }
      const rejection = rejectUpload(text, bytes ?? text.length);
      if (rejection) {
        pushNotice(rejection);
        return;
      }
      importAbort.current = false;
      setImportProgress(0);
      try {
        const result = await analyzeText(
          text,
          format,
          { year: options?.year ?? 2026, imported: true, zone: options?.zone ?? "UTC" },
          { tuning: persisted.tuning, enabled: persisted.enabled, allowlist: persisted.allowlist },
          (done, total) => setImportProgress(total ? Math.round((done / total) * 100) : 0),
          () => importAbort.current,
        );
        const tagged = result.events.map((event) => ({ ...event, imported: true }));
        const next = mode === "add" ? [...imported, ...tagged] : tagged;
        setImported(next);
        void saveImported(next).catch(() => {
          pushNotice("Imported logs could not be saved in this browser.");
        });
        const counts = result.formatCounts;
        const stamps = result.events.map((event) => event.timestamp).sort();
        const span =
          stamps.length > 0
            ? `${formatStamp(stamps[0] ?? "")} to ${formatStamp(stamps[stamps.length - 1] ?? "")}`
            : "no time span";
        const reasons = result.unparsed
          .slice(0, 5)
          .map((row) => `line ${row.line}: ${row.reason}`)
          .join("; ");
        const extra = result.lineNotice ? ` ${result.lineNotice}` : "";
        const truncated =
          result.truncated > 0
            ? ` ${agree(result.truncated, "line was longer", "lines were longer")} than 8,192 characters.`
            : "";
        const summary = `${plural(result.events.length, "event")} (${counts.auth} auth, ${counts.web} web, ${counts.firewall} firewall, ${counts.windows} windows). ${span}. ${plural(result.unparsed.length, "unparsed line")}.${reasons ? ` ${reasons}.` : ""} ${plural(result.alerts.length, "alert")}.${truncated}${extra}`;
        setImportSummary(summary);
        pushNotice(summary);
      } catch (error) {
        if (error instanceof AnalyzeCancelled) pushNotice("Import cancelled. Nothing was applied.");
        else pushNotice("Import failed. Nothing was applied.");
      } finally {
        setImportProgress(null);
      }
    },
    cancelImport: () => {
      importAbort.current = true;
    },
    clearImported: () => {
      setImported([]);
      setImportSummary(null);
      void clearImportedStore().catch(() => undefined);
      pushNotice("Imported data cleared");
    },
    applyTriageFile: (triage) => {
      if (!triage) {
        pushNotice("No triage records in that file. Nothing was changed.");
        return;
      }
      patch({ triage });
      pushNotice(`Applied ${plural(Object.keys(triage).length, "triage record")}.`);
    },
    addManual: (alert) => patch({ manual: [...persisted.manual, alert] }),
    updateManual: (id, next) =>
      patch({
        manual: persisted.manual.map((alert) => (alert.id === id ? { ...alert, ...next } : alert)),
      }),
    removeManual: (id) => {
      const item = persisted.manual.find((alert) => alert.id === id);
      if (!item) return;
      undoRef.current = { kind: "manual", item };
      setUndoLabel(`Removed manual alert ${item.id}`);
      patch({ manual: persisted.manual.filter((alert) => alert.id !== id) });
      window.setTimeout(() => setUndoLabel(null), 5000);
    },
    resetDemo: () => {
      writeReady.current = true;
      setPersisted(defaultPersisted());
      setImported([]);
      setImportSummary(null);
      setDetected(null);
      try {
        browserStore().removeItem(STORAGE_KEY);
      } catch {
        pushNotice(
          "Saved data could not be cleared in this browser. The demo was reset for this tab.",
        );
      }
      pushNotice("Demo reset to the Larkspur case.");
    },
    eventById: (id) => events.find((event) => event.id === id),
  };

  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession(): SessionValue {
  const value = useContext(SessionContext);
  if (!value) throw new Error("Session missing");
  return value;
}
