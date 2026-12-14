import type { AlertStatus, Verdict } from "./types.ts";

export type HistoryEntry = { at: string; action: string };

export type TriageRecord = {
  verdict: Verdict;
  status: AlertStatus;
  note: string;
  confidence?: string;
  playbook: Record<string, boolean>;
  history: HistoryEntry[];
};

export const EMPTY_TRIAGE: TriageRecord = {
  verdict: "unreviewed",
  status: "new",
  note: "",
  playbook: {},
  history: [],
};

export function triageDirty(record: TriageRecord | undefined): boolean {
  if (!record) return false;
  if (record.verdict !== "unreviewed") return true;
  if (record.status !== "new") return true;
  if (record.note.trim()) return true;
  if (Object.values(record.playbook).some(Boolean)) return true;
  if (record.confidence) return true;
  return false;
}

export function noteLength(note: string): number {
  return note.replace(/\s/g, "").length;
}

export type TriageAction =
  | { type: "verdict"; verdict: Verdict }
  | { type: "status"; status: AlertStatus }
  | { type: "note"; note: string }
  | { type: "confidence"; confidence: string }
  | { type: "playbook"; id: string; checked: boolean }
  | { type: "close" }
  | { type: "escalate" }
  | { type: "reopen" };

export function applyTriage(
  record: TriageRecord,
  action: TriageAction,
  at: string,
): { record: TriageRecord; error?: string } {
  const next: TriageRecord = {
    ...record,
    playbook: { ...record.playbook },
    history: [...record.history],
  };
  const log = (text: string) => next.history.push({ at, action: text });
  if (action.type === "verdict") {
    next.verdict = action.verdict;
    log(`Verdict set to ${action.verdict.replaceAll("_", " ")}`);
    return { record: next };
  }
  if (action.type === "note") {
    next.note = action.note;
    return { record: next };
  }
  if (action.type === "confidence") {
    next.confidence = action.confidence;
    log(`Confidence set to ${action.confidence}`);
    return { record: next };
  }
  if (action.type === "playbook") {
    next.playbook[action.id] = action.checked;
    return { record: next };
  }
  if (action.type === "status") {
    if (action.status === "closed") return applyTriage(next, { type: "close" }, at);
    if (action.status === "escalated") return applyTriage(next, { type: "escalate" }, at);
    next.status = action.status;
    log(`Status set to ${action.status.replaceAll("_", " ")}`);
    return { record: next };
  }
  if (action.type === "close") {
    if (next.verdict === "unreviewed") return { record, error: "Choose a verdict before closing." };
    if (noteLength(next.note) < 10)
      return { record, error: "Add a note of at least 10 characters." };
    next.status = "closed";
    log("Closed");
    return { record: next };
  }
  if (action.type === "escalate") {
    if (noteLength(next.note) < 10) return { record, error: "Add a note before escalating." };
    next.verdict = next.verdict === "unreviewed" ? "escalate" : next.verdict;
    next.status = "escalated";
    log("Escalated");
    return { record: next };
  }
  if (next.status !== "closed" && next.status !== "escalated")
    return { record, error: "Only closed or escalated alerts can be reopened." };
  next.status = "in_progress";
  log("Reopened");
  return { record: next };
}
