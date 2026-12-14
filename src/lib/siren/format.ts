export type ClockZone = "utc" | "local";

export function formatStamp(iso: string, zone: ClockZone = "utc"): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso.replace("T", " ").replace(/\.\d+Z$/, "");
  const read = zone === "utc";
  const y = read ? date.getUTCFullYear() : date.getFullYear();
  const m = String((read ? date.getUTCMonth() : date.getMonth()) + 1).padStart(2, "0");
  const d = String(read ? date.getUTCDate() : date.getDate()).padStart(2, "0");
  const hh = String(read ? date.getUTCHours() : date.getHours()).padStart(2, "0");
  const mm = String(read ? date.getUTCMinutes() : date.getMinutes()).padStart(2, "0");
  const ss = String(read ? date.getUTCSeconds() : date.getSeconds()).padStart(2, "0");
  if (zone === "utc") return `${y}-${m}-${d} ${hh}:${mm}:${ss} UTC`;
  const zoneName =
    new Intl.DateTimeFormat("en-US", { timeZoneName: "short" })
      .formatToParts(date)
      .find((part) => part.type === "timeZoneName")?.value ?? "local";
  return `${y}-${m}-${d} ${hh}:${mm}:${ss} ${zoneName}`;
}

export function plural(count: number, word: string): string {
  return `${count} ${word}${count === 1 ? "" : "s"}`;
}

export function agree(count: number, singular: string, pluralText: string): string {
  return `${count} ${count === 1 ? singular : pluralText}`;
}

const VERDICT_LABELS: Record<string, string> = {
  unreviewed: "Unreviewed",
  true_positive: "True positive",
  false_positive: "False positive",
  benign: "Benign",
  escalate: "Escalate",
};

export function verdictLabel(value: string): string {
  return VERDICT_LABELS[value] ?? value.replaceAll("_", " ");
}

export function isRfc1918(ip: string): boolean {
  const parts = ip.split(".").map((part) => Number(part));
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255))
    return false;
  const a = parts[0] ?? -1;
  const b = parts[1] ?? -1;
  if (a === 10) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  return false;
}
