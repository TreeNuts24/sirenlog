import type { NormalizedEvent } from "./types.ts";
import { classifyIp, ipv4Parts } from "./geo.ts";

export type IocType = "ip" | "user" | "ua" | "path" | "host" | "hash";

export type IocRow = {
  type: IocType;
  value: string;
  count: number;
  firstSeen: string;
  lastSeen: string;
  sources: string[];
  alerts: string[];
};

const HASH = /\bEXAMPLE-[0-9a-f]{16,64}\b/i;

export function extractIocs(events: NormalizedEvent[]): IocRow[] {
  const map = new Map<string, IocRow>();
  const add = (type: IocType, value: string | undefined, event: NormalizedEvent) => {
    if (!value || value === "-" || value === "undefined") return;
    const key = `${type}|${value}`;
    const existing = map.get(key);
    if (!existing) {
      map.set(key, {
        type,
        value,
        count: 1,
        firstSeen: event.timestamp,
        lastSeen: event.timestamp,
        sources: [event.source],
        alerts: [],
      });
      return;
    }
    existing.count += 1;
    if (event.timestamp < existing.firstSeen) existing.firstSeen = event.timestamp;
    if (event.timestamp > existing.lastSeen) existing.lastSeen = event.timestamp;
    if (!existing.sources.includes(event.source)) existing.sources.push(event.source);
  };
  for (const event of events) {
    const seenIp = new Set<string>();
    for (const ip of [event.fields.ip, event.fields.src, event.fields.dst]) {
      if (!ip || !(ipv4Parts(ip.replace(/^\[|\]$/g, "")) || isIpv6(ip.replace(/^\[|\]$/g, ""))))
        continue;
      const normalized = normalizeIp(ip.replace(/^\[|\]$/g, ""));
      if (seenIp.has(normalized)) continue;
      seenIp.add(normalized);
      add("ip", normalized, event);
    }
    if (event.fields.user) add("user", event.fields.user, event);
    if (event.fields.ua && event.fields.ua !== "-") add("ua", event.fields.ua, event);
    if (event.fields.path) add("path", event.fields.path.split("?")[0] ?? event.fields.path, event);
    if (event.host.endsWith(".example") || event.host.includes("larkspur"))
      add("host", event.host, event);
    const hash = HASH.exec(event.raw);
    if (hash) add("hash", hash[0], event);
  }
  return [...map.values()].sort((a, b) => b.count - a.count || a.value.localeCompare(b.value));
}

export function attachAlerts<
  T extends {
    id: string;
    primary: string;
    entities: { ips: string[]; users: string[]; hosts: string[] };
  },
>(rows: IocRow[], alerts: T[]): IocRow[] {
  return rows.map((row) => ({
    ...row,
    alerts: alerts
      .filter(
        (alert) =>
          alert.primary === row.value ||
          alert.entities.ips.includes(row.value) ||
          alert.entities.users.includes(row.value) ||
          alert.entities.hosts.includes(row.value),
      )
      .map((alert) => alert.id),
  }));
}

export function normalizeIp(ip: string): string {
  const parts = ipv4Parts(ip);
  if (parts) return parts.join(".");
  const lower = ip.toLowerCase();
  if (lower.startsWith("::ffff:")) {
    const v4 = ipv4Parts(lower.slice(7));
    if (v4) return v4.join(".");
  }
  return lower;
}

export function isIpv6(value: string): boolean {
  const lower = value.toLowerCase();
  if (lower.startsWith("::ffff:")) return true;
  return value.includes(":") && /^[0-9a-f:]+$/i.test(value);
}

export function defang(value: string): string {
  return value.replace(/\./g, "[.]").replace(/:\/\//g, "[://]");
}

export function refang(value: string): string {
  return value.replace(/\[\.\]/g, ".").replace(/\[:\/\/\]/g, "://");
}

export function classify(value: string, type: IocType): string {
  if (type === "ip") return classifyIp(value);
  if (type === "hash") return "EXAMPLE – not a real hash";
  if (type === "host") return "Fictional host";
  return "Observed";
}
