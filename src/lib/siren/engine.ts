import type {
  Alert,
  Incident,
  NormalizedEvent,
  RuleToggle,
  Severity,
  Tactic,
  Tuning,
} from "./types.ts";
import { SEVERITY_RANK } from "./types.ts";
import { RULE_BY_ID, defaultEnabled, defaultTuning, severityBase } from "./rules.ts";
import { GEO, haversineKm, isDocumentation, isLinkLocal, isLoopback, isPrivate } from "./geo.ts";

export type DetectOptions = {
  tuning?: Tuning;
  enabled?: RuleToggle;
  allowlist?: string[];
};

type Draft = Omit<Alert, "id" | "risk"> & { risk?: number };

const SERVICE = /^(svc-|build-agent$)/;

function num(tuning: Tuning, key: string, fallback: number): number {
  const value = tuning[key];
  return typeof value === "number" && Number.isFinite(value) ? value : fallback;
}

function ms(iso: string): number {
  return Date.parse(iso);
}

function byTime(a: NormalizedEvent, b: NormalizedEvent): number {
  return ms(a.timestamp) - ms(b.timestamp) || a.line - b.line;
}

function weight(event: NormalizedEvent): number {
  return event.fields.repeated && event.fields.repeated > 0 ? event.fields.repeated : 1;
}

function slide(
  events: NormalizedEvent[],
  windowMin: number,
  threshold: number,
): NormalizedEvent[] | null {
  const sorted = [...events].sort(byTime);
  let start = 0;
  let running = 0;
  let best: NormalizedEvent[] | null = null;
  for (let end = 0; end < sorted.length; end += 1) {
    running += weight(sorted[end]!);
    while (
      start <= end &&
      ms(sorted[end]!.timestamp) - ms(sorted[start]!.timestamp) > windowMin * 60 * 1000
    ) {
      running -= weight(sorted[start]!);
      start += 1;
    }
    if (running >= threshold) {
      const slice = sorted.slice(start, end + 1);
      if (!best || slice.length > best.length) best = slice;
    }
  }
  return best;
}

function uniq(values: Array<string | undefined>): string[] {
  return [...new Set(values.filter((value): value is string => Boolean(value)))];
}

function draft(partial: {
  ruleId: string;
  title: string;
  severity: Alert["severity"];
  events: NormalizedEvent[];
  ips?: Array<string | undefined>;
  users?: Array<string | undefined>;
  hosts?: Array<string | undefined>;
  primary: string;
  success?: boolean;
  source: Alert["source"];
  tactic: Tactic;
  confidence?: Alert["confidence"];
}): Draft {
  const events = [...partial.events].sort(byTime);
  const rule = RULE_BY_ID.get(partial.ruleId);
  const count = events.reduce((sum, event) => sum + weight(event), 0);
  return {
    key: `${partial.ruleId}|${partial.primary}`,
    ruleId: partial.ruleId,
    title: partial.title,
    severity: partial.severity,
    confidence: partial.confidence ?? (count >= 20 ? "High" : "Medium"),
    entities: {
      ips: uniq([
        ...(partial.ips ?? []),
        ...events.map((event) => event.fields.ip ?? event.fields.src),
      ]),
      users: partial.users ? uniq(partial.users) : uniq(events.map((event) => event.fields.user)),
      hosts: uniq([...(partial.hosts ?? []), ...events.map((event) => event.host)]).filter(
        (host) => host !== "-" && host !== "unknown",
      ),
    },
    primary: partial.primary,
    firstSeen: events[0]?.timestamp ?? "",
    lastSeen: events[events.length - 1]?.timestamp ?? "",
    eventCount: count,
    evidenceIds: events.map((event) => event.id),
    success: Boolean(partial.success),
    source: partial.source,
    tactic: partial.tactic ?? rule?.tactic ?? "Recon",
    imported: events.length > 0 && events.every((event) => event.imported === true),
  };
}

function groupBy(
  events: NormalizedEvent[],
  keyFn: (event: NormalizedEvent) => string | undefined,
): Map<string, NormalizedEvent[]> {
  const map = new Map<string, NormalizedEvent[]>();
  for (const event of events) {
    const key = keyFn(event);
    if (!key) continue;
    const list = map.get(key);
    if (list) list.push(event);
    else map.set(key, [event]);
  }
  return map;
}

function isOffHours(iso: string, startHour: number, endHour: number): boolean {
  const date = new Date(iso);
  const day = date.getUTCDay();
  if (day === 0 || day === 6) return true;
  const minutes = date.getUTCHours() * 60 + date.getUTCMinutes();
  return minutes < startHour * 60 || minutes >= endHour * 60;
}

const SENSITIVE =
  /backup|example-env|example-git|example-secret|admin-panel|example-archive|example-config|wordpress-admin|phpmyadmin-example/i;

function isOutside(ip: string): boolean {
  if (!ip || isPrivate(ip) || isLoopback(ip) || isLinkLocal(ip)) return false;
  if (ip.startsWith("192.0.2.")) return false;
  return true;
}
const TRAVERSAL = /(\.\.\/|\.\.\\|%2e%2e%2f|%2e%2e\/|\.\.%2f|%252e%252e%252f)/i;
const SQLI = /SQLI_PROBE_EXAMPLE|('\s*(or|and)\b)|(\bunion\b.+\bselect\b)|(--\s|\/\*)/i;
const XSS = /XSS_PROBE_EXAMPLE|<script\b|javascript:|onerror\s*=|onload\s*=/i;
const SCANNER_UA = /nikto|sqlmap|nmap|masscan|dirbuster|gobuster|wpscan|nuclei/i;
const LOGIN_PATH = /\/api\/login|\/login|\/signin|\/wp-login/i;
const COMMON_PORTS = new Set([20, 21, 22, 25, 53, 80, 123, 443]);

export function detectAlerts(events: NormalizedEvent[], options: DetectOptions = {}): Alert[] {
  const tuning = { ...defaultTuning(), ...options.tuning };
  const enabled = { ...defaultEnabled(), ...options.enabled };
  const allow = new Set(options.allowlist ?? ["10.20.9.9"]);
  const auth = events.filter((event) => event.source === "auth").sort(byTime);
  const web = events.filter((event) => event.source === "web").sort(byTime);
  const fw = events.filter((event) => event.source === "firewall").sort(byTime);
  const win = events.filter((event) => event.source === "windows").sort(byTime);
  const drafts: Draft[] = [];

  if (enabled["AUTH-01"]) {
    const count = num(tuning, "AUTH-01.count", 10);
    const windowMin = num(tuning, "AUTH-01.window", 10);
    for (const [ip, rows] of groupBy(
      auth.filter((event) => event.fields.kind === "failed"),
      (event) => event.fields.ip,
    )) {
      const hit = slide(rows, windowMin, count);
      if (!hit) continue;
      drafts.push(
        draft({
          ruleId: "AUTH-01",
          title: `SSH brute force from ${ip}`,
          severity: "high",
          events: hit,
          primary: ip,
          ips: [ip],
          users: [],
          source: "auth",
          tactic: "Credential access",
        }),
      );
    }
  }

  if (enabled["AUTH-02"]) {
    const usersNeeded = num(tuning, "AUTH-02.users", 8);
    const each = num(tuning, "AUTH-02.each", 3);
    const windowMin = num(tuning, "AUTH-02.window", 15);
    for (const [ip, rows] of groupBy(
      auth.filter((event) => event.fields.kind === "failed" && event.fields.user),
      (event) => event.fields.ip,
    )) {
      const sorted = [...rows].sort(byTime);
      const clusters: NormalizedEvent[][] = [];
      for (const event of sorted) {
        const last = clusters[clusters.length - 1];
        const prev = last?.[last.length - 1];
        if (!last || !prev || ms(event.timestamp) - ms(prev.timestamp) > windowMin * 60 * 1000)
          clusters.push([event]);
        else last.push(event);
      }
      for (const cluster of clusters) {
        const perUser = new Map<string, number>();
        for (const event of cluster) {
          const user = event.fields.user ?? "";
          perUser.set(user, (perUser.get(user) ?? 0) + weight(event));
        }
        const maxAttempts = Math.max(...perUser.values());
        if (perUser.size >= usersNeeded && maxAttempts <= each) {
          drafts.push(
            draft({
              ruleId: "AUTH-02",
              title: `Password spray from ${ip}`,
              severity: "high",
              events: cluster,
              primary: ip,
              ips: [ip],
              users: [],
              source: "auth",
              tactic: "Credential access",
            }),
          );
        }
      }
    }
  }

  if (enabled["AUTH-03"]) {
    const count = num(tuning, "AUTH-03.count", 5);
    const windowMin = num(tuning, "AUTH-03.window", 10);
    for (const [ip, rows] of groupBy(
      auth.filter((event) => event.fields.invalidUser),
      (event) => event.fields.ip,
    )) {
      const sorted = [...rows].sort(byTime);
      let found: NormalizedEvent[] | null = null;
      for (let i = 0; i < sorted.length; i += 1) {
        const bucket: NormalizedEvent[] = [];
        const names = new Set<string>();
        for (let j = i; j < sorted.length; j += 1) {
          if (ms(sorted[j]!.timestamp) - ms(sorted[i]!.timestamp) > windowMin * 60 * 1000) break;
          bucket.push(sorted[j]!);
          if (sorted[j]!.fields.user) names.add(sorted[j]!.fields.user!);
        }
        if (names.size >= count) found = bucket;
      }
      if (found)
        drafts.push(
          draft({
            ruleId: "AUTH-03",
            title: `Username enumeration from ${ip}`,
            severity: "medium",
            events: found,
            primary: ip,
            ips: [ip],
            users: [],
            source: "auth",
            tactic: "Recon",
            confidence: "Medium",
          }),
        );
    }
  }

  if (enabled["AUTH-04"]) {
    const failuresNeeded = num(tuning, "AUTH-04.failures", 5);
    const windowMin = num(tuning, "AUTH-04.window", 30);
    for (const [ip, rows] of groupBy(auth, (event) => event.fields.ip)) {
      const sorted = [...rows].sort(byTime);
      const successes = sorted.filter((event) => event.fields.kind === "accepted");
      for (const success of successes) {
        const prior = sorted.filter(
          (event) =>
            event.fields.kind === "failed" &&
            ms(success.timestamp) - ms(event.timestamp) <= windowMin * 60 * 1000 &&
            ms(success.timestamp) >= ms(event.timestamp),
        );
        const total = prior.reduce((sum, event) => sum + weight(event), 0);
        if (total >= failuresNeeded) {
          drafts.push(
            draft({
              ruleId: "AUTH-04",
              title: `Accepted login from ${ip} after ${total} failures`,
              severity: "critical",
              events: [...prior, success],
              primary: ip,
              ips: [ip],
              users: [success.fields.user],
              success: true,
              source: "auth",
              tactic: "Credential access",
              confidence: "High",
            }),
          );
          break;
        }
      }
    }
  }

  if (enabled["AUTH-05"]) {
    const start = num(tuning, "AUTH-05.start", 7);
    const end = num(tuning, "AUTH-05.end", 19);
    const accepts = auth.filter(
      (event) =>
        event.fields.kind === "accepted" && event.fields.user && !SERVICE.test(event.fields.user),
    );
    const seen = new Set<string>();
    for (const event of accepts) {
      const pair = `${event.fields.user}|${event.fields.ip}`;
      const first = !seen.has(pair);
      seen.add(pair);
      if (!isOffHours(event.timestamp, start, end)) continue;
      drafts.push(
        draft({
          ruleId: "AUTH-05",
          title: `Off-hours login for ${event.fields.user}`,
          severity: first ? "medium" : "low",
          events: [event],
          primary: event.fields.user ?? event.id,
          users: [event.fields.user],
          ips: [event.fields.ip],
          success: true,
          source: "auth",
          tactic: "Credential access",
          confidence: first ? "Medium" : "Low",
        }),
      );
    }
  }

  if (enabled["AUTH-06"]) {
    const speedLimit = num(tuning, "AUTH-06.speed", 900);
    const minKm = num(tuning, "AUTH-06.distance", 500);
    for (const [user, rows] of groupBy(
      auth.filter((event) => event.fields.kind === "accepted"),
      (event) => event.fields.user,
    )) {
      const sorted = [...rows].sort(byTime);
      for (let i = 1; i < sorted.length; i += 1) {
        const prev = sorted[i - 1]!;
        const next = sorted[i]!;
        const from = prev.fields.ip ? GEO[prev.fields.ip] : undefined;
        const to = next.fields.ip ? GEO[next.fields.ip] : undefined;
        if (!from || !to) continue;
        const km = haversineKm(from, to);
        const hours = Math.max(1 / 3600, (ms(next.timestamp) - ms(prev.timestamp)) / 3_600_000);
        const speed = km / hours;
        if (km >= minKm && speed > speedLimit) {
          drafts.push(
            draft({
              ruleId: "AUTH-06",
              title: `Impossible travel for ${user}`,
              severity: "high",
              events: [prev, next],
              primary: user,
              users: [user],
              ips: [prev.fields.ip, next.fields.ip],
              success: true,
              source: "auth",
              tactic: "Credential access",
              confidence: "High",
            }),
          );
          break;
        }
      }
    }
  }

  const alertedIps = new Set(
    drafts
      .filter((item) => item.ruleId.startsWith("AUTH-0") && item.ruleId !== "AUTH-05")
      .flatMap((item) => item.entities.ips),
  );

  if (enabled["AUTH-07"]) {
    const lookback = num(tuning, "AUTH-07.lookback", 60);
    const creates = auth.filter(
      (event) =>
        event.fields.kind === "useradd" ||
        event.fields.kind === "usermod" ||
        event.fields.kind === "sudo",
    );
    for (const [user, logins] of groupBy(
      auth.filter((event) => event.fields.kind === "accepted"),
      (event) => event.fields.user,
    )) {
      const suspicious = logins.filter(
        (event) => event.fields.ip && alertedIps.has(event.fields.ip),
      );
      if (!suspicious.length) continue;
      const follow = creates.filter((event) => {
        if (event.fields.kind === "sudo") return event.fields.user === user;
        return suspicious.some(
          (login) =>
            ms(event.timestamp) >= ms(login.timestamp) &&
            ms(event.timestamp) - ms(login.timestamp) <= lookback * 60 * 1000 &&
            event.host === login.host,
        );
      });
      if (!follow.length) continue;
      drafts.push(
        draft({
          ruleId: "AUTH-07",
          title: `Privileged changes after ${user} signed in`,
          severity: "high",
          events: [...suspicious.slice(-1), ...follow],
          primary: user,
          users: [user, ...follow.map((event) => event.fields.user)],
          source: "auth",
          tactic: "Persistence",
          confidence: "High",
          success: true,
        }),
      );
    }
  }

  const probeHit = (event: NormalizedEvent, pattern: RegExp) =>
    pattern.test(`${event.fields.path ?? ""} ${event.fields.rawPath ?? ""}`);

  if (enabled["WEB-01"]) {
    const min = num(tuning, "WEB-01.min", 1);
    for (const [ip, rows] of groupBy(
      web.filter((event) => probeHit(event, TRAVERSAL)),
      (event) => event.fields.ip,
    )) {
      if (rows.reduce((sum, event) => sum + weight(event), 0) < min) continue;
      const elevated = rows.some(
        (event) => event.fields.status === 200 && (event.fields.bytes ?? 0) > 5000,
      );
      drafts.push(
        draft({
          ruleId: "WEB-01",
          title: `Path traversal probes from ${ip}`,
          severity: elevated ? "high" : "medium",
          events: rows,
          primary: ip,
          ips: [ip],
          source: "web",
          tactic: "Initial access",
        }),
      );
    }
  }
  if (enabled["WEB-02"]) {
    const min = num(tuning, "WEB-02.min", 1);
    for (const [ip, rows] of groupBy(
      web.filter((event) => probeHit(event, SQLI)),
      (event) => event.fields.ip,
    )) {
      if (rows.length < min) continue;
      const elevated = rows.some(
        (event) =>
          event.fields.status === 500 ||
          (event.fields.status === 200 && (event.fields.bytes ?? 0) > 20000),
      );
      drafts.push(
        draft({
          ruleId: "WEB-02",
          title: `SQL probe from ${ip}`,
          severity: elevated ? "high" : "medium",
          events: rows,
          primary: ip,
          ips: [ip],
          source: "web",
          tactic: "Initial access",
        }),
      );
    }
  }
  if (enabled["WEB-03"]) {
    const min = num(tuning, "WEB-03.min", 1);
    for (const [ip, rows] of groupBy(
      web.filter((event) => probeHit(event, XSS)),
      (event) => event.fields.ip,
    )) {
      if (rows.length < min) continue;
      const elevated = rows.some((event) => event.fields.status === 200);
      drafts.push(
        draft({
          ruleId: "WEB-03",
          title: `Script probe from ${ip}`,
          severity: elevated ? "medium" : "low",
          events: rows,
          primary: ip,
          ips: [ip],
          source: "web",
          tactic: "Initial access",
          confidence: "Medium",
        }),
      );
    }
  }
  if (enabled["WEB-04"]) {
    const needed = num(tuning, "WEB-04.requests", 100);
    const rate = num(tuning, "WEB-04.rate", 50);
    const windowMin = num(tuning, "WEB-04.window", 10);
    for (const [ip, rows] of groupBy(web, (event) => event.fields.ip)) {
      const scanner = rows.some((event) => SCANNER_UA.test(event.fields.ua ?? ""));
      const hit = slide(rows, windowMin, needed);
      if (scanner && rows.length >= 20) {
        drafts.push(
          draft({
            ruleId: "WEB-04",
            title: `Scanner activity from ${ip}`,
            severity: "medium",
            events: rows,
            primary: ip,
            ips: [ip],
            source: "web",
            tactic: "Recon",
          }),
        );
        continue;
      }
      if (!hit) continue;
      const misses = hit.filter((event) => event.fields.status === 404).length;
      if ((misses / hit.length) * 100 >= rate) {
        drafts.push(
          draft({
            ruleId: "WEB-04",
            title: `404 burst from ${ip}`,
            severity: "medium",
            events: hit,
            primary: ip,
            ips: [ip],
            source: "web",
            tactic: "Recon",
          }),
        );
      }
    }
  }
  if (enabled["WEB-05"]) {
    const needed = num(tuning, "WEB-05.count", 10);
    const windowMin = num(tuning, "WEB-05.window", 10);
    for (const [ip, rows] of groupBy(
      web.filter((event) => SENSITIVE.test(event.fields.path ?? "")),
      (event) => event.fields.ip,
    )) {
      const sorted = [...rows].sort(byTime);
      let found: NormalizedEvent[] | null = null;
      for (let i = 0; i < sorted.length; i += 1) {
        const bucket: NormalizedEvent[] = [];
        const paths = new Set<string>();
        for (let j = i; j < sorted.length; j += 1) {
          if (ms(sorted[j]!.timestamp) - ms(sorted[i]!.timestamp) > windowMin * 60 * 1000) break;
          bucket.push(sorted[j]!);
          paths.add((sorted[j]!.fields.path ?? "").split("?")[0] ?? "");
        }
        if (paths.size >= needed) found = bucket;
      }
      if (found)
        drafts.push(
          draft({
            ruleId: "WEB-05",
            title: `Sensitive-path probe from ${ip}`,
            severity: "medium",
            events: found,
            primary: ip,
            ips: [ip],
            source: "web",
            tactic: "Recon",
          }),
        );
    }
  }
  if (enabled["WEB-06"]) {
    const postsNeeded = num(tuning, "WEB-06.posts", 20);
    const usersNeeded = num(tuning, "WEB-06.users", 8);
    const windowMin = num(tuning, "WEB-06.window", 10);
    const logins = web.filter(
      (event) => event.fields.method === "POST" && LOGIN_PATH.test(event.fields.path ?? ""),
    );
    for (const [ip, rows] of groupBy(logins, (event) => event.fields.ip)) {
      const failed = rows.filter(
        (event) => event.fields.status === 401 || event.fields.status === 403,
      );
      const burst = slide(failed, windowMin, postsNeeded);
      const users = uniq(rows.map((event) => event.fields.user));
      if (!burst && users.length < usersNeeded) continue;
      const successEvents = rows.filter((event) => event.fields.status === 200);
      const success = successEvents.length > 0;
      drafts.push(
        draft({
          ruleId: "WEB-06",
          title: `HTTP login attack from ${ip}`,
          severity: "high",
          events: success ? [...(burst ?? rows), ...successEvents] : (burst ?? rows),
          primary: ip,
          ips: [ip],
          users: successEvents.map((event) => event.fields.user),
          success,
          source: "web",
          tactic: "Credential access",
          confidence: "High",
        }),
      );
    }
  }

  if (enabled["FW-01"]) {
    const portsNeeded = num(tuning, "FW-01.ports", 15);
    const windowMin = num(tuning, "FW-01.window", 5);
    for (const [ip, rows] of groupBy(fw, (event) => event.fields.src)) {
      const sorted = [...rows].sort(byTime);
      let found: NormalizedEvent[] | null = null;
      for (let i = 0; i < sorted.length; i += 1) {
        const bucket: NormalizedEvent[] = [];
        const ports = new Set<number>();
        for (let j = i; j < sorted.length; j += 1) {
          if (ms(sorted[j]!.timestamp) - ms(sorted[i]!.timestamp) > windowMin * 60 * 1000) break;
          bucket.push(sorted[j]!);
          if (sorted[j]!.fields.dport) ports.add(sorted[j]!.fields.dport!);
        }
        const blocked = bucket.filter(
          (event) => event.fields.action === "BLOCK" || event.fields.action === "DENY",
        ).length;
        if (ports.size >= portsNeeded && blocked >= bucket.length * 0.5) found = bucket;
      }
      if (found) {
        const internal = isPrivate(ip);
        drafts.push(
          draft({
            ruleId: "FW-01",
            title: internal ? `Internal port sweep from ${ip}` : `Port scan from ${ip}`,
            severity: "medium",
            events: found,
            primary: ip,
            ips: [ip],
            source: "firewall",
            tactic: "Recon",
          }),
        );
      }
    }
  }
  if (enabled["FW-02"]) {
    const hostsNeeded = num(tuning, "FW-02.hosts", 10);
    const windowMin = num(tuning, "FW-02.window", 5);
    for (const [ip, rows] of groupBy(fw, (event) => event.fields.src)) {
      const byPort = groupBy(rows, (event) =>
        event.fields.dport ? String(event.fields.dport) : undefined,
      );
      for (const [, portRows] of byPort) {
        const sorted = [...portRows].sort(byTime);
        let found: NormalizedEvent[] | null = null;
        for (let i = 0; i < sorted.length; i += 1) {
          const bucket: NormalizedEvent[] = [];
          const hosts = new Set<string>();
          for (let j = i; j < sorted.length; j += 1) {
            if (ms(sorted[j]!.timestamp) - ms(sorted[i]!.timestamp) > windowMin * 60 * 1000) break;
            bucket.push(sorted[j]!);
            if (sorted[j]!.fields.dst) hosts.add(sorted[j]!.fields.dst!);
          }
          if (hosts.size >= hostsNeeded) found = bucket;
        }
        if (found)
          drafts.push(
            draft({
              ruleId: "FW-02",
              title: `Host sweep from ${ip}`,
              severity: "medium",
              events: found,
              primary: ip,
              ips: [ip],
              source: "firewall",
              tactic: "Recon",
            }),
          );
      }
    }
  }
  if (enabled["FW-03"]) {
    const blocksNeeded = num(tuning, "FW-03.blocks", 20);
    const windowMin = num(tuning, "FW-03.window", 30);
    for (const [pair, rows] of groupBy(fw, (event) =>
      event.fields.src && event.fields.dst ? `${event.fields.src}|${event.fields.dst}` : undefined,
    )) {
      const sorted = [...rows].sort(byTime);
      const allows = sorted.filter((event) => event.fields.action === "ALLOW");
      for (const allowEvent of allows) {
        const blocks = sorted.filter(
          (event) =>
            (event.fields.action === "BLOCK" || event.fields.action === "DENY") &&
            ms(allowEvent.timestamp) >= ms(event.timestamp) &&
            ms(allowEvent.timestamp) - ms(event.timestamp) <= windowMin * 60 * 1000,
        );
        if (blocks.length >= blocksNeeded) {
          const ip = pair.split("|")[0] ?? pair;
          drafts.push(
            draft({
              ruleId: "FW-03",
              title: `Allow after blocks from ${ip}`,
              severity: "high",
              events: [...blocks, allowEvent],
              primary: ip,
              ips: [ip],
              success: true,
              source: "firewall",
              tactic: "Initial access",
              confidence: "High",
            }),
          );
          break;
        }
      }
    }
  }
  if (enabled["FW-04"]) {
    const bytesNeeded = num(tuning, "FW-04.bytes", 100) * 1_000_000;
    const windowMin = num(tuning, "FW-04.window", 30);
    const outbound = fw.filter(
      (event) =>
        event.fields.action === "ALLOW" &&
        event.fields.dst &&
        !isPrivate(event.fields.dst) &&
        !isDocumentation(event.fields.src ?? "") &&
        event.fields.dport &&
        !COMMON_PORTS.has(event.fields.dport),
    );
    for (const [dst, rows] of groupBy(outbound, (event) => event.fields.dst)) {
      const sorted = [...rows].sort(byTime);
      const large = sorted.filter((event) => (event.fields.bytesOut ?? 0) >= 1_000_000);
      let found: NormalizedEvent[] | null = null;
      for (let i = 0; i < large.length; i += 1) {
        const bucket: NormalizedEvent[] = [];
        let bytes = 0;
        for (let j = i; j < large.length; j += 1) {
          if (ms(large[j]!.timestamp) - ms(large[i]!.timestamp) > windowMin * 60 * 1000) break;
          bucket.push(large[j]!);
          bytes += large[j]!.fields.bytesOut ?? 0;
        }
        if (bytes >= bytesNeeded) found = bucket;
      }
      if (found)
        drafts.push(
          draft({
            ruleId: "FW-04",
            title: `Large outbound transfer to ${dst}`,
            severity: "high",
            events: found,
            primary: dst,
            ips: [dst, ...found.map((event) => event.fields.src)],
            source: "firewall",
            tactic: "Exfiltration",
            confidence: "High",
          }),
        );
    }
  }
  if (enabled["FW-05"]) {
    const needed = num(tuning, "FW-05.count", 20);
    const cvLimit = num(tuning, "FW-05.cv", 20) / 100;
    const outbound = fw.filter(
      (event) =>
        event.fields.action === "ALLOW" &&
        event.fields.dst &&
        isOutside(event.fields.dst) &&
        (event.fields.bytesOut ?? 0) < 1_000_000,
    );
    for (const [dst, rows] of groupBy(outbound, (event) => event.fields.dst)) {
      const sorted = [...rows].sort(byTime);
      if (sorted.length < needed) continue;
      const intervals: number[] = [];
      for (let i = 1; i < sorted.length; i += 1)
        intervals.push((ms(sorted[i]!.timestamp) - ms(sorted[i - 1]!.timestamp)) / 1000);
      const mean = intervals.reduce((sum, value) => sum + value, 0) / intervals.length;
      if (mean <= 0) continue;
      const variance =
        intervals.reduce((sum, value) => sum + (value - mean) ** 2, 0) / intervals.length;
      const cv = Math.sqrt(variance) / mean;
      if (cv <= cvLimit) {
        drafts.push(
          draft({
            ruleId: "FW-05",
            title: `Periodic beacon to ${dst}`,
            severity: "medium",
            events: sorted,
            primary: dst,
            ips: [dst],
            source: "firewall",
            tactic: "Exfiltration",
          }),
        );
      }
    }
  }

  if (enabled["WIN-01"]) {
    const count = num(tuning, "WIN-01.count", 10);
    const windowMin = num(tuning, "WIN-01.window", 10);
    const fails = win.filter((event) => event.fields.eventId === 4625);
    const groups = new Map<string, NormalizedEvent[]>();
    for (const event of fails) {
      for (const key of [event.fields.ip, event.fields.user].filter((value): value is string =>
        Boolean(value),
      )) {
        const list = groups.get(key);
        if (list) list.push(event);
        else groups.set(key, [event]);
      }
    }
    const emitted = new Set<string>();
    for (const [key, rows] of groups) {
      const hit = slide(rows, windowMin, count);
      if (!hit) continue;
      const ip = hit.find((event) => event.fields.ip)?.fields.ip ?? key;
      if (emitted.has(ip)) continue;
      emitted.add(ip);
      drafts.push(
        draft({
          ruleId: "WIN-01",
          title: `Windows failed-logon burst from ${ip}`,
          severity: "medium",
          events: hit,
          primary: ip,
          ips: [ip],
          users: [],
          source: "windows",
          tactic: "Credential access",
        }),
      );
    }
  }
  if (enabled["WIN-02"]) {
    const failuresNeeded = num(tuning, "WIN-02.failures", 3);
    const windowMin = num(tuning, "WIN-02.window", 30);
    const logons = win.filter(
      (event) =>
        event.fields.eventId === 4624 &&
        event.fields.logonType === 10 &&
        event.fields.ip &&
        !isPrivate(event.fields.ip),
    );
    for (const success of logons) {
      const prior = win.filter(
        (event) =>
          event.fields.eventId === 4625 &&
          event.fields.ip === success.fields.ip &&
          ms(success.timestamp) >= ms(event.timestamp) &&
          ms(success.timestamp) - ms(event.timestamp) <= windowMin * 60 * 1000,
      );
      if (prior.length >= failuresNeeded) {
        drafts.push(
          draft({
            ruleId: "WIN-02",
            title: `External RDP logon from ${success.fields.ip}`,
            severity: "critical",
            events: [...prior, success],
            primary: success.fields.ip ?? success.id,
            ips: [success.fields.ip],
            users: [success.fields.user],
            success: true,
            source: "windows",
            tactic: "Credential access",
            confidence: "High",
          }),
        );
      }
    }
  }
  if (enabled["WIN-03"]) {
    const windowMin = num(tuning, "WIN-03.window", 60);
    const creates = win.filter((event) => event.fields.eventId === 4720);
    for (const created of creates) {
      const adds = win.filter(
        (event) =>
          event.fields.eventId === 4732 &&
          event.fields.user === created.fields.user &&
          ms(event.timestamp) >= ms(created.timestamp) &&
          ms(event.timestamp) - ms(created.timestamp) <= windowMin * 60 * 1000,
      );
      if (!adds.length) continue;
      drafts.push(
        draft({
          ruleId: "WIN-03",
          title: `New privileged account ${created.fields.user}`,
          severity: "high",
          events: [created, ...adds],
          primary: created.fields.user ?? created.id,
          users: [created.fields.user, created.fields.subject],
          source: "windows",
          tactic: "Persistence",
          confidence: "High",
          success: true,
        }),
      );
    }
  }
  if (enabled["WIN-04"]) {
    const clears = win.filter((event) => event.fields.eventId === 1102);
    if (clears.length >= num(tuning, "WIN-04.min", 1)) {
      drafts.push(
        draft({
          ruleId: "WIN-04",
          title: "Windows security log cleared",
          severity: "critical",
          events: clears,
          primary: clears[0]?.host ?? "dc",
          users: clears.map((event) => event.fields.subject ?? event.fields.user),
          source: "windows",
          tactic: "Defense evasion",
          confidence: "High",
        }),
      );
    }
  }
  if (enabled["WIN-05"]) {
    const locks = win.filter((event) => event.fields.eventId === 4740);
    if (locks.length >= num(tuning, "WIN-05.min", 1)) {
      for (const [user, rows] of groupBy(locks, (event) => event.fields.user ?? event.id)) {
        drafts.push(
          draft({
            ruleId: "WIN-05",
            title: `Account lockout for ${user}`,
            severity: "low",
            events: rows,
            primary: user,
            users: [user],
            source: "windows",
            tactic: "Credential access",
            confidence: "Low",
          }),
        );
      }
    }
  }

  const dedup = new Map<string, Draft>();
  for (const item of drafts) {
    const existing = dedup.get(item.key);
    if (!existing || item.eventCount > existing.eventCount) dedup.set(item.key, item);
  }
  const list = [...dedup.values()].sort(
    (a, b) =>
      a.firstSeen.localeCompare(b.firstSeen) ||
      a.ruleId.localeCompare(b.ruleId) ||
      a.primary.localeCompare(b.primary),
  );
  const scored = list.map((item) => ({ ...item, risk: 0 }));
  for (const item of scored) {
    const sources = new Set<string>([item.source]);
    for (const other of scored) {
      if (other === item) continue;
      if (shares(item, other)) sources.add(other.source);
    }
    let risk = severityBase(item.severity) + Math.min(2, sources.size - 1) * 5;
    if (item.success) risk += 5;
    if (item.entities.ips.some((ip) => allow.has(ip))) risk -= 10;
    item.risk = Math.max(0, Math.min(100, risk));
  }
  return scored.map((item, index) => ({ ...item, id: `A-${String(index + 1).padStart(3, "0")}` }));
}

/** Keep default-seed IDs stable. Alerts that appear only after tuning start at A-025. */
export function stabilizeIds(alerts: Alert[], baseline: Alert[]): Alert[] {
  const known = new Map(baseline.map((alert) => [alert.key, alert.id]));
  let next = baseline.length + 1;
  return alerts.map((alert) => {
    const id = known.get(alert.key);
    if (id) return { ...alert, id };
    const assigned = `A-${String(next).padStart(3, "0")}`;
    next += 1;
    return { ...alert, id: assigned };
  });
}

function shares(
  a: { entities: Alert["entities"]; firstSeen: string },
  b: { entities: Alert["entities"]; firstSeen: string },
): boolean {
  const left = new Set([...a.entities.ips, ...a.entities.users]);
  return [...b.entities.ips, ...b.entities.users].some((value) => left.has(value));
}

const NEXT: Record<Severity, Severity> = {
  info: "low",
  low: "medium",
  medium: "high",
  high: "critical",
  critical: "critical",
};

export function buildIncidents(alerts: Alert[]): Incident[] {
  const parent = alerts.map((_, index) => index);
  const find = (index: number): number => {
    let cursor = index;
    while (parent[cursor] !== cursor) cursor = parent[cursor]!;
    return cursor;
  };
  const union = (a: number, b: number) => {
    const ra = find(a);
    const rb = find(b);
    if (ra !== rb) parent[rb] = ra;
  };
  for (let i = 0; i < alerts.length; i += 1) {
    for (let j = i + 1; j < alerts.length; j += 1) {
      const gap = Math.abs(ms(alerts[i]!.firstSeen) - ms(alerts[j]!.firstSeen));
      if (gap <= 6 * 60 * 60 * 1000 && shares(alerts[i]!, alerts[j]!)) union(i, j);
    }
  }
  const groups = new Map<number, Alert[]>();
  alerts.forEach((alert, index) => {
    const root = find(index);
    const list = groups.get(root);
    if (list) list.push(alert);
    else groups.set(root, [alert]);
  });
  const incidents = [...groups.values()]
    .sort((a, b) => a[0]!.firstSeen.localeCompare(b[0]!.firstSeen))
    .map((group, index) => {
      const sources = uniq(group.map((alert) => alert.source));
      let severity = group.reduce<Severity>(
        (best, alert) =>
          SEVERITY_RANK[alert.severity] > SEVERITY_RANK[best] ? alert.severity : best,
        "info",
      );
      if (sources.length >= 3) severity = NEXT[severity];
      return {
        id: `INC-${index + 1}`,
        alertIds: group.map((alert) => alert.id),
        severity,
        entities: {
          ips: uniq(group.flatMap((alert) => alert.entities.ips)),
          users: uniq(group.flatMap((alert) => alert.entities.users)),
          hosts: uniq(group.flatMap((alert) => alert.entities.hosts)),
        },
        tactics: uniq(group.map((alert) => alert.tactic)) as Tactic[],
        firstSeen: group.map((alert) => alert.firstSeen).sort()[0] ?? "",
        lastSeen:
          group
            .map((alert) => alert.lastSeen)
            .sort()
            .at(-1) ?? "",
        sources,
      };
    });
  return incidents.sort(
    (a, b) =>
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      b.alertIds.length - a.alertIds.length,
  );
}

export function referenceVerdict(
  ruleId: string,
  primary: string,
): { verdict: Alert extends never ? never : string; status: string; note: string } {
  const key = `${ruleId}|${primary}`;
  const table: Record<string, { verdict: string; status: string; note: string }> = {
    "AUTH-04|10.20.2.15": {
      verdict: "false_positive",
      status: "closed",
      note: "deploy mistyped a password six times from a known build host, then signed in.",
    },
    "AUTH-05|finance-01": {
      verdict: "benign",
      status: "closed",
      note: "Month-end batch from the finance workstation. The account has this source in yesterday's baseline.",
    },
    "AUTH-06|ops-admin": {
      verdict: "escalate",
      status: "escalated",
      note: "Two cities in 25 minutes. A mobile VPN is plausible, but nothing in the logs confirms it.",
    },
    "FW-01|10.20.9.9": {
      verdict: "benign",
      status: "closed",
      note: "This is the security team's scheduled internal scanner.",
    },
    "WEB-04|192.0.2.77": {
      verdict: "false_positive",
      status: "closed",
      note: "CDN checker requesting retired catalog URLs. No exploit markers.",
    },
  };
  return (
    table[key] ?? {
      verdict: "true_positive",
      status: "in_progress",
      note: "Matches the scripted intrusion in case LS-2026-0042.",
    }
  );
}
