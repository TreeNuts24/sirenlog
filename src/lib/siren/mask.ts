export type MaskEvent = {
  host: string;
  fields: { ip?: string; src?: string; dst?: string; user?: string };
};

const SKIP = new Set(["", "-", "unknown"]);

function keep(value: string | undefined): value is string {
  if (!value) return false;
  return !SKIP.has(value) && !/^[-.:]+$/.test(value);
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function maskText(
  input: string,
  seeds: string[],
): { text: string; map: Record<string, string> } {
  const ips: string[] = [];
  const users: string[] = [];
  const hosts: string[] = [];
  for (const value of seeds) {
    if (!keep(value)) continue;
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(value) || (value.includes(":") && value.includes("::")))
      ips.push(value);
    else if (value.includes(".")) hosts.push(value);
    else users.push(value);
  }
  const map = buildMaskMap(ips, users, hosts);
  return { text: applyMaskMap(input, map), map };
}

export function buildMaskMap(
  ips: string[],
  users: string[],
  hosts: string[],
): Record<string, string> {
  const map: Record<string, string> = {};
  const assign = (values: string[], prefix: string) => {
    const unique = [...new Set(values.filter(keep))].sort();
    unique.forEach((value, index) => {
      map[value] = `${prefix}-${index + 1}`;
    });
  };
  assign(ips, "ip");
  assign(users, "user");
  assign(hosts, "host");
  return map;
}

/** One pass. Replacements are not scanned again, so labels like ip-1 stay intact. */
export function applyMaskMap(text: string, map: Record<string, string>): string {
  const keys = Object.keys(map)
    .filter(keep)
    .sort((a, b) => b.length - a.length);
  if (!keys.length) return text;
  const re = new RegExp(
    `(?<![A-Za-z0-9])(?:${keys.map(escapeRegExp).join("|")})(?![A-Za-z0-9])`,
    "g",
  );
  return text.replace(re, (match) => map[match] ?? match);
}

export function maskMapForEvents(events: MaskEvent[]): Record<string, string> {
  const ips: string[] = [];
  const users: string[] = [];
  const hosts: string[] = [];
  for (const event of events) {
    for (const ip of [event.fields.ip, event.fields.src, event.fields.dst]) {
      if (keep(ip)) ips.push(ip);
    }
    if (keep(event.fields.user)) users.push(event.fields.user);
    if (keep(event.host)) hosts.push(event.host);
  }
  return buildMaskMap(ips, users, hosts);
}

/** Mask off returns the same strings. Mask on uses one dataset map for every document. */
export function maskIf(on: boolean, documents: string[], events: MaskEvent[]): string[] {
  if (!on) return documents.slice();
  const map = maskMapForEvents(events);
  return documents.map((document) => applyMaskMap(document, map));
}

export function maskDocuments(
  documents: string[],
  users: string[],
  hosts: string[],
): { documents: string[]; map: Record<string, string> } {
  const ips = new Set<string>();
  for (const document of documents) {
    for (const match of document.matchAll(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)) ips.add(match[0]);
    for (const match of document.matchAll(/\b[0-9a-f:]{4,}\b/gi)) {
      if (match[0].includes("::")) ips.add(match[0]);
    }
  }
  const presentUsers = users.filter(
    (user) => keep(user) && documents.some((document) => document.includes(user)),
  );
  const presentHosts = hosts.filter(
    (host) => keep(host) && documents.some((document) => document.includes(host)),
  );
  const map = buildMaskMap([...ips], presentUsers, presentHosts);
  return { documents: documents.map((document) => applyMaskMap(document, map)), map };
}
