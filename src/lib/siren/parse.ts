import type { NormalizedEvent, ParseResult, SourceType, UnparsedLine } from "./types.ts";

export const MAX_LINE = 8192;

const MONTHS: Record<string, number> = {
  Jan: 0,
  Feb: 1,
  Mar: 2,
  Apr: 3,
  May: 4,
  Jun: 5,
  Jul: 6,
  Aug: 7,
  Sep: 8,
  Oct: 9,
  Nov: 10,
  Dec: 11,
};

export type ParseOptions = {
  year?: number;
  sourceLabel?: string;
  imported?: boolean;
  zone?: string;
};

function empty(_source: SourceType): ParseResult {
  return { events: [], unparsed: [], skipped: 0, truncated: 0 };
}

function prepLine(raw: string): { text: string; truncated: boolean } {
  const noBom = raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw;
  const stripped = noBom.replace(/\r$/, "");
  if (stripped.length <= MAX_LINE) return { text: stripped, truncated: false };
  return { text: stripped.slice(0, MAX_LINE), truncated: true };
}

function pad(n: number): string {
  return n < 10 ? `0${n}` : String(n);
}

export function isoFromParts(
  year: number,
  monthIndex: number,
  day: number,
  hh: number,
  mm: number,
  ss: number,
): string {
  return `${year}-${pad(monthIndex + 1)}-${pad(day)}T${pad(hh)}:${pad(mm)}:${pad(ss)}.000Z`;
}

function parseHms(hms: string): [number, number, number] | null {
  const bits = hms.split(":");
  if (bits.length < 2) return null;
  const hh = Number(bits[0]);
  const mm = Number(bits[1]);
  const ss = Number(bits[2] ?? "0");
  if (![hh, mm, ss].every((n) => Number.isInteger(n))) return null;
  if (hh < 0 || hh > 23 || mm < 0 || mm > 59 || ss < 0 || ss > 60) return null;
  return [hh, mm, ss];
}

function pushUnparsed(result: ParseResult, line: number, raw: string, reason: string) {
  result.unparsed.push({ line, raw: raw.slice(0, 500), reason });
}

function baseEvent(
  source: SourceType,
  line: number,
  raw: string,
  timestamp: string,
  host: string,
  truncated: boolean,
  imported: boolean | undefined,
): NormalizedEvent {
  const event: NormalizedEvent = {
    id: `${imported ? "imp-" : ""}${source}-${line}`,
    source,
    line,
    raw,
    timestamp,
    host,
    fields: { host },
  };
  if (truncated) event.truncated = true;
  if (imported) event.imported = true;
  return event;
}

function zoneOffsetMs(timeZone: string, date: Date): number {
  try {
    const parts = Object.fromEntries(
      new Intl.DateTimeFormat("en-US", {
        timeZone,
        hourCycle: "h23",
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      })
        .formatToParts(date)
        .map((part) => [part.type, part.value]),
    );
    const asUtc = Date.UTC(
      Number(parts.year),
      Number(parts.month) - 1,
      Number(parts.day),
      Number(parts.hour) % 24,
      Number(parts.minute),
      Number(parts.second),
    );
    return asUtc - date.getTime();
  } catch {
    return 0;
  }
}

function wallClock(
  year: number,
  month: number,
  day: number,
  hh: number,
  mm: number,
  ss: number,
  zone?: string,
): string {
  const utc = Date.UTC(year, month, day, hh, mm, ss);
  if (!zone || zone === "UTC") return new Date(utc).toISOString();
  return new Date(utc - zoneOffsetMs(zone, new Date(utc))).toISOString();
}

function splitSyslogStamp(
  line: string,
  year: number,
  zone?: string,
): { ts: string; rest: string } | null {
  const iso = /^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+([\s\S]+)$/.exec(line);
  if (iso) {
    const norm = iso[1].includes("T") ? iso[1] : iso[1].replace(" ", "T");
    const withZ = norm.endsWith("Z") ? norm : `${norm}Z`;
    const ms = Date.parse(withZ);
    if (Number.isNaN(ms)) return null;
    return { ts: new Date(ms).toISOString(), rest: iso[2] };
  }
  const rfc =
    /^<\d+>(?:1\s+)?(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+([\s\S]+)$/.exec(
      line,
    );
  if (rfc) {
    const ms = Date.parse(rfc[1]);
    if (Number.isNaN(ms)) return null;
    return { ts: new Date(ms).toISOString(), rest: rfc[2] };
  }
  const classic = /^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+([\s\S]+)$/.exec(line);
  if (!classic) return null;
  const month = MONTHS[classic[1]];
  if (month === undefined) return null;
  const hms = parseHms(classic[3]);
  if (!hms) return null;
  const day = Number(classic[2]);
  if (day < 1 || day > 31) return null;
  return {
    ts: wallClock(year, month, day, hms[0], hms[1], hms[2], zone),
    rest: classic[4],
  };
}

function hostAndMessage(rest: string): { host: string; message: string } | null {
  const cut = rest.indexOf(" ");
  if (cut <= 0) return null;
  const host = rest.slice(0, cut);
  let message = rest.slice(cut + 1);
  const tag = /^(\S+?)(?:\[\d+\])?:\s+([\s\S]*)$/.exec(message);
  if (tag) message = tag[2];
  return { host, message };
}

export function parseAuth(text: string, options: ParseOptions = {}): ParseResult {
  const year = options.year ?? 2026;
  const result = empty("auth");
  const lines = text.split(/\n/);
  let previous: NormalizedEvent | null = null;
  lines.forEach((original, index) => {
    const lineNo = index + 1;
    const { text: line, truncated } = prepLine(original);
    if (truncated) result.truncated += 1;
    if (!line.trim()) {
      result.skipped += 1;
      return;
    }
    const stamp = splitSyslogStamp(line, year, options.zone);
    if (!stamp) {
      pushUnparsed(result, lineNo, line, "Not a syslog or ISO auth line");
      return;
    }
    const hm = hostAndMessage(stamp.rest);
    if (!hm) {
      pushUnparsed(result, lineNo, line, "Missing host or message");
      return;
    }
    const repeated = /^message repeated (\d+) times?$/i.exec(hm.message);
    if (repeated && previous) {
      previous.fields.repeated = Number(repeated[1]);
      previous.raw = line;
      return;
    }
    const event = baseEvent("auth", lineNo, line, stamp.ts, hm.host, truncated, options.imported);
    const msg = hm.message;
    const invalid = /^Failed password for invalid user (\S+) from (\S+) port (\d+)/.exec(msg);
    const failed = /^Failed password for (\S+) from (\S+) port (\d+)/.exec(msg);
    const accepted = /^Accepted (password|publickey) for (\S+) from (\S+) port (\d+)/.exec(msg);
    const invOnly = /^Invalid user (\S+) from (\S+)/.exec(msg);
    const closed = /^Connection closed by authenticating user (\S+) (\S+)/.exec(msg);
    const maxed =
      /^maximum authentication attempts exceeded for(?: invalid user)? (\S+) from (\S+)/i.exec(msg);
    const sudo = /^(\S+)\s*:\s*.*COMMAND=(.+)$/.exec(msg);
    const useradd = /new user: name=(\S+)/.exec(msg);
    const usermod =
      /add '([^']+)' to group '([^']+)'/.exec(msg) ?? /add (\S+) to group (\S+)/.exec(msg);
    if (invalid) {
      event.fields.kind = "failed";
      event.fields.outcome = "failure";
      event.fields.invalidUser = true;
      event.fields.user = invalid[1];
      event.fields.ip = invalid[2];
      event.fields.src = invalid[2];
      event.fields.port = Number(invalid[3]);
    } else if (failed) {
      event.fields.kind = "failed";
      event.fields.outcome = "failure";
      event.fields.user = failed[1];
      event.fields.ip = failed[2];
      event.fields.src = failed[2];
      event.fields.port = Number(failed[3]);
    } else if (accepted) {
      event.fields.kind = "accepted";
      event.fields.outcome = "success";
      event.fields.user = accepted[2];
      event.fields.ip = accepted[3];
      event.fields.src = accepted[3];
      event.fields.port = Number(accepted[4]);
    } else if (invOnly) {
      event.fields.kind = "invalid";
      event.fields.outcome = "failure";
      event.fields.invalidUser = true;
      event.fields.user = invOnly[1];
      event.fields.ip = invOnly[2];
      event.fields.src = invOnly[2];
    } else if (closed || maxed) {
      const hit = closed ?? maxed;
      event.fields.kind = "failed";
      event.fields.outcome = "failure";
      event.fields.user = hit?.[1];
      event.fields.ip = hit?.[2];
      event.fields.src = hit?.[2];
    } else if (sudo && msg.includes("COMMAND=")) {
      event.fields.kind = "sudo";
      event.fields.user = sudo[1];
      event.fields.command = sudo[2].trim();
      event.fields.outcome = "success";
    } else if (useradd) {
      event.fields.kind = "useradd";
      event.fields.user = useradd[1].replace(",", "");
      event.fields.outcome = "success";
    } else if (usermod) {
      event.fields.kind = "usermod";
      event.fields.user = usermod[1];
      event.fields.group = usermod[2];
      event.fields.outcome = "success";
    } else if (/session opened|session closed|Disconnected|pam_unix/i.test(msg)) {
      event.fields.kind = "session";
      event.fields.outcome = "other";
      const user = /user (\S+)/.exec(msg);
      if (user) event.fields.user = user[1];
    } else {
      pushUnparsed(result, lineNo, line, "Auth message not recognized");
      return;
    }
    result.events.push(event);
    previous = event;
  });
  return result;
}

function decodePath(path: string): string {
  let current = path;
  for (let i = 0; i < 2; i += 1) {
    try {
      const next = decodeURIComponent(current.replace(/\+/g, " "));
      if (next === current) break;
      current = next;
    } catch {
      break;
    }
  }
  return current;
}

function unquoteCombined(input: string): string[] | null {
  const parts: string[] = [];
  let i = 0;
  while (i < input.length) {
    if (input[i] === " ") {
      i += 1;
      continue;
    }
    if (input[i] === '"') {
      i += 1;
      let value = "";
      while (i < input.length && input[i] !== '"') {
        if (input[i] === "\\" && i + 1 < input.length) {
          value += input[i + 1];
          i += 2;
          continue;
        }
        value += input[i];
        i += 1;
      }
      if (input[i] !== '"') return null;
      i += 1;
      parts.push(value);
      continue;
    }
    let value = "";
    while (i < input.length && input[i] !== " ") {
      value += input[i];
      i += 1;
    }
    parts.push(value);
  }
  return parts;
}

export function parseWeb(text: string, options: ParseOptions = {}): ParseResult {
  const result = empty("web");
  text.split(/\n/).forEach((original, index) => {
    const lineNo = index + 1;
    const { text: line, truncated } = prepLine(original);
    if (truncated) result.truncated += 1;
    if (!line.trim()) {
      result.skipped += 1;
      return;
    }
    const stampMatch = /\[(\d{2}\/[A-Za-z]{3}\/\d{4}:\d{2}:\d{2}:\d{2}\s+[+-]\d{4})\]/.exec(line);
    if (!stampMatch || stampMatch.index === undefined) {
      pushUnparsed(result, lineNo, line, "Missing timestamp brackets");
      return;
    }
    const left = line.slice(0, stampMatch.index).trim().split(/\s+/);
    const stamp = stampMatch[1] ?? "";
    const right = line.slice(stampMatch.index + stampMatch[0].length).trim();
    if (left.length < 1 || !stamp) {
      pushUnparsed(result, lineNo, line, "Missing remote address");
      return;
    }
    const time = /^(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s+([+-]\d{4})$/.exec(
      stamp,
    );
    if (!time) {
      pushUnparsed(result, lineNo, line, "Unreadable access-log time");
      return;
    }
    const month = MONTHS[time[2]];
    if (month === undefined) {
      pushUnparsed(result, lineNo, line, "Unknown month");
      return;
    }
    const hms = parseHms(`${time[4]}:${time[5]}:${time[6]}`);
    if (!hms) {
      pushUnparsed(result, lineNo, line, "Bad clock time");
      return;
    }
    const offsetMin =
      Number(time[7].slice(0, 3)) * 60 + Number(time[7].slice(0, 1) + time[7].slice(3));
    const utcGuess = Date.UTC(Number(time[3]), month, Number(time[1]), hms[0], hms[1], hms[2]);
    const ts = new Date(utcGuess - offsetMin * 60 * 1000).toISOString();
    const tokens = unquoteCombined(right);
    if (!tokens || tokens.length < 3) {
      pushUnparsed(result, lineNo, line, "Request, status, or size missing");
      return;
    }
    const request = tokens[0] ?? "";
    const status = Number(tokens[1]);
    const bytesToken = tokens[2] ?? "-";
    const bytes = bytesToken === "-" ? 0 : Number(bytesToken);
    const reqParts = request.split(" ");
    const method = reqParts[0] ?? "";
    const proto = reqParts.length >= 3 ? (reqParts[reqParts.length - 1] ?? "") : "";
    const pathToken = reqParts.length >= 3 ? reqParts.slice(1, -1).join(" ") : "";
    const client = left[0] ?? "unknown";
    const vhost = tokens.find(
      (token, index) =>
        index >= 5 &&
        token !== "-" &&
        /[a-z]/i.test(token) &&
        !/^\d{1,3}(\.\d{1,3}){3}$/.test(token),
    );
    const event = baseEvent("web", lineNo, line, ts, vhost ?? "-", truncated, options.imported);
    event.fields.ip = client;
    event.fields.src = client;
    event.fields.status = Number.isInteger(status) ? status : undefined;
    event.fields.bytes = Number.isFinite(bytes) ? bytes : 0;
    event.fields.ua = tokens[4];
    if (left.length >= 3 && left[2] !== "-") event.fields.user = left[2];
    if (/^[A-Z]+$/.test(method) && pathToken && /^HTTP\/\d/.test(proto)) {
      event.fields.method = method;
      event.fields.rawPath = pathToken;
      event.fields.path = decodePath(pathToken);
    } else {
      event.fields.malformed = true;
      event.fields.rawPath = request;
    }
    if (!Number.isInteger(status)) event.fields.malformed = true;
    result.events.push(event);
  });
  return result;
}

function kvTail(message: string): Record<string, string> {
  const out: Record<string, string> = {};
  const re = /([A-Z_]+)=([^\s]*)/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(message))) {
    out[match[1]] = match[2];
  }
  return out;
}

export function parseFirewall(text: string, options: ParseOptions = {}): ParseResult {
  const year = options.year ?? 2026;
  const result = empty("firewall");
  const lines = text.split(/\n/);
  let csv = false;
  lines.forEach((original, index) => {
    const lineNo = index + 1;
    const { text: line, truncated } = prepLine(original);
    if (truncated) result.truncated += 1;
    if (!line.trim()) {
      result.skipped += 1;
      return;
    }
    if (/^time\s*,\s*action\s*,/i.test(line)) {
      csv = true;
      result.skipped += 1;
      return;
    }
    if (csv) {
      const cells = splitCsv(line);
      if (cells.length < 7) {
        pushUnparsed(result, lineNo, line, "CSV firewall row is short");
        return;
      }
      const ms = Date.parse(cells[0] ?? "");
      if (Number.isNaN(ms)) {
        pushUnparsed(result, lineNo, line, "CSV time is not ISO");
        return;
      }
      const event = baseEvent(
        "firewall",
        lineNo,
        line,
        new Date(ms).toISOString(),
        "fw-import",
        truncated,
        options.imported,
      );
      event.fields.action = (cells[1] ?? "").toUpperCase();
      event.fields.src = cells[2];
      event.fields.ip = cells[2];
      event.fields.dst = cells[3];
      event.fields.proto = (cells[4] ?? "").toUpperCase();
      event.fields.sport = Number(cells[5]);
      event.fields.dport = Number(cells[6]);
      event.fields.port = Number(cells[6]);
      event.fields.bytesOut = Number(cells[7] ?? "0");
      event.fields.bytesIn = Number(cells[8] ?? "0");
      event.fields.kind = event.fields.action;
      result.events.push(event);
      return;
    }
    const stamp = splitSyslogStamp(line, year, options.zone);
    if (!stamp) {
      pushUnparsed(result, lineNo, line, "Not a firewall syslog line");
      return;
    }
    const hm = hostAndMessage(stamp.rest);
    if (!hm) {
      pushUnparsed(result, lineNo, line, "Missing firewall host");
      return;
    }
    const action =
      /\[UFW (ALLOW|BLOCK|DENY)\]/.exec(hm.message)?.[1] ??
      / (ALLOW|BLOCK|DENY) /.exec(` ${hm.message} `)?.[1];
    if (!action) {
      pushUnparsed(result, lineNo, line, "No ALLOW, BLOCK, or DENY action");
      return;
    }
    const kv = kvTail(hm.message);
    const event = baseEvent(
      "firewall",
      lineNo,
      line,
      stamp.ts,
      hm.host,
      truncated,
      options.imported,
    );
    event.fields.action = action;
    event.fields.kind = action;
    event.fields.src = kv.SRC;
    event.fields.ip = kv.SRC;
    event.fields.dst = kv.DST;
    event.fields.proto = kv.PROTO;
    event.fields.sport = kv.SPT ? Number(kv.SPT) : undefined;
    event.fields.dport = kv.DPT ? Number(kv.DPT) : undefined;
    event.fields.port = kv.DPT ? Number(kv.DPT) : undefined;
    event.fields.bytesOut = kv.BYTES_OUT ? Number(kv.BYTES_OUT) : kv.LEN ? Number(kv.LEN) : 0;
    event.fields.bytesIn = kv.BYTES_IN ? Number(kv.BYTES_IN) : 0;
    if (kv.USER) event.fields.user = kv.USER;
    result.events.push(event);
  });
  return result;
}

function splitCsv(line: string): string[] {
  const cells: string[] = [];
  let cur = "";
  let quoted = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === '"') {
      if (quoted && line[i + 1] === '"') {
        cur += '"';
        i += 1;
      } else quoted = !quoted;
      continue;
    }
    if (ch === "," && !quoted) {
      cells.push(cur);
      cur = "";
      continue;
    }
    cur += ch ?? "";
  }
  cells.push(cur);
  return cells;
}

export function parseWindows(text: string, options: ParseOptions = {}): ParseResult {
  const result = empty("windows");
  text.split(/\n/).forEach((original, index) => {
    const lineNo = index + 1;
    const { text: line, truncated } = prepLine(original);
    if (truncated) result.truncated += 1;
    if (!line.trim()) {
      result.skipped += 1;
      return;
    }
    let row: Record<string, unknown>;
    try {
      const parsed: unknown = JSON.parse(line);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        pushUnparsed(result, lineNo, line, "Windows line is not an object");
        return;
      }
      row = parsed as Record<string, unknown>;
    } catch {
      pushUnparsed(result, lineNo, line, "Invalid JSON");
      return;
    }
    const created = typeof row.TimeCreated === "string" ? Date.parse(row.TimeCreated) : NaN;
    const eventId = Number(row.EventID);
    const computer = typeof row.Computer === "string" ? row.Computer : "";
    if (Number.isNaN(created) || !Number.isInteger(eventId) || !computer) {
      pushUnparsed(result, lineNo, line, "Missing TimeCreated, EventID, or Computer");
      return;
    }
    const data =
      row.EventData && typeof row.EventData === "object" && !Array.isArray(row.EventData)
        ? (row.EventData as Record<string, unknown>)
        : {};
    const str = (key: string) =>
      typeof data[key] === "string" ? (data[key] as string) : undefined;
    const event = baseEvent(
      "windows",
      lineNo,
      line,
      new Date(created).toISOString(),
      computer,
      truncated,
      options.imported,
    );
    event.fields.eventId = eventId;
    event.fields.user = str("TargetUserName");
    event.fields.subject = str("SubjectUserName");
    event.fields.ip = str("IpAddress");
    event.fields.src = str("IpAddress");
    event.fields.logonType = str("LogonType") ? Number(str("LogonType")) : undefined;
    event.fields.group = str("TargetGroupName") ?? str("GroupName");
    event.fields.kind = String(eventId);
    if (eventId === 4625 || eventId === 4740) event.fields.outcome = "failure";
    else if (eventId === 4624) event.fields.outcome = "success";
    else event.fields.outcome = "other";
    result.events.push(event);
  });
  return result;
}

export function scoreFormat(text: string): {
  format: SourceType;
  confidence: number;
  scores: Record<SourceType, number>;
} {
  const sample = text
    .split(/\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .slice(0, 50);
  const scores: Record<SourceType, number> = { auth: 0, web: 0, firewall: 0, windows: 0 };
  for (const line of sample) {
    if (line.startsWith("{") && line.includes("EventID")) scores.windows += 2;
    if (line.includes("[UFW ") || line.includes("SRC=") || /^time\s*,\s*action/i.test(line))
      scores.firewall += 2;
    if (
      line.includes("[") &&
      (line.includes("HTTP/") || /\[[0-9]{2}\/[A-Za-z]{3}\/\d{4}:/.test(line))
    )
      scores.web += 2;
    if (/sshd\[|Failed password|Accepted password|sudo:|useradd|usermod/.test(line))
      scores.auth += 2;
  }
  const ranked = (Object.keys(scores) as SourceType[]).sort((a, b) => scores[b] - scores[a]);
  const best = ranked[0] ?? "auth";
  const total = sample.length || 1;
  const confidence = Math.max(0, Math.min(1, scores[best] / (total * 2)));
  return { format: best, confidence, scores };
}

export function parseByFormat(
  format: SourceType | "auto",
  text: string,
  options: ParseOptions = {},
): ParseResult & { format: SourceType; confidence: number } {
  const detected = scoreFormat(text);
  const chosen = format === "auto" ? detected.format : format;
  const parsed =
    chosen === "auth"
      ? parseAuth(text, options)
      : chosen === "web"
        ? parseWeb(text, options)
        : chosen === "firewall"
          ? parseFirewall(text, options)
          : parseWindows(text, options);
  return { ...parsed, format: chosen, confidence: format === "auto" ? detected.confidence : 1 };
}

export function looksBinary(text: string): boolean {
  const sample = text.slice(0, 8000);
  if (!sample) return false;
  let bad = 0;
  for (let i = 0; i < sample.length; i += 1) {
    const code = sample.charCodeAt(i);
    if (code === 0) return true;
    if (code < 9 || (code > 13 && code < 32)) bad += 1;
  }
  return bad / sample.length > 0.1;
}

export type { UnparsedLine };
