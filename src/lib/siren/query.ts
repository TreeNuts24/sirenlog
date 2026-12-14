import type { NormalizedEvent } from "./types.ts";
import { ipv4Parts } from "./geo.ts";

export type QueryNode =
  | { type: "term"; value: string }
  | { type: "phrase"; value: string }
  | { type: "field"; field: string; op: string; value: string }
  | { type: "not"; child: QueryNode }
  | { type: "and"; children: QueryNode[] }
  | { type: "or"; children: QueryNode[] };

const FIELDS = [
  "ip",
  "src",
  "dst",
  "user",
  "host",
  "status",
  "method",
  "path",
  "ua",
  "port",
  "proto",
  "action",
  "eventid",
  "source",
  "severity",
  "bytes",
] as const;

export function parseQuery(input: string): { ast: QueryNode | null; error?: string } {
  const text = input.trim();
  if (!text) return { ast: null };
  if (text.length > 500) return { ast: null, error: "Query is longer than 500 characters" };
  try {
    const tokens = tokenize(text);
    const parser = new Parser(tokens);
    const ast = parser.parseOr();
    if (parser.token())
      return { ast: null, error: `Unexpected token at position ${parser.token()?.pos ?? 0}` };
    return { ast };
  } catch (error) {
    return { ast: null, error: error instanceof Error ? error.message : "Could not parse query" };
  }
}

type Token = { kind: string; value: string; pos: number };

function tokenize(input: string): Token[] {
  const tokens: Token[] = [];
  let i = 0;
  while (i < input.length) {
    const ch = input[i] ?? "";
    if (ch === " " || ch === "\t") {
      i += 1;
      continue;
    }
    const pos = i;
    if (ch === "(" || ch === ")") {
      tokens.push({ kind: ch, value: ch, pos });
      i += 1;
      continue;
    }
    if (ch === '"') {
      i += 1;
      let value = "";
      while (i < input.length && input[i] !== '"') {
        value += input[i];
        i += 1;
      }
      if (input[i] !== '"') throw new Error(`Unclosed quote at position ${pos}`);
      i += 1;
      tokens.push({ kind: "phrase", value, pos });
      continue;
    }
    let value = "";
    while (i < input.length && !" \t()".includes(input[i] ?? "")) {
      value += input[i];
      i += 1;
    }
    const upper = value.toUpperCase();
    if (upper === "AND" || upper === "OR" || upper === "NOT")
      tokens.push({ kind: upper, value, pos });
    else tokens.push({ kind: "word", value, pos });
  }
  return tokens;
}

class Parser {
  private index = 0;
  private depth = 0;
  constructor(private tokens: Token[]) {}
  token(): Token | undefined {
    return this.tokens[this.index];
  }
  parseOr(): QueryNode {
    const left = this.parseAnd();
    const children = [left];
    while (this.token()?.kind === "OR") {
      this.index += 1;
      children.push(this.parseAnd());
    }
    return children.length === 1 ? left : { type: "or", children };
  }
  parseAnd(): QueryNode {
    const children: QueryNode[] = [];
    while (this.token() && this.token()?.kind !== "OR" && this.token()?.kind !== ")") {
      if (this.token()?.kind === "AND") {
        this.index += 1;
        continue;
      }
      children.push(this.parseUnary());
    }
    if (!children.length) throw new Error(`Expected a term at position ${this.token()?.pos ?? 0}`);
    return children.length === 1 ? children[0]! : { type: "and", children };
  }
  parseUnary(): QueryNode {
    if (this.depth > 12) throw new Error("Query is nested too deeply");
    const token = this.token();
    if (!token) throw new Error("Unexpected end of query");
    if (
      token.kind === "NOT" ||
      (token.kind === "word" && token.value.startsWith("-") && token.value.length > 1)
    ) {
      if (token.kind === "NOT") this.index += 1;
      else this.tokens[this.index] = { ...token, value: token.value.slice(1) };
      return { type: "not", child: this.parseUnary() };
    }
    if (token.kind === "(") {
      this.depth += 1;
      this.index += 1;
      const inner = this.parseOr();
      if (this.token()?.kind !== ")")
        throw new Error(`Unclosed parenthesis at position ${token.pos}`);
      this.index += 1;
      this.depth -= 1;
      return inner;
    }
    this.index += 1;
    if (token.kind === "phrase") return { type: "phrase", value: token.value };
    const bare = /^(status)(>=|<=|>|<|=)(\d+)$/.exec(token.value);
    if (bare) throw new Error(`Did you mean ${bare[1]}:${bare[2]}${bare[3]}?`);
    const field = /^([A-Za-z]+):(>=|<=|>|<|=)?([\s\S]*)$/.exec(token.value);
    if (field) {
      const name = field[1]!.toLowerCase();
      const value = field[3] ?? "";
      if (!value) throw new Error(`'${name}' needs a value at position ${token.pos}`);
      if (!FIELDS.includes(name as (typeof FIELDS)[number])) {
        const suggestion = FIELDS.find(
          (item) => item.startsWith(name.slice(0, 2)) || name.startsWith(item.slice(0, 2)),
        );
        throw new Error(
          `Unknown field '${name}' at position ${token.pos}${suggestion ? `. Did you mean '${suggestion}'?` : ""}`,
        );
      }
      if (
        (name === "ip" || name === "src" || name === "dst") &&
        !value.includes("*") &&
        !validIpOrCidr(value)
      ) {
        throw new Error(`'${value}' is not an IP address or CIDR`);
      }
      return { type: "field", field: name, op: field[2] || "=", value };
    }
    return { type: "term", value: token.value };
  }
}

function wildcard(pattern: string, value: string): boolean {
  const escaped = pattern
    .toLowerCase()
    .replace(/[.+?^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*");
  return new RegExp(`^${escaped}$`).test(value.toLowerCase());
}

function cidrMatch(ip: string, cidr: string): boolean {
  const [base, bitsRaw] = cidr.split("/");
  const bits = Number(bitsRaw);
  const ipParts = ipv4Parts(ip);
  const baseParts = base ? ipv4Parts(base) : null;
  if (!ipParts || !baseParts || !Number.isInteger(bits) || bits < 0 || bits > 32) return false;
  const toInt = (parts: number[]) =>
    ((parts[0]! << 24) | (parts[1]! << 16) | (parts[2]! << 8) | parts[3]!) >>> 0;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (toInt(ipParts) & mask) === (toInt(baseParts) & mask);
}

function validIpOrCidr(value: string): boolean {
  const bare = value.replace(/^\[|\]$/g, "");
  if (bare.includes("/")) {
    const [base, bitsRaw] = bare.split("/");
    const bits = Number(bitsRaw);
    return Boolean(base && ipv4Parts(base) && Number.isInteger(bits) && bits >= 0 && bits <= 32);
  }
  if (ipv4Parts(bare)) return true;
  return bare.includes(":") && /^[0-9a-f:]+$/i.test(bare);
}

function sameIp(left: string, right: string): boolean {
  const a = left.replace(/^\[|\]$/g, "").toLowerCase();
  const b = right.replace(/^\[|\]$/g, "").toLowerCase();
  return a === b;
}
function fieldValue(event: NormalizedEvent, field: string): string {
  const f = event.fields;
  switch (field) {
    case "ip":
      return f.ip ?? f.src ?? f.dst ?? "";
    case "src":
      return f.src ?? f.ip ?? "";
    case "dst":
      return f.dst ?? "";
    case "user":
      return f.user ?? "";
    case "host":
      return event.host;
    case "status":
      return f.status === undefined ? "" : String(f.status);
    case "method":
      return f.method ?? "";
    case "path":
      return f.path ?? "";
    case "ua":
      return f.ua ?? "";
    case "port":
      return f.port === undefined && f.dport === undefined ? "" : String(f.dport ?? f.port);
    case "proto":
      return f.proto ?? "";
    case "action":
      return f.action ?? "";
    case "eventid":
      return f.eventId === undefined ? "" : String(f.eventId);
    case "source":
      return event.source;
    case "bytes":
      return String(f.bytes ?? f.bytesOut ?? f.bytesIn ?? "");
    default:
      return "";
  }
}

function fieldHits(event: NormalizedEvent, field: string, op: string, value: string): boolean {
  if (field === "ip") {
    const keys = [event.fields.ip, event.fields.src, event.fields.dst].filter(
      (item): item is string => Boolean(item),
    );
    return keys.some((item) => scalarMatch(item, op, value) || sameIp(item, value));
  }
  const current = fieldValue(event, field);
  if ((field === "user" || field === "host") && value === "*" && !current) return false;
  if (value === "*" && current === "") return false;
  return scalarMatch(current, op, value);
}

function scalarMatch(current: string, op: string, value: string): boolean {
  if ((op === "=" || !op) && value.includes("/") && ipv4Parts(current.replace(/^\[|\]$/g, ""))) {
    return cidrMatch(current.replace(/^\[|\]$/g, ""), value);
  }
  if (
    op !== "=" &&
    current !== "" &&
    /^-?\d+(\.\d+)?$/.test(current) &&
    /^-?\d+(\.\d+)?$/.test(value)
  ) {
    const left = Number(current);
    const right = Number(value);
    if (op === ">") return left > right;
    if (op === ">=") return left >= right;
    if (op === "<") return left < right;
    if (op === "<=") return left <= right;
  }
  if (sameIp(current, value)) return true;
  return wildcard(value, current.replace(/^\[|\]$/g, ""));
}

export function matchQuery(event: NormalizedEvent, node: QueryNode | null): boolean {
  if (!node) return true;
  switch (node.type) {
    case "and":
      return node.children.every((child) => matchQuery(event, child));
    case "or":
      return node.children.some((child) => matchQuery(event, child));
    case "not":
      return !matchQuery(event, node.child);
    case "term":
      return event.raw.toLowerCase().includes(node.value.toLowerCase());
    case "phrase":
      return event.raw.toLowerCase().includes(node.value.toLowerCase());
    case "field":
      return fieldHits(event, node.field, node.op, node.value);
    default:
      return false;
  }
}

export function highlightTerms(node: QueryNode | null, bucket: string[] = []): string[] {
  if (!node) return bucket;
  if (node.type === "term" || node.type === "phrase") bucket.push(node.value);
  if (node.type === "field" && !node.value.includes("*") && !node.value.includes("/"))
    bucket.push(node.value);
  if (node.type === "and" || node.type === "or")
    node.children.forEach((child) => highlightTerms(child, bucket));
  if (node.type === "not") return bucket;
  return bucket;
}
