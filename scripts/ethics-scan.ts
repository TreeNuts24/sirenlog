import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";

const fromArgs = process.argv.slice(2);
const roots = fromArgs.length
  ? fromArgs
  : ["data", "docs", "README.md", "public", "tests", ".output/public", "dist"];

const blocked = [
  /'\s*or\s+1\s*=\s*1/i,
  /\bunion\s+select\b/i,
  /\bxp_cmdshell\b/i,
  /\/dev\/tcp\//,
  /\bnc\s+-e\b/,
  /bash\s+-i/,
  /powershell(?:\.exe)?\s+-(?:enc|EncodedCommand)\b/i,
  /<script\b/i,
  /\bonerror\s*=/i,
  /\bonload\s*=/i,
  /document\.cookie/,
  /\beval\s*\(/,
];

const allowedHosts = new Set([
  "attack.mitre.org",
  "cwe.mitre.org",
  "capec.mitre.org",
  "owasp.org",
  "www.owasp.org",
  "rfc-editor.org",
  "www.rfc-editor.org",
  "ietf.org",
  "datatracker.ietf.org",
  "learn.microsoft.com",
  "zighresume.com",
  "sirenlog.zighresume.com",
  "www.sitemaps.org",
  "sitemaps.org",
  "grok.com",
]);

// Skip only the repo-root docs/prompts/ folder (prompt docs quote the guardrail
// text). Nested folders such as src/docs/prompts/ are still scanned.
function isPromptDoc(file: string): boolean {
  const rel = relative(process.cwd(), resolve(file)).split(sep).join("/");
  return rel.startsWith("docs/prompts/");
}

function files(path: string, out: string[] = []): string[] {
  if (!existsSync(path)) return out;
  if (statSync(path).isFile()) {
    out.push(path);
    return out;
  }
  for (const name of readdirSync(path)) {
    if (name === "node_modules" || name.startsWith(".")) continue;
    if (name === "__grok") continue;
    files(join(path, name), out);
  }
  return out;
}

function skipFile(file: string): boolean {
  if (file.includes(`${join("public", "__grok")}`) || file.includes("/__grok/")) return true;
  if (file.endsWith("docs/LINKCHECK.md") || file.endsWith("LINKCHECK.md")) return true;
  // Prompt docs quote the guardrail text and list the platform URLs to remove.
  if (isPromptDoc(file)) return true;
  if (file.endsWith("markdown.xss.fixture.ts")) return true;
  return false;
}

const ipv4 = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
const domain = /\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|co|gov|edu|uk|de|fr|app|dev|me|ai)\b/gi;

function allowedIp(ip: string): boolean {
  const parts = ip.split(".").map(Number);
  if (parts.some((part) => Number.isNaN(part) || part > 255)) return true;
  const [a, b, c] = parts;
  if (a === 10 || a === 127) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b !== undefined && b >= 16 && b <= 31) return true;
  if (a === 169 && b === 254) return true;
  if (a === 192 && b === 0 && c === 2) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  return false;
}

function allowedDomain(host: string): boolean {
  const lower = host.toLowerCase();
  if (
    lower.endsWith(".example") ||
    lower.endsWith(".test") ||
    lower.endsWith(".invalid") ||
    lower.endsWith(".localhost")
  ) {
    return true;
  }
  if (allowedHosts.has(lower)) return true;
  for (const allowed of allowedHosts) {
    if (lower.endsWith(`.${allowed}`)) return true;
  }
  return false;
}

let hits = 0;
for (const root of roots) {
  for (const file of files(root)) {
    if (skipFile(file) || /\.(png|jpg|jpeg|svg|webp|gif|ico|woff2?)$/i.test(file)) continue;
    const text = readFileSync(file, "utf8");
    for (const pattern of blocked) {
      if (pattern.test(text)) {
        console.error(`${file}: blocked pattern ${pattern}`);
        hits += 1;
      }
    }
    for (const match of text.match(ipv4) ?? []) {
      if (!allowedIp(match)) {
        console.error(`${file}: disallowed address ${match}`);
        hits += 1;
      }
    }
    for (const match of text.match(domain) ?? []) {
      if (!allowedDomain(match)) {
        console.error(`${file}: disallowed domain ${match}`);
        hits += 1;
      }
    }
  }
}
if (hits) process.exit(1);
console.log("ethics scan ok");
