import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";

const fromArgs = process.argv.slice(2);
const roots = fromArgs.length
  ? fromArgs
  : ["src", "public", "data", "docs", "tests", "README.md", "index.html", ".output", "dist"];
const phone = /(?:\+\d{1,3}[\s.-])?(?:\(\d{3}\)[\s.-]?|\d{3}[\s.-])\d{3}[\s.-]\d{4}\b/;
const extra = [
  "zigh.rountreecuster@gmail.com",
  "Security+",
  "Sec+",
  "SY0-701",
  "Avery",
  "disability",
  "veteran",
  "Marine",
];

if (!existsSync(".privacy-denylist")) {
  console.warn("warning: .privacy-denylist is missing; generic checks still run");
} else {
  for (const line of readFileSync(".privacy-denylist", "utf8").split(/\n/)) {
    const trimmed = line.trim();
    if (trimmed && !trimmed.startsWith("#")) extra.push(trimmed);
  }
}

// Skip only the repo-root docs/prompts/ folder (prompt docs quote the guardrail
// text). Nested folders such as src/docs/prompts/ are still scanned.
function isPromptDoc(file: string): boolean {
  const rel = relative(process.cwd(), resolve(file)).split(sep).join("/");
  return rel.startsWith("docs/prompts/");
}

function files(path: string, out: string[] = []): string[] {
  if (!existsSync(path)) return out;
  const stat = statSync(path);
  if (stat.isFile()) {
    out.push(path);
    return out;
  }
  for (const name of readdirSync(path)) {
    if (name === "node_modules" || name.startsWith(".")) continue;
    files(join(path, name), out);
  }
  return out;
}

let hits = 0;
for (const root of roots) {
  for (const file of files(root)) {
    if (isPromptDoc(file)) continue;
    if (/\.(png|jpg|jpeg|webp|gif|ico|woff2?)$/i.test(file)) continue;
    const text = readFileSync(file, "utf8");
    for (const needle of extra) {
      if (needle && text.includes(needle)) {
        console.error(`${file}: forbidden string`);
        hits += 1;
      }
    }
    if (phone.test(text) && !file.endsWith("privacy-scan.ts")) {
      console.error(`${file}: phone-like pattern`);
      hits += 1;
    }
  }
}
if (hits) process.exit(1);
console.log("privacy scan ok");
