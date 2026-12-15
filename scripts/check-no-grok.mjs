// Fails the build if any built file mentions "grok" (case-insensitive).
// Guards against the Grok platform script, manifest or preview bridge returning.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

const root = process.argv[2] ?? ".vercel/output";
const hits = [];
function walk(dir) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p);
    else if (/grok/i.test(readFileSync(p).toString("latin1")) || /grok/i.test(name)) hits.push(p);
  }
}
walk(root);
if (hits.length) {
  console.error(`check-no-grok: ${hits.length} file(s) mention grok:`);
  for (const h of hits) console.error("  " + h);
  process.exit(1);
}
console.log(`check-no-grok: 0 files mention grok in ${root}`);
