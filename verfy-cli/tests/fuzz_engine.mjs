// The JavaScript engine's verdicts for the actions on standard input, one JSON object a line, for test_fuzz.py: each
// line {"action", "policy", "context"} becomes {"verdict", "kind", "rules"} (or {"error"}) on standard output.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createEngine } from "../js/verfy-engine.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const DATA = path.join(here, "..", "src", "verfy", "data");
const readJson = (p) => JSON.parse(fs.readFileSync(p, "utf8"));
const K = createEngine(readJson(path.join(DATA, "patterns.json")), readJson(path.join(DATA, "default_policy.json")));

const out = [];
for (const line of fs.readFileSync(0, "utf8").split("\n")) {
  if (!line.trim()) continue;
  const c = JSON.parse(line);
  try {
    const r = K.check(c.action, c.policy, c.context || {});
    out.push(JSON.stringify({ verdict: r.verdict, kind: r.kind, rules: Array.from(new Set(r.findings.map((f) => f.rule))).sort() }));
  } catch (e) {
    out.push(JSON.stringify({ error: String(e && e.message || e).slice(0, 200) }));
  }
}
process.stdout.write(out.join("\n") + "\n");
