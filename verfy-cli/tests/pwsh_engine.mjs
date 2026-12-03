// The JavaScript engine's reading of PowerShell text on standard input, one JSON object a line, for test_release_045.py:
// each line {"text", "policy"} becomes {"commands", "verdict", "kind", "rules"} (or {"error"}) on standard output.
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
    const r = K.check({ server: "claude-code", tool: "PowerShell", arguments: { command: c.text } }, c.policy, {});
    out.push(JSON.stringify({ commands: K.pwsh.commandsOf(c.text), verdict: r.verdict, kind: r.kind, rules: Array.from(new Set(r.findings.map((f) => f.rule))).sort() }));
  } catch (e) {
    out.push(JSON.stringify({ error: String(e && e.message || e).slice(0, 200) }));
  }
}
process.stdout.write(out.join("\n") + "\n");
