// 0.62.0: the browser engine's verdicts for a list of actions (tests/test_release_062.py compares them with Python's).
// usage: node tests/engine_verdicts.mjs cases.json  ->  prints a JSON list of verdicts
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createEngine } from "../js/verfy-engine.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const data = path.join(here, "..", "src", "verfy", "data");
const read = (p) => JSON.parse(fs.readFileSync(p, "utf8"));
const K = createEngine(read(path.join(data, "patterns.json")), read(path.join(data, "default_policy.json")));
const cases = read(process.argv[2]);
process.stdout.write(JSON.stringify(cases.map((c) => K.check(c.action, c.policy, c.context).verdict)));
