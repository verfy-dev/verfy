// The JavaScript library against the shared vectors, and what only it does (checkCoverage).
// Run from verfy-cli/: node tests/test_guarantee.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { certificateProblems, checkCoverage, decide, digest, guaranteeProblems, lossProblems } from "../js/verfy-guarantee.mjs";

const v = JSON.parse(readFileSync(new URL("./fixtures/guarantee.json", import.meta.url), "utf8"));
let wrong = 0;
for (const c of v.cases) {
  const d = { ...v.base, ...c.docs };
  const got = await decide(d.loss, d.terms, d.certificate, d.receipt, { issuerPublic: d.issuer_public, coveragePublic: d.coverage_public, claimedAt: d.claimed_at });
  const { verdict, rule, payable } = got;
  if (JSON.stringify({ verdict, rule, payable }) !== JSON.stringify(c.expect)) {
    wrong += 1;
    console.error(`${c.name}: expected ${JSON.stringify(c.expect)}, got ${JSON.stringify(got)}`);
  }
}
assert.equal(wrong, 0, `${wrong} vector(s) differ`);
assert.ok(v.cases.length >= 50);

const { terms, certificate, loss } = v.base;
assert.deepEqual(await guaranteeProblems(terms), []);
assert.deepEqual(await lossProblems(loss, terms.agent_public), []);
assert.equal(await digest(v.policy), terms.policy_sha256);

const now = "2027-01-10T09:05:00Z";
const pay = { terms, amount: 6000, currency: "usd", agentKid: terms.agent_kid, now };
assert.deepEqual(await certificateProblems(certificate, pay), []);
for (const [bad, about] of [[{ amount: 6001 }, /less than/], [{ currency: "eur" }, /another currency/], [{ agentKid: "atl_0" }, /another agent/], [{ now: "2027-01-10T09:15:00Z" }, /not in force/], [{ terms: undefined }, /no coverage key/]]) {
  assert.match((await certificateProblems(certificate, { ...pay, ...bad })).join("; "), about);
}

// asking Verfy Cloud: only a clear yes in time is a yes. The clock is set to when the certificate was good
const real = Date.now;
Date.now = () => Date.parse(now);
try {
  const ask = (fetch, extra = {}) => checkCoverage({ certificate, ...pay, now: undefined, fetch, ...extra });
  const says = (body, status = 200) => async () => ({ status, json: async () => body });
  assert.deepEqual(await ask(says({ id: certificate.id, covered: true })), { covered: true, why: null });
  assert.deepEqual(await ask(says({ id: certificate.id, covered: false, why: "used" })), { covered: false, why: "used" });
  assert.equal((await ask(says({ id: "cov_other", covered: true }))).covered, false);
  assert.equal((await ask(says({ id: certificate.id, covered: true }, 500))).covered, false);
  assert.equal((await ask(says({ id: certificate.id, covered: "true" }))).covered, false);
  assert.equal((await ask(async () => { throw new Error("offline"); })).covered, false);
  const slow = (_url, { signal }) => new Promise((resolve, reject) => {
    const t = setTimeout(() => resolve({ status: 200, json: async () => ({ id: certificate.id, covered: true }) }), 2000);
    signal.addEventListener("abort", () => { clearTimeout(t); reject(new Error("aborted")); });
  });
  const started = performance.now();
  assert.deepEqual(await ask(slow), { covered: false, why: "no answer in time" });
  assert.ok(performance.now() - started < 1000);
  let called = false;
  assert.equal((await ask(async () => { called = true; }, { amount: 7000 })).covered, false);
  assert.equal(called, false); // what is wrong offline is not asked about
} finally {
  Date.now = real;
}
console.log(`guarantee: ${v.cases.length} vectors and the certificate checks passed`);
