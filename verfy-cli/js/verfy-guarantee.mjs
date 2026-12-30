/**
 * Checking a guarantee offline, in JavaScript (0.84.0): the same files, rules and answers as src/verfy/guarantee.py.
 *
 *   verfy.guarantee/1   the promise, signed by the company that pays
 *   verfy.coverage/1    "yes, this payment is covered", signed by the coverage key the promise names
 *   verfy.receipt/1     the receipt written before the payment, signed by the agent; it names the certificate
 *   verfy.loss/1        what the payment lost: paid minus due, signed by the agent's key
 *
 * No dependencies: Web Crypto only (Node 20 or newer, Deno, Bun, Cloudflare Workers and today's browsers).
 *
 *   import { checkCoverage, decide } from "./verfy-guarantee.mjs"; // copy this file next to yours
 *   const { covered, why } = await checkCoverage({ certificate, terms, amount: 4999, currency: "usd", agentKid });
 *   if (!covered) return refuse(why);           // no answer within 300 ms means not covered
 *
 * The formats are in docs/spec/ (guarantee.md, coverage.md, loss.md); tests/fixtures/guarantee.json holds the vectors
 * both implementations are tested against.
 */

export const POLICY = "verfy.refund-policy/1";
export const LOSS = "verfy.loss/1";
export const GUARANTEE = "verfy.guarantee/1";
export const COVERAGE = "verfy.coverage/1";
export const ENGINE = "verfy.reconcile/1";
export const HARM = Object.freeze(["over_refund", "duplicate", "no_request", "out_of_window", "not_returned", "amount_mismatch"]);
export const STATES = Object.freeze(["open", "confirmed", "rejected", "recovered"]);
export const RULES = Object.freeze({
  G1: "the guarantee is signed by the company that gives it",
  G2: "the certificate was given under this guarantee, and says covered",
  G3: "the receipt is this agent's, and names this certificate",
  G4: "the payment was made while the certificate was good",
  G5: "no more was paid than the certificate covers",
  G6: "the loss record belongs to this receipt, and is confirmed",
  G7: "policy, engine and currency are the ones promised",
  G8: "the loss is what was paid minus the most that was due",
  G9: "this kind of mistake is covered",
  G10: "the claim came in time",
  G0: "it is paid: the smallest of the loss, the limit per mistake and the certificate",
});

const HASH = /^sha256:[0-9a-f]{64}$/;
const TIME = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\.[0-9]{1,3})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])$/;
const KEY = /^[A-Za-z0-9_-]{43}$/;
const SIG = /^[A-Za-z0-9_-]{86}$/;
const CURRENCY = /^[a-z]{3}$/;
const DAY = 86_400_000;
const SKEW = 60_000;
const enc = new TextEncoder();

// ---------------------------------------------------------------- bytes, hashes, signatures

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const has = (o, k) => isObject(o) && Object.prototype.hasOwnProperty.call(o, k);

/** A field that must be there; reading one that is not is an error, never `undefined`. */
function at(o, ...path) {
  for (const k of path) {
    if (!has(o, k)) throw new Error(`no ${k}`);
    o = o[k];
  }
  return o;
}

/** Canonical JSON, the bytes Verfy hashes and signs (docs/spec/receipt.md). */
export function canonical(v) {
  if (v === null || v === true || v === false) return String(v);
  if (typeof v === "number") {
    if (!Number.isFinite(v)) throw new Error("NaN and Infinity cannot be signed");
    return Object.is(v, -0) ? "0" : JSON.stringify(v);
  }
  if (typeof v === "string") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  if (isObject(v)) return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canonical(v[k])).join(",") + "}";
  throw new Error("cannot canonicalize " + typeof v);
}

const hex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
export const digest = async (v) => "sha256:" + hex(await crypto.subtle.digest("SHA-256", enc.encode(canonical(v))));

function unb64u(text, shape) {
  if (typeof text !== "string" || !shape.test(text)) throw new Error("not base64url");
  return Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
}
const b64u = (bytes) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

/** The id of an Ed25519 public key (32 raw bytes, or base64url). */
export async function keyId(publicKey) {
  const raw = typeof publicKey === "string" ? unb64u(publicKey, KEY) : publicKey;
  return "atl_" + hex(await crypto.subtle.digest("SHA-256", raw)).slice(0, 16);
}

/** The document is signed with this key, and says so. */
export async function signedBy(doc, publicKey) {
  try {
    const raw = typeof publicKey === "string" ? unb64u(publicKey, KEY) : publicKey;
    if (!isObject(doc) || raw.length !== 32 || doc.kid !== (await keyId(raw))) return false;
    const { sig, ...body } = doc;
    const key = await crypto.subtle.importKey("raw", raw, { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, unb64u(sig, SIG), enc.encode(canonical(body)));
  } catch {
    return false; // what cannot be read is not signed
  }
}

/** The key a guarantee carries, when it is the one its key id names. */
async function carried(doc, name, kid) {
  const pub = at(doc, name);
  if ((await keyId(pub)) !== at(doc, kid)) throw new Error(`${name} is not the key ${doc[kid]}`);
  return pub;
}

const asText = (key) => (typeof key === "string" ? key : b64u(key));
const whole = (v, least = 0) => typeof v === "number" && Number.isSafeInteger(v) && v >= least;

function when(text) {
  const m = typeof text === "string" ? TIME.exec(text) : null;
  if (!m) throw new Error("not a time");
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  // Date rolls 30 February over to March; a time that is not on the calendar is not a time
  const day = new Date(Date.UTC(2000, 0, 1));
  day.setUTCFullYear(y, mo - 1, d);
  if (y < 1 || day.getUTCMonth() !== mo - 1 || day.getUTCDate() !== d) throw new Error("not a time");
  const t = Date.parse(text);
  if (Number.isNaN(t)) throw new Error("not a time");
  return t;
}
const ms = (v) => (v === undefined || v === null ? Date.now() : v instanceof Date ? v.getTime() : typeof v === "number" ? v : when(v));

// ---------------------------------------------------------------- the promise

const FIELDS = ["v", "id", "issuer", "issuer_public", "pays", "agent_kid", "agent_public", "coverage_kid", "coverage_public", "config_sha256", "action", "covers",
  "currency", "per_event_max", "exposure_max", "stop_loss", "claim_window_days", "policy_sha256", "engine", "from", "until", "kid", "sig"];

/** What keeps this from being a guarantee; an empty list when nothing does. `issuerPublic`: the company's key as you
 * know it from elsewhere; without it, this says only that the holder of the key inside signed it. */
export async function guaranteeProblems(doc, issuerPublic) {
  if (!isObject(doc) || doc.v !== GUARANTEE) return [`not a guarantee (${GUARANTEE})`];
  const missing = FIELDS.filter((f) => !has(doc, f));
  if (missing.length) return ["missing field(s): " + missing.sort().join(", ")];
  const out = [];
  const extra = Object.keys(doc).filter((k) => !FIELDS.includes(k) && k !== "temporary");
  if (extra.length) out.push("unknown field(s): " + extra.sort().join(", "));
  if (!(typeof doc.issuer === "string" && doc.issuer.trim() && [...doc.issuer.trim()].length <= 200)) out.push("issuer is the company's name");
  if (doc.pays !== "issuer") out.push("pays must be issuer: the company that signs is the one that pays");
  let inside = null;
  for (const [pub, kid] of [["agent_public", "agent_kid"], ["coverage_public", "coverage_kid"], ["issuer_public", "kid"]]) {
    try {
      const key = await carried(doc, pub, kid);
      if (pub === "issuer_public") inside = key;
    } catch {
      out.push(`${pub} is not the key that ${kid} names`);
    }
  }
  for (const f of ["config_sha256", "policy_sha256"]) if (!(typeof doc[f] === "string" && HASH.test(doc[f]))) out.push(`${f} is not a sha256: hash`);
  if (!(Array.isArray(doc.covers) && doc.covers.length && doc.covers.every((k) => HARM.includes(k)) && new Set(doc.covers).size === doc.covers.length)) out.push("covers is a list of: " + HARM.join(", "));
  if (!(typeof doc.currency === "string" && CURRENCY.test(doc.currency))) out.push("currency is a three-letter lowercase code");
  if (!(whole(doc.per_event_max, 1) && whole(doc.exposure_max, 1) && whole(doc.stop_loss, 1))) out.push("per_event_max, exposure_max and stop_loss are whole amounts above 0");
  else if (doc.per_event_max > doc.exposure_max) out.push("exposure_max is at least per_event_max");
  if (!(whole(doc.claim_window_days, 1) && doc.claim_window_days <= 365)) out.push("claim_window_days is from 1 to 365");
  if (doc.engine !== ENGINE) out.push(`engine must be ${ENGINE}`);
  try {
    if (!(when(doc.from) < when(doc.until))) out.push("until is after from");
  } catch {
    out.push("from and until are times such as 2027-01-01T00:00:00Z");
  }
  const signer = issuerPublic ?? inside;
  if (!signer || !(await signedBy(doc, signer))) out.push("the guarantee's signature does not check out");
  return out;
}

// ---------------------------------------------------------------- the certificate

/** Why a certificate does not cover a payment about to be made, checked offline; an empty list when it does. Whether it
 * was used already only Verfy Cloud knows (`checkCoverage`). */
export async function certificateProblems(cert, { terms, coveragePublic, amount, currency, agentKid, now } = {}) {
  if (!isObject(cert) || cert.v !== COVERAGE) return [`not a coverage certificate (${COVERAGE})`];
  const out = [];
  let key = coveragePublic ? asText(coveragePublic) : null;
  if (terms !== undefined && terms !== null) {
    const bad = await guaranteeProblems(terms);
    if (bad.length) return bad.map((p) => "guarantee: " + p);
    if (key && key !== terms.coverage_public) out.push("the guarantee names another coverage key");
    key = terms.coverage_public;
    if (cert.terms_sha256 !== (await digest(terms)) || cert.terms !== terms.id) out.push("the certificate was given under another guarantee");
  }
  if (!key) out.push("no coverage key to check the certificate with");
  else if (!(await signedBy(cert, key))) out.push("the certificate's signature does not check out");
  if (cert.covered !== true) out.push(`not covered: ${typeof cert.why === "string" && cert.why ? cert.why : "no reason given"}`);
  try {
    const t = ms(now);
    if (!(when(cert.at) - SKEW <= t && t < when(cert.until))) out.push("the certificate is not in force now");
  } catch {
    out.push("the certificate has no readable times");
  }
  if (amount !== undefined && !(whole(cert.amount, 1) && whole(amount, 1) && amount <= cert.amount)) out.push("the certificate covers less than this amount");
  if (currency !== undefined && cert.currency !== currency) out.push("the certificate is in another currency");
  if (agentKid !== undefined && cert.agent_kid !== agentKid) out.push("the certificate is for another agent");
  return out;
}

/**
 * For a shop or another agent, before it accepts an agent's payment: the certificate offline, and then whether it is
 * still live in Verfy Cloud. Anything else than a clear yes within `timeoutMs` is "not covered".
 */
export async function checkCoverage({ certificate, terms, amount, currency, agentKid, coveragePublic, url = "https://verfy.dev", timeoutMs = 300, fetch: get = globalThis.fetch } = {}) {
  const no = (why) => ({ covered: false, why });
  let timer;
  try {
    const bad = await certificateProblems(certificate, { terms, amount, currency, agentKid, coveragePublic });
    if (bad.length) return no(bad[0]);
    const stop = new AbortController();
    const late = new Promise((resolve) => {
      timer = setTimeout(() => {
        resolve(no("no answer in time"));
        stop.abort();
      }, timeoutMs);
    });
    const asked = (async () => {
      const res = await get(`${url}/api/v1/coverage/check`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ certificate }), signal: stop.signal, redirect: "error" });
      const said = await res.json();
      if (res.status !== 200 || !isObject(said) || said.id !== certificate.id) return no("no readable answer");
      return said.covered === true ? { covered: true, why: null } : no(typeof said.why === "string" ? said.why : "not covered");
    })();
    return await Promise.race([asked, late]);
  } catch {
    return no("no answer");
  } finally {
    clearTimeout(timer);
  }
}

// ---------------------------------------------------------------- pay or refuse

/** What is wrong with a loss record; an empty list when nothing is. */
export async function lossProblems(doc, publicKey) {
  if (!isObject(doc) || doc.v !== LOSS) return [`not a loss record (${LOSS})`];
  const out = [];
  if (!STATES.includes(doc.state)) out.push("state is one of " + STATES.join(", "));
  if (!HARM.includes(doc.kind)) out.push("kind is one of " + HARM.join(", "));
  for (const f of ["due_min", "due_max", "paid", "loss"]) if (!whole(doc[f])) out.push(`${f} is not a whole amount`);
  if (!out.length && doc.loss !== Math.max(0, doc.paid - doc.due_max)) out.push("the loss is not what was paid minus the most that was due");
  for (const f of ["receipt_sha256", "policy_sha256"]) if (!(typeof doc[f] === "string" && HASH.test(doc[f]))) out.push(`${f} is not a sha256: hash`);
  if (publicKey !== undefined && !(await signedBy(doc, publicKey))) out.push("the loss record's signature does not check out");
  return out;
}

async function verifyReceipt(receipt, publicKey) {
  return isObject(receipt) && receipt.v === "verfy.receipt/1" && (await signedBy(receipt, publicKey));
}

/**
 * `{ verdict: "pay" | "refuse", payable, currency, rule, why }` by rules G1 to G10, in this order; the first that does
 * not hold decides. `issuerPublic` and `coveragePublic` are those keys as you know them from elsewhere (the company's
 * site, /.well-known/verfy-keys.json). What was checked when the certificate was given (dates, configuration, limits)
 * is not asked again: a yes is never taken back.
 */
export async function decide(record, terms, cert, intent, { issuerPublic, coveragePublic, claimedAt } = {}) {
  const claimed = ms(claimedAt);
  const args = () => at(intent, "action", "args");
  const agentKey = () => carried(terms, "agent_public", "agent_kid");
  const rules = [
    ["G1", async () => (await guaranteeProblems(terms, issuerPublic)).length === 0],
    ["G2", async () => {
      const pub = await carried(terms, "coverage_public", "coverage_kid");
      return (!coveragePublic || asText(coveragePublic) === pub) && at(cert, "v") === COVERAGE && (await signedBy(cert, pub)) && at(cert, "terms") === terms.id
        && at(cert, "terms_sha256") === (await digest(terms)) && at(cert, "covered") === true && at(cert, "agent_kid") === terms.agent_kid
        && at(cert, "currency") === terms.currency && whole(at(cert, "amount"), 1);
    }],
    ["G3", async () => (await verifyReceipt(intent, await agentKey())) && at(intent, "action", "kind") === "payment" && at(intent, "outcome", "status") === "pending"
      && !has(intent.outcome, "of") && at(args(), "cover") === at(cert, "id")],
    ["G4", () => when(at(cert, "at")) - SKEW <= when(at(intent, "issued_at")) && when(intent.issued_at) <= when(at(cert, "until"))],
    ["G5", () => whole(at(args(), "amount_minor"), 1) && args().amount_minor <= cert.amount && at(args(), "currency") === cert.currency],
    ["G6", async () => at(record, "v") === LOSS && (await signedBy(record, await agentKey())) && at(record, "state") === "confirmed" && at(record, "receipt") === at(intent, "id")
      && at(record, "receipt_sha256") === (await digest(intent))],
    ["G7", () => at(record, "policy_sha256") === terms.policy_sha256 && at(record, "engine") === terms.engine && at(record, "currency") === terms.currency],
    ["G8", () => ["paid", "due_min", "due_max", "loss"].every((k) => whole(at(record, k))) && record.due_min <= record.due_max && record.loss === record.paid - record.due_max && record.loss > 0],
    ["G9", () => terms.covers.includes(at(record, "kind"))],
    ["G10", () => claimed - when(intent.issued_at) <= terms.claim_window_days * DAY],
  ];
  const currency = isObject(terms) && terms.currency !== undefined ? terms.currency : null;
  for (const [rule, holds] of rules) {
    let ok = false;
    try {
      ok = (await holds()) === true;
    } catch {
      ok = false; // what cannot be read does not hold
    }
    if (!ok) return { verdict: "refuse", payable: 0, currency, rule, why: `does not hold: ${RULES[rule]}` };
  }
  return { verdict: "pay", payable: Math.min(record.loss, terms.per_event_max, cert.amount), currency, rule: "G0", why: RULES.G0 };
}
