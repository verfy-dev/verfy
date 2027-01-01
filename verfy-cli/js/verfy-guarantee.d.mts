/** Checking a guarantee offline: the same rules and answers as the Python library (docs/spec/guarantee.md). */

export const POLICY: "verfy.refund-policy/1";
export const LOSS: "verfy.loss/1";
export const GUARANTEE: "verfy.guarantee/1";
export const COVERAGE: "verfy.coverage/1";
export const ENGINE: "verfy.reconcile/1";
export const HARM: readonly string[];
export const STATES: readonly string[];
export const RULES: Readonly<Record<string, string>>;

/** Raw 32 bytes, or the same in base64url. */
export type PublicKey = Uint8Array | string;
export type Time = Date | number | string;

export interface Guarantee {
  v: "verfy.guarantee/1";
  id: string;
  issuer: string;
  issuer_public: string;
  pays: "issuer";
  agent_kid: string;
  agent_public: string;
  coverage_kid: string;
  coverage_public: string;
  config_sha256: string;
  action: string;
  covers: string[];
  currency: string;
  per_event_max: number;
  exposure_max: number;
  stop_loss: number;
  claim_window_days: number;
  policy_sha256: string;
  engine: string;
  from: string;
  until: string;
  temporary?: string;
  kid: string;
  sig: string;
}

export interface Certificate {
  v: "verfy.coverage/1";
  id: string;
  agent_kid: string;
  action: string;
  amount: number;
  currency: string;
  covered: boolean;
  why: string | null;
  terms: string | null;
  terms_sha256: string | null;
  at: string;
  until: string;
  kid: string;
  sig: string;
}

export interface Decision {
  verdict: "pay" | "refuse";
  payable: number;
  currency: string | null;
  rule: string;
  why: string;
}

export function canonical(value: unknown): string;
export function digest(value: unknown): Promise<string>;
export function keyId(publicKey: PublicKey): Promise<string>;
export function signedBy(doc: unknown, publicKey: PublicKey): Promise<boolean>;
export function guaranteeProblems(doc: unknown, issuerPublic?: PublicKey): Promise<string[]>;
export function lossProblems(doc: unknown, publicKey?: PublicKey): Promise<string[]>;
export function certificateProblems(
  cert: unknown,
  opts?: { terms?: unknown; coveragePublic?: PublicKey; amount?: number; currency?: string; agentKid?: string; now?: Time },
): Promise<string[]>;
export function checkCoverage(opts: {
  certificate: Certificate;
  terms?: unknown;
  amount?: number;
  currency?: string;
  agentKid?: string;
  coveragePublic?: PublicKey;
  /** Verfy Cloud's address; https://verfy.dev unless you name another */
  url?: string;
  /** No answer within this long means not covered; 300 unless you say otherwise */
  timeoutMs?: number;
  fetch?: typeof fetch;
}): Promise<{ covered: boolean; why: string | null }>;
export function decide(
  record: unknown,
  terms: unknown,
  cert: unknown,
  intent: unknown,
  opts?: { issuerPublic?: PublicKey; coveragePublic?: PublicKey; claimedAt?: Time },
): Promise<Decision>;
