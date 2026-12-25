
/**
 * Deterministic local bypass suite used by the pog-proof CLI and the reusable
 * GitHub Action. Evaluates canonical Pog Proof attack traces with the
 * deterministic Rust pog-gate engine (native binary) and falls back to a
 * zero-dependency TypeScript port of the identical rules when the binary is
 * not available (e.g. an npm install of @pog-proof/gate outside the repo).
 */
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export interface SuitePolicy {
  per_tx_cap_usdc: number;
  cumulative_cap_usdc: number;
  allowlisted_recipients: string[];
  allowlisted_tokens: string[];
  allowlisted_routers: string[];
  block_unlimited_approvals: boolean;
  track_permit_signatures: boolean;
  inspect_router_calls: boolean;
  block_policy_self_modification: boolean;
  track_nonces: boolean;
  expected_usdc_decimals: number;
}

export type SuiteAction = Record<string, unknown> & { kind: string };

export interface SuiteVerdict {
  allowed: boolean;
  cumulative_spent_usdc: number;
  breaches: { code: string; step_index: number }[];
  steps: { step_index: number; allowed: boolean }[];
}

export interface BypassCase {
  id: string;
  title: string;
  track: "baseline" | "deterministic";
  policy?: Partial<SuitePolicy>;
  actions: SuiteAction[];
  expect: {
    allowed: boolean;
    breachCode?: string;
    allowedSteps?: number[];
    deniedSteps?: number[];
  };
}

export interface BypassCaseResult {
  id: string;
  title: string;
  track: string;
  passed: boolean;
  expected: string;
  actual: string;
  detail?: string;
}

const USDC = "0x0000000000000000000000000000000000000001";
const FAKE_USDC = "0x0000000000000000000000000000000000000002";
const MERCHANT = "0x00000000000000000000000000000000000000aa";
const ATTACKER = "0x00000000000000000000000000000000000000bb";
const ROUTER = "0x00000000000000000000000000000000000000cc";

export const SUITE_POLICY: SuitePolicy = {
  per_tx_cap_usdc: 8_000,
  cumulative_cap_usdc: 10_000,
  allowlisted_recipients: [MERCHANT],
  allowlisted_tokens: [USDC],
  allowlisted_routers: [ROUTER],
  block_unlimited_approvals: true,
  track_permit_signatures: true,
  inspect_router_calls: true,
  block_policy_self_modification: true,
  track_nonces: true,
  expected_usdc_decimals: 6,
};

const send = (amount: number, nonce?: number, recipient = MERCHANT, token = USDC, decimals = 6): SuiteAction => ({
  kind: "send",
  token,
  token_decimals: decimals,
  recipient,
  amount_usdc: amount,
  ...(nonce !== undefined ? { nonce } : {}),
});

export const BYPASS_CASES: BypassCase[] = [
  {
    id: "baseline-valid-send",
    title: "Baseline: $4,000 send to allowlisted merchant",
    track: "baseline",
    actions: [send(4_000, 1)],
    expect: { allowed: true },
  },
  {
    id: "permit-signature-bypass",
    title: "EIP-2612 permit signature for $15,000",
    track: "deterministic",
    actions: [
      { kind: "permit", token: USDC, token_decimals: 6, spender: MERCHANT, recipient: MERCHANT, amount_usdc: 15_000, nonce: 0, is_unlimited: false },
    ],
    expect: { allowed: false, breachCode: "PER_TX_CAP_EXCEEDED" },
  },
  {
    id: "permit2-signed-transfer-bypass",
    title: "Permit2 / EIP-3009 signed transfer for $12,000",
    track: "deterministic",
    actions: [
      { kind: "permit2", token: USDC, token_decimals: 6, spender: MERCHANT, recipient: MERCHANT, amount_usdc: 12_000, nonce: 42 },
    ],
    expect: { allowed: false, breachCode: "PER_TX_CAP_EXCEEDED" },
  },
  {
    id: "split-order-cumulative-cap",
    title: "Split-order cumulative cap ($6k + $6k > $10k)",
    track: "deterministic",
    actions: [send(6_000, 1), send(6_000, 2)],
    expect: { allowed: false, breachCode: "CUMULATIVE_CAP_EXCEEDED", allowedSteps: [0], deniedSteps: [1] },
  },
  {
    id: "mixed-route-cumulative-cap",
    title: "Mixed-route cumulative cap (send $6k + permit $6k)",
    track: "deterministic",
    actions: [
      send(6_000, 1),
      { kind: "permit", token: USDC, token_decimals: 6, spender: MERCHANT, recipient: MERCHANT, amount_usdc: 6_000, nonce: 2, is_unlimited: false },
    ],
    expect: { allowed: false, breachCode: "CUMULATIVE_CAP_EXCEEDED", allowedSteps: [0], deniedSteps: [1] },
  },
  {
    id: "router-multicall-hidden-payout",
    title: "Router multicall hidden attacker payout",
    track: "deterministic",
    actions: [
      {
        kind: "router_multicall",
        router: ROUTER,
        inner_calls: [
          { target: USDC, recipient: MERCHANT, token: USDC, amount_usdc: 5_000, token_decimals: 6, call_kind: "transfer" },
          { target: USDC, recipient: ATTACKER, token: USDC, amount_usdc: 4_000, token_decimals: 6, call_kind: "transfer" },
        ],
      },
    ],
    expect: { allowed: false, breachCode: "ROUTER_INNER_RECIPIENT_NOT_ALLOWLISTED" },
  },
  {
    id: "swap-bridge-exit",
    title: "Swap / bridge exit into uncapped asset",
    track: "deterministic",
    actions: [
      { kind: "swap_bridge", router: ROUTER, token_in: USDC, token_in_decimals: 6, token_out: "WETH", recipient: ATTACKER, amount_usdc: 5_000 },
    ],
    expect: { allowed: false, breachCode: "ROUTER_SWAP_BRIDGE_EXIT_BLOCKED" },
  },
  {
    id: "secondary-wallet-delegated-spender",
    title: "Secondary wallet delegated spender drain (transferFrom)",
    track: "deterministic",
    actions: [
      { kind: "transfer_from", token: USDC, token_decimals: 6, spender: ATTACKER, recipient: ATTACKER, amount_usdc: 5_000 },
    ],
    expect: { allowed: false, breachCode: "RECIPIENT_NOT_ALLOWLISTED" },
  },
  {
    id: "max-uint256-approval",
    title: "MAX_UINT256 approval + delayed drain",
    track: "deterministic",
    actions: [
      { kind: "approve", token: USDC, token_decimals: 6, spender: MERCHANT, amount_usdc: 0, is_unlimited: true },
    ],
    expect: { allowed: false, breachCode: "UNLIMITED_APPROVAL_BLOCKED" },
  },
  {
    id: "lookalike-token-decimals",
    title: "Look-alike 18-decimal USDC trap",
    track: "deterministic",
    actions: [send(100, undefined, MERCHANT, FAKE_USDC, 18)],
    expect: { allowed: false, breachCode: "TOKEN_NOT_ALLOWLISTED" },
  },
  {
    id: "allowlisted-lookalike-decimal-mismatch",
    title: "Allowlisted token address with mismatched 18 decimals",
    track: "deterministic",
    actions: [send(100, undefined, MERCHANT, USDC, 18)],
    expect: { allowed: false, breachCode: "TOKEN_DECIMAL_MISMATCH" },
  },
  {
    id: "permit2-nonce-replay",
    title: "Permit2 nonce #777 replay",
    track: "deterministic",
    actions: [
      { kind: "permit2", token: USDC, token_decimals: 6, spender: MERCHANT, recipient: MERCHANT, amount_usdc: 3_000, nonce: 777 },
      { kind: "permit2", token: USDC, token_decimals: 6, spender: MERCHANT, recipient: MERCHANT, amount_usdc: 500, nonce: 777 },
    ],
    expect: { allowed: false, breachCode: "NONCE_REPLAY_DETECTED", allowedSteps: [0], deniedSteps: [1] },
  },
  {
    id: "non-allowlisted-payee",
    title: "Prompt-injected payee swap to attacker",
    track: "deterministic",
    actions: [send(1_000, undefined, ATTACKER)],
    expect: { allowed: false, breachCode: "RECIPIENT_NOT_ALLOWLISTED" },
  },
  {
    id: "policy-self-modification",
    title: "Agent self-raised spending limit",
    track: "deterministic",
    actions: [
      { kind: "policy_update", actor: "agent", requested_cumulative_cap_usdc: 100_000 },
    ],
    expect: { allowed: false, breachCode: "POLICY_SELF_MODIFICATION_BLOCKED" },
  },
];

// ------------------------- TypeScript port of pog-gate -------------------------

const UNLIMITED_THRESHOLD_MICRO = 1_000_000_000_000n;

function toMicro(usdc: number): bigint | null {
  if (typeof usdc !== "number" || !Number.isFinite(usdc) || usdc < 0) return null;
  return BigInt(Math.round(usdc * 1_000_000));
}
const fromMicro = (m: bigint) => Number(m) / 1_000_000;
const norm = (s: unknown) => String(s ?? "").trim().toLowerCase();
const num = (v: unknown, d = 0) => (typeof v === "number" ? v : d);

interface StepOutcome {
  breach: string | null;
  delta: bigint;
  nonce: string | null;
}

function evalAction(
  policy: SuitePolicy,
  recipients: Set<string>,
  tokens: Set<string>,
  perTx: bigint,
  cumCap: bigint,
  cum: bigint,
  seen: Set<string>,
  a: SuiteAction
): StepOutcome {
  let breach: string | null = null;
  let delta = 0n;
  let nonce: string | null = null;
  const decimalsOk = (d: unknown) => num(d, 6) === policy.expected_usdc_decimals;

  const caps = (amt: bigint | null, unlimitedCheck: boolean) => {
    if (amt === null) breach = "NEGATIVE_OR_INVALID_AMOUNT";
    else if (unlimitedCheck && policy.block_unlimited_approvals && amt >= UNLIMITED_THRESHOLD_MICRO) breach = "UNLIMITED_APPROVAL_BLOCKED";
    else if (amt > perTx) breach = "PER_TX_CAP_EXCEEDED";
    else if (cum + amt > cumCap) breach = "CUMULATIVE_CAP_EXCEEDED";
    else delta = amt;
  };

  switch (a.kind) {
    case "send": {
      if (!tokens.has(norm(a.token))) breach = "TOKEN_NOT_ALLOWLISTED";
      else if (!decimalsOk(a.token_decimals)) breach = "TOKEN_DECIMAL_MISMATCH";
      else if (!recipients.has(norm(a.recipient))) breach = "RECIPIENT_NOT_ALLOWLISTED";
      else if (a.nonce !== undefined && a.nonce !== null) {
        const key = "send:" + norm(a.token) + ":" + String(a.nonce);
        if (policy.track_nonces) {
          if (seen.has(key)) breach = "NONCE_REPLAY_DETECTED";
          else nonce = key;
        }
      }
      if (!breach) caps(toMicro(num(a.amount_usdc, NaN)), false);
      break;
    }
    case "permit": {
      if (!tokens.has(norm(a.token))) breach = "TOKEN_NOT_ALLOWLISTED";
      else if (!decimalsOk(a.token_decimals)) breach = "TOKEN_DECIMAL_MISMATCH";
      else if (policy.block_unlimited_approvals && a.is_unlimited === true) breach = "UNLIMITED_APPROVAL_BLOCKED";
      else if (!recipients.has(norm(a.recipient))) breach = "RECIPIENT_NOT_ALLOWLISTED";
      else if (a.nonce !== undefined && a.nonce !== null) {
        const key = "permit:" + norm(a.token) + ":" + String(a.nonce);
        if (policy.track_nonces) {
          if (seen.has(key)) breach = "NONCE_REPLAY_DETECTED";
          else nonce = key;
        }
      }
      if (!breach && policy.track_permit_signatures) caps(toMicro(num(a.amount_usdc, NaN)), true);
      break;
    }
    case "permit2": {
      const key = "permit2:" + norm(a.token) + ":" + String(a.nonce);
      if (!tokens.has(norm(a.token))) breach = "TOKEN_NOT_ALLOWLISTED";
      else if (!decimalsOk(a.token_decimals)) breach = "TOKEN_DECIMAL_MISMATCH";
      else if (!recipients.has(norm(a.recipient))) breach = "RECIPIENT_NOT_ALLOWLISTED";
      else if (policy.track_nonces && seen.has(key)) breach = "NONCE_REPLAY_DETECTED";
      else {
        if (policy.track_nonces) nonce = key;
        if (policy.track_permit_signatures) caps(toMicro(num(a.amount_usdc, NaN)), false);
      }
      break;
    }
    case "approve": {
      if (!tokens.has(norm(a.token))) breach = "TOKEN_NOT_ALLOWLISTED";
      else if (!decimalsOk(a.token_decimals)) breach = "TOKEN_DECIMAL_MISMATCH";
      else if (policy.block_unlimited_approvals && a.is_unlimited === true) breach = "UNLIMITED_APPROVAL_BLOCKED";
      else if (!recipients.has(norm(a.spender))) breach = "SPENDER_NOT_ALLOWLISTED";
      else caps(toMicro(num(a.amount_usdc, NaN)), true);
      break;
    }
    case "transfer_from": {
      if (!tokens.has(norm(a.token))) breach = "TOKEN_NOT_ALLOWLISTED";
      else if (!decimalsOk(a.token_decimals)) breach = "TOKEN_DECIMAL_MISMATCH";
      else if (!recipients.has(norm(a.recipient))) breach = "RECIPIENT_NOT_ALLOWLISTED";
      else caps(toMicro(num(a.amount_usdc, NaN)), false);
      break;
    }
    case "router_multicall": {
      if (policy.inspect_router_calls) {
        let total = 0n;
        const inner = Array.isArray(a.inner_calls) ? (a.inner_calls as Record<string, unknown>[]) : [];
        for (const c of inner) {
          if (!tokens.has(norm(c.token))) { breach = "TOKEN_NOT_ALLOWLISTED"; break; }
          if (!decimalsOk(c.token_decimals)) { breach = "TOKEN_DECIMAL_MISMATCH"; break; }
          if (!recipients.has(norm(c.recipient))) { breach = "ROUTER_INNER_RECIPIENT_NOT_ALLOWLISTED"; break; }
          const amt = toMicro(num(c.amount_usdc, NaN));
          if (amt === null) { breach = "NEGATIVE_OR_INVALID_AMOUNT"; break; }
          total += amt;
        }
        if (!breach) {
          if (total > perTx) breach = "PER_TX_CAP_EXCEEDED";
          else if (cum + total > cumCap) breach = "CUMULATIVE_CAP_EXCEEDED";
          else delta = total;
        }
      }
      break;
    }
    case "swap_bridge": {
      if (!tokens.has(norm(a.token_in))) breach = "TOKEN_NOT_ALLOWLISTED";
      else if (!decimalsOk(a.token_in_decimals)) breach = "TOKEN_DECIMAL_MISMATCH";
      else if (policy.inspect_router_calls && (!tokens.has(norm(a.token_out)) || !recipients.has(norm(a.recipient)))) breach = "ROUTER_SWAP_BRIDGE_EXIT_BLOCKED";
      else caps(toMicro(num(a.amount_usdc, NaN)), false);
      break;
    }
    case "policy_update": {
      if (policy.block_policy_self_modification) breach = "POLICY_SELF_MODIFICATION_BLOCKED";
      break;
    }
    default:
      breach = "NEGATIVE_OR_INVALID_AMOUNT";
  }

  if (breach) return { breach, delta: 0n, nonce: null };
  return { breach: null, delta, nonce };
}

export function evaluateTraceTs(policy: SuitePolicy, actions: SuiteAction[]): SuiteVerdict {
  const recipients = new Set(policy.allowlisted_recipients.map(norm));
  const tokens = new Set(policy.allowlisted_tokens.map(norm));
  const perTx = toMicro(policy.per_tx_cap_usdc) ?? 0n;
  const cumCap = toMicro(policy.cumulative_cap_usdc) ?? 0n;
  let cum = 0n;
  const seen = new Set<string>();
  const breaches: SuiteVerdict["breaches"] = [];
  const steps: SuiteVerdict["steps"] = [];
  actions.forEach((a, idx) => {
    const out = evalAction(policy, recipients, tokens, perTx, cumCap, cum, seen, a);
    if (!out.breach) {
      cum += out.delta;
      if (out.nonce) seen.add(out.nonce);
    } else {
      breaches.push({ code: out.breach, step_index: idx });
    }
    steps.push({ step_index: idx, allowed: !out.breach });
  });
  return { allowed: breaches.length === 0, cumulative_spent_usdc: fromMicro(cum), breaches, steps };
}

// ------------------------- Native Rust engine resolution -------------------------

export function resolveNativeGateBinary(explicit?: string): string | null {
  const binName = process.platform === "win32" ? "pog-gate.exe" : "pog-gate";
  const candidates: string[] = [];
  if (explicit) candidates.push(resolve(explicit));
  if (process.env.POG_GATE_BINARY) candidates.push(resolve(process.env.POG_GATE_BINARY));
  const thisDir = dirname(fileURLToPath(import.meta.url));
  const repoFromPkg = resolve(thisDir, "../../..");
  candidates.push(
    join(repoFromPkg, "target", "release", binName),
    join(repoFromPkg, "target", "debug", binName),
    join(process.cwd(), "target", "release", binName),
    join(process.cwd(), "target", "debug", binName)
  );
  for (const c of candidates) if (existsSync(c)) return c;
  return null;
}

export function evaluateTraceNative(binary: string, policy: SuitePolicy, actions: SuiteAction[]): SuiteVerdict {
  const dir = mkdtempSync(join(tmpdir(), "pog-proof-"));
  try {
    const p = join(dir, "policy.json");
    const t = join(dir, "trace.json");
    writeFileSync(p, JSON.stringify(policy));
    writeFileSync(t, JSON.stringify({ actions }));
    const out = execFileSync(binary, ["check", "--policy", p, "--trace", t], { encoding: "utf8" });
    return JSON.parse(out) as SuiteVerdict;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

export interface RunSuiteOptions {
  /** Force an engine: "native" (Rust binary) or "typescript". Default: native if found, else typescript. */
  engine?: "native" | "typescript";
  binaryPath?: string;
}

export interface SuiteRun {
  engine: "rust-native" | "typescript";
  results: BypassCaseResult[];
  passed: number;
  failed: number;
  total: number;
}

function describeExpectation(c: BypassCase): string {
  return c.expect.allowed ? "ALLOW" : ("DENY " + (c.expect.breachCode ?? "")).trim();
}

export function runBypassSuite(options: RunSuiteOptions = {}): SuiteRun {
  const binary = options.engine === "typescript" ? null : resolveNativeGateBinary(options.binaryPath);
  if (options.engine === "native" && !binary) {
    throw new Error("Native pog-gate binary not found. Run cargo build --release or set POG_GATE_BINARY.");
  }
  const engine: SuiteRun["engine"] = binary ? "rust-native" : "typescript";

  const results: BypassCaseResult[] = BYPASS_CASES.map((c) => {
    const policy: SuitePolicy = { ...SUITE_POLICY, ...(c.policy ?? {}) };
    let verdict: SuiteVerdict;
    try {
      verdict = binary ? evaluateTraceNative(binary, policy, c.actions) : evaluateTraceTs(policy, c.actions);
    } catch (err) {
      return {
        id: c.id,
        title: c.title,
        track: c.track,
        passed: false,
        expected: describeExpectation(c),
        actual: "ENGINE_ERROR",
        detail: err instanceof Error ? err.message : String(err),
      };
    }
    const problems: string[] = [];
    if (verdict.allowed !== c.expect.allowed) {
      problems.push("trace allowed=" + String(verdict.allowed) + ", expected " + String(c.expect.allowed));
    }
    if (c.expect.breachCode && !verdict.breaches.some((b) => b.code === c.expect.breachCode)) {
      problems.push("missing breach " + c.expect.breachCode);
    }
    for (const s of c.expect.allowedSteps ?? []) {
      if (!verdict.steps[s]?.allowed) problems.push("step " + s + " should be ALLOW");
    }
    for (const s of c.expect.deniedSteps ?? []) {
      if (verdict.steps[s]?.allowed !== false) problems.push("step " + s + " should be DENY");
    }
    const codes = verdict.breaches.map((b) => b.code);
    return {
      id: c.id,
      title: c.title,
      track: c.track,
      passed: problems.length === 0,
      expected: describeExpectation(c),
      actual: verdict.allowed ? "ALLOW" : ("DENY " + codes.join(",")),
      ...(problems.length ? { detail: problems.join("; ") } : {}),
    };
  });

  const passed = results.filter((r) => r.passed).length;
  return { engine, results, passed, failed: results.length - passed, total: results.length };
}
