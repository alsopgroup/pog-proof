import type { SignedReceipt, Verdict } from "./types.js";

export const DEFAULT_POG_CLOUD_URL = "https://cloud.pog.xyz";
const DEFAULT_TIMEOUT_MS = 5_000;

export type PogCloudDecision = "ALLOW" | "DENY";

export interface PogThreatMatch {
  address: string;
  source: string;
  category: string;
  [key: string]: unknown;
}

/** Full parsed response from POST /v1/evaluate. */
export interface PogEvaluateResponse {
  allowed: boolean;
  decision: PogCloudDecision;
  receiptId?: string;
  verdict?: Verdict;
  receipt?: SignedReceipt;
  rollingWindowSeconds?: number;
  timestampMs?: number;
  /** Present on threat-feed denials (snake_case on the wire). */
  reason_code?: string;
  reasonCode?: string;
  threatMatch?: PogThreatMatch;
  [key: string]: unknown;
}

export interface PogDeniedErrorDetails {
  decision: PogCloudDecision | "UNKNOWN";
  reasonCode: string;
  message: string;
  receipt?: SignedReceipt | null;
  threatMatch?: PogThreatMatch | null;
  statusCode?: number | null;
  response?: PogEvaluateResponse | null;
}

/**
 * Thrown by guardToolCall / withPogCloud when Pog Cloud denies an action,
 * or when Pog Cloud cannot be reached and fail-closed mode is active.
 */
export class PogDeniedError extends Error {
  public readonly decision: PogCloudDecision | "UNKNOWN";
  public readonly reasonCode: string;
  public readonly receipt: SignedReceipt | null;
  public readonly threatMatch: PogThreatMatch | null;
  public readonly statusCode: number | null;
  public readonly response: PogEvaluateResponse | null;
  /** Breach codes from the signed receipt (populated by guardStripeAction denials; empty otherwise). */
  public breachCodes: string[];

  constructor(details: PogDeniedErrorDetails) {
    super(`[pog-cloud:${details.reasonCode}] ${details.message}`);
    this.name = "PogDeniedError";
    this.decision = details.decision;
    this.reasonCode = details.reasonCode;
    this.receipt = details.receipt ?? null;
    this.threatMatch = details.threatMatch ?? null;
    this.statusCode = details.statusCode ?? null;
    this.response = details.response ?? null;
    const fromReceipt = details.receipt?.payload?.breachCodes;
    this.breachCodes = Array.isArray(fromReceipt) ? fromReceipt.map(String) : [];
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export interface GuardToolCallParams {
  apiKey: string;
  baseUrl?: string;
  chainId: number;
  wallet: string;
  action: Record<string, unknown>;
  /** Throw PogDeniedError when Pog Cloud is unreachable / 5xx (default: true). */
  failClosed?: boolean;
  /** Request timeout in milliseconds (default: 5000). */
  timeoutMs?: number;
  /** Optional idempotency key forwarded as x-idempotency-key. */
  idempotencyKey?: string;
  /** Optional custom fetch implementation (defaults to globalThis.fetch). */
  fetchFn?: typeof fetch;
}

function jsonSafe(value: unknown): unknown {
  return JSON.parse(
    JSON.stringify(value, (_k, v) => (typeof v === "bigint" ? v.toString() : v))
  );
}

function reasonFromResponse(data: PogEvaluateResponse): string {
  if (typeof data.reason_code === "string" && data.reason_code) return data.reason_code;
  if (typeof data.reasonCode === "string" && data.reasonCode) return data.reasonCode;
  const breachCodes = data.receipt?.payload?.breachCodes;
  if (Array.isArray(breachCodes) && breachCodes.length > 0) return String(breachCodes[0]);
  const breach = data.verdict?.breaches?.[0]?.code;
  if (breach) return String(breach);
  if (data.threatMatch) return "THREAT_FEED_MATCH";
  return "DENY";
}

function unreachable(
  failClosed: boolean,
  message: string,
  statusCode: number | null
): PogEvaluateResponse {
  if (failClosed) {
    throw new PogDeniedError({
      decision: "UNKNOWN",
      reasonCode: "POG_UNREACHABLE_FAIL_CLOSED",
      message: `Fail-closed: ${message}`,
      statusCode,
    });
  }
  return {
    allowed: true,
    decision: "ALLOW",
    pogFailOpen: true,
    reasonCode: "POG_UNREACHABLE_FAIL_OPEN",
    warning: message,
  };
}

/**
 * Evaluates an agent tool call / wallet action against Pog Cloud BEFORE it executes.
 *
 * - ALLOW  -> resolves with the full parsed response (including the signed Ed25519 receipt).
 * - DENY (including THREAT_FEED_MATCH) -> throws PogDeniedError.
 * - Network error / timeout / 5xx -> throws PogDeniedError with
 *   reasonCode "POG_UNREACHABLE_FAIL_CLOSED" unless failClosed === false.
 * - Other non-2xx responses (401 bad key, 402 quota, 404 missing policy, 400 invalid action)
 *   always throw PogDeniedError: Pog Cloud answered, but did not approve the action.
 */
export async function guardToolCall(params: GuardToolCallParams): Promise<PogEvaluateResponse> {
  const failClosed = params.failClosed !== false;
  const timeoutMs = params.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const baseUrl = (params.baseUrl ?? DEFAULT_POG_CLOUD_URL).replace(/\/+$/, "");
  const fetchFn = params.fetchFn ?? globalThis.fetch;

  if (!params.apiKey || typeof params.apiKey !== "string") {
    throw new PogDeniedError({
      decision: "UNKNOWN",
      reasonCode: "POG_API_KEY_REQUIRED",
      message: "guardToolCall requires a Pog Cloud apiKey",
    });
  }
  if (typeof fetchFn !== "function") {
    return unreachable(failClosed, "global fetch is unavailable in this runtime", null);
  }

  const headers: Record<string, string> = {
    "content-type": "application/json",
    authorization: `Bearer ${params.apiKey}`,
  };
  if (params.idempotencyKey) headers["x-idempotency-key"] = params.idempotencyKey;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let res: Response;
  try {
    res = await fetchFn(`${baseUrl}/v1/evaluate`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        chainId: params.chainId,
        wallet: params.wallet,
        action: jsonSafe(params.action),
      }),
      signal: controller.signal,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const timedOut = controller.signal.aborted;
    return unreachable(
      failClosed,
      timedOut
        ? `Pog Cloud evaluation timed out after ${timeoutMs}ms`
        : `Pog Cloud evaluation network error (${msg})`,
      null
    );
  } finally {
    clearTimeout(timer);
  }

  if (res.status >= 500) {
    const text = await res.text().catch(() => "");
    return unreachable(failClosed, `Pog Cloud returned HTTP ${res.status} (${text.slice(0, 300)})`, res.status);
  }

  let data: PogEvaluateResponse | null = null;
  let rawText = "";
  try {
    rawText = await res.text();
    data = rawText ? (JSON.parse(rawText) as PogEvaluateResponse) : null;
  } catch {
    data = null;
  }

  if (!res.ok) {
    const bodyReason =
      data && typeof data === "object"
        ? (typeof data.reason_code === "string" && data.reason_code) ||
          (typeof data.reasonCode === "string" && data.reasonCode) ||
          (typeof (data as Record<string, unknown>).error === "string" &&
            String((data as Record<string, unknown>).error)) ||
          ""
        : "";
    throw new PogDeniedError({
      decision: "DENY",
      reasonCode: `POG_HTTP_${res.status}`,
      message: `Pog Cloud rejected the evaluation with HTTP ${res.status}${bodyReason ? `: ${bodyReason}` : ""}`,
      statusCode: res.status,
      response: data,
    });
  }

  if (!data || typeof data !== "object" || (data.decision !== "ALLOW" && data.decision !== "DENY")) {
    // A 2xx response we cannot interpret is never treated as approval.
    throw new PogDeniedError({
      decision: "UNKNOWN",
      reasonCode: "POG_INVALID_RESPONSE",
      message: "Pog Cloud returned a response without a recognizable decision (fail-closed)",
      statusCode: res.status,
      response: data,
    });
  }

  const threatMatched =
    Boolean(data.threatMatch) ||
    data.reason_code === "THREAT_FEED_MATCH" ||
    data.reasonCode === "THREAT_FEED_MATCH" ||
    Boolean(data.receipt?.payload?.breachCodes?.includes("THREAT_FEED_MATCH"));

  if (data.decision === "DENY" || data.allowed === false || threatMatched) {
    const reasonCode = reasonFromResponse(data);
    const breachMessage = data.verdict?.breaches?.[0]?.message;
    throw new PogDeniedError({
      decision: "DENY",
      reasonCode: threatMatched && reasonCode === "DENY" ? "THREAT_FEED_MATCH" : reasonCode,
      message: breachMessage ?? `Action denied by Pog Cloud (${reasonCode})`,
      receipt: data.receipt ?? null,
      threatMatch: data.threatMatch ?? null,
      statusCode: res.status,
      response: data,
    });
  }

  return data;
}
