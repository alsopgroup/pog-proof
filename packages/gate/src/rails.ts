import type { SignedReceipt } from "./types.js";
import {
  DEFAULT_POG_CLOUD_URL,
  PogDeniedError,
  type PogCloudDecision,
  type PogEvaluateResponse,
} from "./cloud.js";

const DEFAULT_TIMEOUT_MS = 5_000;

/** Money / action rails supported by the Pog Cloud v1.2 rail-agnostic envelope. */
export type ActionRail = "evm" | "stripe" | "card" | "api";

/** Non-EVM rails that use the rail-agnostic ActionEnvelope. */
export type NonEvmRail = Exclude<ActionRail, "evm">;

/**
 * Rail-agnostic action envelope POSTed to Pog Cloud `/v1/evaluate` for
 * Stripe payouts/transfers/refunds, card issuing authorizations, and generic API actions.
 */
export interface ActionEnvelope {
  rail: "stripe" | "card" | "api";
  accountId: string;
  actionType: "payout" | "transfer" | "issuing_authorization" | "refund" | "api_call" | string;
  target: string;
  amountMinor: number;
  currency: string;
  idempotencyKey?: string;
  metadata?: Record<string, unknown>;
}

/** Client configuration for rail-agnostic Pog Cloud calls. */
export interface RailPolicyInput {
  apiKey: string;
  baseUrl?: string;
  /** Deny (throw PogDeniedError) when Pog Cloud is unreachable / 5xx (default: true). */
  failClosed?: boolean;
  /** Request timeout in milliseconds (default: 5000). */
  timeoutMs?: number;
  /** Optional custom fetch implementation (defaults to globalThis.fetch). */
  fetchFn?: typeof fetch;
}

/** Normalized result of `evaluateAction`. */
export interface ActionEvaluationResult {
  decision: PogCloudDecision;
  allowed: boolean;
  breachCodes: string[];
  receipt: SignedReceipt | null;
  signature: string | null;
  receiptId?: string;
  rail?: ActionRail | string;
  reasonCode?: string;
  /** True when Pog Cloud was unreachable and failClosed === false. */
  pogFailOpen?: boolean;
  /** Full parsed Pog Cloud response. */
  response: PogEvaluateResponse | null;
  [key: string]: unknown;
}

/** Convenience input for `guardStripeAction`. */
export interface StripeActionInput {
  /** Stripe account / connected account / Pog policy account identifier. */
  accountId: string;
  /** Defaults to "payout". */
  actionType?: "payout" | "transfer" | "issuing_authorization" | "refund" | string;
  /** Destination / merchant / counterparty (e.g. Stripe destination id, bank account, merchant id). */
  target: string;
  /** Amount in the currency's minor unit (e.g. cents). */
  amountMinor: number;
  /** ISO currency code; normalized to uppercase. */
  currency: string;
  idempotencyKey?: string;
  metadata?: Record<string, unknown>;
  /** Defaults to "stripe". Use "card" for issuing authorizations evaluated on the card rail. */
  rail?: "stripe" | "card";
}

export interface GuardedStripeResult<T> {
  result: T;
  evaluation: ActionEvaluationResult;
  receipt: SignedReceipt | null;
}

export interface ExportReceiptsParams {
  /** Export format (default: "jsonl"). */
  format?: "jsonl" | "csv";
  /** Non-EVM rail export: rail + accountId. */
  rail?: NonEvmRail;
  accountId?: string;
  /** EVM export: chainId + wallet. */
  chainId?: number;
  wallet?: string;
  /** Optional filters forwarded as query params. */
  since?: string | number;
  until?: string | number;
  limit?: number;
}

export interface ExportReceiptsResult {
  format: "jsonl" | "csv";
  contentType: string | null;
  body: string;
  url: string;
}

const RAILS: readonly string[] = ["stripe", "card", "api"];

function validateEnvelope(envelope: ActionEnvelope): void {
  const bad = (msg: string) =>
    new PogDeniedError({
      decision: "UNKNOWN",
      reasonCode: "POG_INVALID_ENVELOPE",
      message: `Invalid ActionEnvelope: ${msg}`,
    });
  if (!envelope || typeof envelope !== "object") throw bad("envelope is required");
  if (!RAILS.includes(envelope.rail)) throw bad(`rail must be one of stripe | card | api (got ${String(envelope.rail)})`);
  for (const k of ["accountId", "actionType", "target", "currency"] as const) {
    if (typeof envelope[k] !== "string" || !envelope[k].trim()) throw bad(`${k} must be a non-empty string`);
  }
  if (typeof envelope.amountMinor !== "number" || !Number.isFinite(envelope.amountMinor) || envelope.amountMinor < 0) {
    throw bad("amountMinor must be a non-negative finite number");
  }
}

function extractBreachCodes(data: Record<string, unknown>): string[] {
  const top = data.breachCodes;
  if (Array.isArray(top)) return top.map(String);
  const receipt = data.receipt as { payload?: { breachCodes?: unknown } } | undefined;
  if (Array.isArray(receipt?.payload?.breachCodes)) return receipt!.payload!.breachCodes!.map(String);
  const verdict = data.verdict as { breaches?: Array<{ code?: unknown }> } | undefined;
  if (Array.isArray(verdict?.breaches)) {
    return verdict!.breaches!.map((b) => String(b?.code ?? "")).filter(Boolean);
  }
  return [];
}

function failOpenOrThrow(failClosed: boolean, message: string, statusCode: number | null): ActionEvaluationResult {
  if (failClosed) {
    throw new PogDeniedError({
      decision: "UNKNOWN",
      reasonCode: "POG_UNREACHABLE_FAIL_CLOSED",
      message: `Fail-closed: ${message}`,
      statusCode,
    });
  }
  return {
    decision: "ALLOW",
    allowed: true,
    breachCodes: [],
    receipt: null,
    signature: null,
    pogFailOpen: true,
    reasonCode: "POG_UNREACHABLE_FAIL_OPEN",
    warning: message,
    response: null,
  };
}

function resolveTransport(config: RailPolicyInput, who: string) {
  if (!config || !config.apiKey || typeof config.apiKey !== "string") {
    throw new PogDeniedError({
      decision: "UNKNOWN",
      reasonCode: "POG_API_KEY_REQUIRED",
      message: `${who} requires a Pog Cloud apiKey`,
    });
  }
  return {
    failClosed: config.failClosed !== false,
    timeoutMs: config.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    baseUrl: (config.baseUrl ?? DEFAULT_POG_CLOUD_URL).replace(/\/+$/, ""),
    fetchFn: config.fetchFn ?? globalThis.fetch,
  };
}

async function timedFetch(
  fetchFn: typeof fetch,
  url: string,
  init: RequestInit,
  timeoutMs: number
): Promise<{ res?: Response; error?: string; timedOut: boolean }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchFn(url, { ...init, signal: controller.signal });
    return { res, timedOut: false };
  } catch (err) {
    return { error: err instanceof Error ? err.message : String(err), timedOut: controller.signal.aborted };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Evaluates a rail-agnostic ActionEnvelope (stripe | card | api) against Pog Cloud
 * BEFORE the action executes. Unlike guardToolCall, a DENY is RETURNED (not thrown)
 * so callers can branch on `decision`.
 *
 * - Resolves with { decision, allowed, breachCodes, receipt, signature, ... }.
 * - Network error / timeout / 5xx -> throws PogDeniedError with reasonCode
 *   "POG_UNREACHABLE_FAIL_CLOSED" unless failClosed === false (then resolves with a
 *   fail-open ALLOW flagged `pogFailOpen: true`).
 * - Other non-2xx responses and unrecognizable 2xx bodies always throw PogDeniedError.
 */
export async function evaluateAction(
  config: RailPolicyInput,
  envelope: ActionEnvelope
): Promise<ActionEvaluationResult> {
  const { failClosed, timeoutMs, baseUrl, fetchFn } = resolveTransport(config, "evaluateAction");
  validateEnvelope(envelope);

  if (typeof fetchFn !== "function") {
    return failOpenOrThrow(failClosed, "global fetch is unavailable in this runtime", null);
  }

  const body: ActionEnvelope = {
    ...envelope,
    currency: envelope.currency.toUpperCase(),
  };

  const headers: Record<string, string> = {
    "content-type": "application/json",
    authorization: `Bearer ${config.apiKey}`,
  };
  if (envelope.idempotencyKey) headers["x-idempotency-key"] = envelope.idempotencyKey;

  const { res, error, timedOut } = await timedFetch(
    fetchFn,
    `${baseUrl}/v1/evaluate`,
    {
      method: "POST",
      headers,
      body: JSON.stringify(body, (_k, v) => (typeof v === "bigint" ? v.toString() : v)),
    },
    timeoutMs
  );

  if (!res) {
    return failOpenOrThrow(
      failClosed,
      timedOut
        ? `Pog Cloud evaluation timed out after ${timeoutMs}ms`
        : `Pog Cloud evaluation network error (${error})`,
      null
    );
  }

  if (res.status >= 500) {
    const text = await res.text().catch(() => "");
    return failOpenOrThrow(failClosed, `Pog Cloud returned HTTP ${res.status} (${text.slice(0, 300)})`, res.status);
  }

  let data: PogEvaluateResponse | null = null;
  try {
    const raw = await res.text();
    data = raw ? (JSON.parse(raw) as PogEvaluateResponse) : null;
  } catch {
    data = null;
  }

  if (!res.ok) {
    const rec = (data ?? {}) as Record<string, unknown>;
    const bodyReason =
      (typeof rec.reason_code === "string" && rec.reason_code) ||
      (typeof rec.reasonCode === "string" && rec.reasonCode) ||
      (typeof rec.error === "string" && rec.error) ||
      "";
    throw new PogDeniedError({
      decision: "DENY",
      reasonCode: `POG_HTTP_${res.status}`,
      message: `Pog Cloud rejected the evaluation with HTTP ${res.status}${bodyReason ? `: ${bodyReason}` : ""}`,
      statusCode: res.status,
      response: data,
    });
  }

  if (!data || typeof data !== "object" || (data.decision !== "ALLOW" && data.decision !== "DENY")) {
    throw new PogDeniedError({
      decision: "UNKNOWN",
      reasonCode: "POG_INVALID_RESPONSE",
      message: "Pog Cloud returned a response without a recognizable decision (fail-closed)",
      statusCode: res.status,
      response: data,
    });
  }

  const rec = data as Record<string, unknown>;
  const breachCodes = extractBreachCodes(rec);
  const threatMatched =
    Boolean(data.threatMatch) ||
    data.reason_code === "THREAT_FEED_MATCH" ||
    data.reasonCode === "THREAT_FEED_MATCH" ||
    breachCodes.includes("THREAT_FEED_MATCH");
  const denied = data.decision === "DENY" || data.allowed === false || threatMatched;
  if (threatMatched && !breachCodes.includes("THREAT_FEED_MATCH")) breachCodes.push("THREAT_FEED_MATCH");

  const receipt = (data.receipt ?? null) as SignedReceipt | null;
  const signature =
    typeof rec.signature === "string" ? rec.signature : receipt && typeof receipt.signature === "string" ? receipt.signature : null;

  const reasonCode =
    (typeof data.reason_code === "string" && data.reason_code) ||
    (typeof data.reasonCode === "string" && data.reasonCode) ||
    (denied ? breachCodes[0] ?? "DENY" : undefined);

  return {
    ...rec,
    decision: denied ? "DENY" : "ALLOW",
    allowed: !denied,
    breachCodes,
    receipt,
    signature,
    receiptId: data.receiptId ?? receipt?.payload?.receiptId,
    rail: typeof rec.rail === "string" ? rec.rail : envelope.rail,
    reasonCode: reasonCode || undefined,
    response: data,
  };
}

/** Builds the rail envelope for a Stripe action (currency normalized to uppercase). */
export function buildStripeEnvelope(input: StripeActionInput): ActionEnvelope {
  const envelope: ActionEnvelope = {
    rail: input.rail ?? "stripe",
    accountId: input.accountId,
    actionType: input.actionType ?? "payout",
    target: input.target,
    amountMinor: input.amountMinor,
    currency: typeof input.currency === "string" ? input.currency.toUpperCase() : input.currency,
  };
  if (input.idempotencyKey) envelope.idempotencyKey = input.idempotencyKey;
  if (input.metadata) envelope.metadata = input.metadata;
  return envelope;
}

/**
 * Guards a Stripe payout, transfer, Issuing card authorization, or refund.
 *
 * 1. Evaluates the action on Pog Cloud first.
 * 2. DENY (or fail-closed error) -> throws PogDeniedError carrying breachCodes, receipt,
 *    and decision; `executeFn` is NEVER called.
 * 3. ALLOW -> calls `executeFn(evaluation)` and resolves with { result, evaluation, receipt }.
 */
export async function guardStripeAction<T>(
  config: RailPolicyInput,
  stripeInput: StripeActionInput,
  executeFn: (evaluation: ActionEvaluationResult) => Promise<T> | T
): Promise<GuardedStripeResult<T>> {
  if (typeof executeFn !== "function") {
    throw new TypeError("guardStripeAction requires an executeFn callback");
  }
  const envelope = buildStripeEnvelope(stripeInput);
  const evaluation = await evaluateAction(config, envelope);

  if (evaluation.decision !== "ALLOW" || evaluation.allowed === false) {
    const breachCodes = evaluation.breachCodes ?? [];
    const err = new PogDeniedError({
      decision: "DENY",
      reasonCode: evaluation.reasonCode ?? breachCodes[0] ?? "DENY",
      message: `Stripe ${envelope.actionType} denied by Pog Cloud (${breachCodes.join(", ") || "DENY"})`,
      receipt: evaluation.receipt,
      response: evaluation.response,
    });
    err.breachCodes = breachCodes;
    throw err;
  }

  const result = await executeFn(evaluation);
  return { result, evaluation, receipt: evaluation.receipt };
}

/**
 * Fetches a signed receipt bundle (jsonl or csv) for auditors.
 * - Non-EVM: { rail: "stripe" | "card" | "api", accountId } -> GET /v1/receipts/rail/:rail/:accountId/export
 * - EVM: { chainId, wallet } -> GET /v1/receipts/:chainId/:wallet/export
 */
export async function exportReceipts(
  config: RailPolicyInput,
  params: ExportReceiptsParams = {}
): Promise<ExportReceiptsResult> {
  const { timeoutMs, baseUrl, fetchFn } = resolveTransport(config, "exportReceipts");
  const format = params.format ?? "jsonl";
  if (format !== "jsonl" && format !== "csv") {
    throw new TypeError(`exportReceipts format must be "jsonl" or "csv" (got ${String(format)})`);
  }

  let path: string;
  if (params.rail !== undefined || params.accountId !== undefined) {
    if (!params.rail || !RAILS.includes(params.rail)) {
      throw new TypeError("exportReceipts requires rail to be one of stripe | card | api for rail exports");
    }
    if (!params.accountId) throw new TypeError("exportReceipts requires accountId for rail exports");
    path = `/v1/receipts/rail/${encodeURIComponent(params.rail)}/${encodeURIComponent(params.accountId)}/export`;
  } else {
    if (params.chainId === undefined || !params.wallet) {
      throw new TypeError("exportReceipts requires either { rail, accountId } or { chainId, wallet }");
    }
    path = `/v1/receipts/${encodeURIComponent(String(params.chainId))}/${encodeURIComponent(params.wallet)}/export`;
  }

  const qs = new URLSearchParams({ format });
  if (params.since !== undefined) qs.set("since", String(params.since));
  if (params.until !== undefined) qs.set("until", String(params.until));
  if (params.limit !== undefined) qs.set("limit", String(params.limit));
  const url = `${baseUrl}${path}?${qs.toString()}`;

  if (typeof fetchFn !== "function") throw new Error("exportReceipts: global fetch is unavailable in this runtime");
  const { res, error, timedOut } = await timedFetch(
    fetchFn,
    url,
    {
      method: "GET",
      headers: {
        authorization: `Bearer ${config.apiKey}`,
        accept: format === "csv" ? "text/csv" : "application/x-ndjson",
      },
    },
    timeoutMs
  );
  if (!res) {
    throw new Error(
      timedOut ? `exportReceipts timed out after ${timeoutMs}ms` : `exportReceipts network error (${error})`
    );
  }
  const body = await res.text();
  if (!res.ok) {
    throw new Error(`exportReceipts failed with HTTP ${res.status}: ${body.slice(0, 300)}`);
  }
  return { format, contentType: res.headers.get("content-type"), body, url };
}
