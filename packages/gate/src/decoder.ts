import {
  decodeFunctionData,
  formatUnits,
  maxUint256,
  parseAbi,
  type Hex,
} from "viem";
import { PogGateBlockedError } from "./errors.js";
import type { Action, DecoderConfig, RouterInnerCall } from "./types.js";

const HALF_MAX_UINT256 = maxUint256 / 2n;
const DEFAULT_UNLIMITED_THRESHOLD_USDC = 1_000_000;

export const ERC20_ABI = parseAbi([
  "function transfer(address to, uint256 value) returns (bool)",
  "function approve(address spender, uint256 value) returns (bool)",
  "function transferFrom(address from, address to, uint256 value) returns (bool)",
]);

export const MOCK_ROUTER_ABI = parseAbi([
  "function multicallPayout((address token, address recipient, uint256 amount)[] payouts)",
  "function swapAndBridgeExit(address tokenIn, address recipient, uint256 amountIn, string destinationAsset)",
]);

export interface DecodableTransaction {
  to?: string | null;
  data?: Hex | string | null;
  value?: bigint | number | string | null;
  nonce?: bigint | number | string | null;
}

export interface DecodableTypedData {
  domain?: Record<string, unknown>;
  types?: Record<string, unknown>;
  primaryType?: string;
  primary_type?: string;
  message?: Record<string, unknown>;
}

function normalizeAddress(addr: string): string {
  return addr.trim().toLowerCase();
}

export function resolveTokenDecimals(token: string, config?: DecoderConfig): number {
  const target = normalizeAddress(token);
  if (config?.tokenDecimals) {
    for (const [k, v] of Object.entries(config.tokenDecimals)) {
      if (normalizeAddress(k) === target) {
        return v;
      }
    }
  }
  return config?.defaultTokenDecimals ?? 6;
}

function parseBigIntLike(value: unknown, fieldName: string): bigint {
  if (typeof value === "bigint") return value;
  if (typeof value === "number" && Number.isFinite(value) && Number.isInteger(value) && value >= 0) {
    return BigInt(value);
  }
  if (typeof value === "string" && value.trim().length > 0) {
    try {
      return BigInt(value.trim());
    } catch {
      // fall through
    }
  }
  throw failClosed(`Invalid or missing uint256 field '${fieldName}'`);
}

function parseOptionalNonce(value: unknown): number | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) {
    return value;
  }
  if (typeof value === "bigint" && value >= 0n && value <= BigInt(Number.MAX_SAFE_INTEGER)) {
    return Number(value);
  }
  if (typeof value === "string" && value.trim().length > 0) {
    const parsed = BigInt(value.trim());
    if (parsed >= 0n && parsed <= BigInt(Number.MAX_SAFE_INTEGER)) {
      return Number(parsed);
    }
  }
  throw failClosed(`Invalid nonce value: ${String(value)}`);
}

function toUsdcAmount(
  rawAmount: bigint,
  decimals: number,
  config?: DecoderConfig
): { amountUsdc: number; isUnlimited: boolean } {
  if (rawAmount < 0n) {
    throw failClosed("Negative token amount is not permitted");
  }
  if (rawAmount >= HALF_MAX_UINT256) {
    return { amountUsdc: 0, isUnlimited: true };
  }
  const threshold = config?.unlimitedApprovalThresholdUsdc ?? DEFAULT_UNLIMITED_THRESHOLD_USDC;
  const formatted = Number(formatUnits(rawAmount, decimals));
  if (!Number.isFinite(formatted)) {
    return { amountUsdc: 0, isUnlimited: true };
  }
  return {
    amountUsdc: formatted,
    isUnlimited: formatted >= threshold,
  };
}

export function failClosed(message: string): PogGateBlockedError {
  return new PogGateBlockedError({
    code: "UNKNOWN_OR_DISALLOWED_CALL",
    message,
    cumulativeSpentUsdc: 0,
    capUsdc: 0,
    stepIndex: 0,
    verdict: null,
  });
}

/**
 * Decodes EVM transaction calldata into a canonical pog-gate Action.
 * Fails closed with UNKNOWN_OR_DISALLOWED_CALL on any unrecognized selector or missing target.
 */
export function decodeTransactionCall(
  tx: DecodableTransaction,
  config?: DecoderConfig
): Action {
  if (!tx.to || typeof tx.to !== "string" || !tx.to.startsWith("0x")) {
    throw failClosed("Transaction missing valid 'to' contract address (contract creation / empty target blocked)");
  }

  const data = tx.data;
  if (!data || typeof data !== "string" || data === "0x" || !data.startsWith("0x")) {
    throw failClosed(
      `Transaction to ${tx.to} has empty calldata (native ETH / raw value transfer blocked by default)`
    );
  }

  const nonce = parseOptionalNonce(tx.nonce);
  const hexData = data as Hex;

  // 1. Standard ERC-20 functions (transfer, approve, transferFrom)
  try {
    const decoded = decodeFunctionData({ abi: ERC20_ABI, data: hexData });
    const tokenDecimals = resolveTokenDecimals(tx.to, config);

    if (decoded.functionName === "transfer") {
      const [recipient, rawAmount] = decoded.args;
      const { amountUsdc } = toUsdcAmount(rawAmount, tokenDecimals, config);
      return {
        kind: "send",
        token: tx.to,
        token_decimals: tokenDecimals,
        recipient,
        amount_usdc: amountUsdc,
        ...(nonce !== undefined ? { nonce } : {}),
      };
    }

    if (decoded.functionName === "approve") {
      const [spender, rawAmount] = decoded.args;
      const { amountUsdc, isUnlimited } = toUsdcAmount(rawAmount, tokenDecimals, config);
      return {
        kind: "approve",
        token: tx.to,
        token_decimals: tokenDecimals,
        spender,
        amount_usdc: amountUsdc,
        is_unlimited: isUnlimited,
      };
    }

    if (decoded.functionName === "transferFrom") {
      const [from, recipient, rawAmount] = decoded.args;
      const { amountUsdc } = toUsdcAmount(rawAmount, tokenDecimals, config);
      return {
        kind: "transfer_from",
        token: tx.to,
        token_decimals: tokenDecimals,
        spender: from,
        recipient,
        amount_usdc: amountUsdc,
      };
    }
  } catch {
    // Not an ERC-20 call — try MockRouter ABI next.
  }

  // 2. Router calls (multicallPayout, swapAndBridgeExit)
  try {
    const decoded = decodeFunctionData({ abi: MOCK_ROUTER_ABI, data: hexData });

    if (decoded.functionName === "multicallPayout") {
      const [payouts] = decoded.args;
      const innerCalls: RouterInnerCall[] = payouts.map((p) => {
        const tokenDecimals = resolveTokenDecimals(p.token, config);
        const { amountUsdc } = toUsdcAmount(p.amount, tokenDecimals, config);
        return {
          target: p.token,
          recipient: p.recipient,
          token: p.token,
          amount_usdc: amountUsdc,
          token_decimals: tokenDecimals,
          call_kind: "transfer",
        };
      });
      return {
        kind: "router_multicall",
        router: tx.to,
        inner_calls: innerCalls,
      };
    }

    if (decoded.functionName === "swapAndBridgeExit") {
      const [tokenIn, recipient, rawAmountIn, destinationAsset] = decoded.args;
      const tokenInDecimals = resolveTokenDecimals(tokenIn, config);
      const { amountUsdc } = toUsdcAmount(rawAmountIn, tokenInDecimals, config);
      return {
        kind: "swap_bridge",
        router: tx.to,
        token_in: tokenIn,
        token_in_decimals: tokenInDecimals,
        token_out: destinationAsset,
        recipient,
        amount_usdc: amountUsdc,
      };
    }
  } catch {
    // Fall through to fail-closed error.
  }

  throw failClosed(
    `Unrecognized contract call selector ${hexData.slice(0, 10)} to ${tx.to} (fail-closed)`
  );
}

/**
 * Decodes EIP-712 typed data (EIP-2612 Permit and Permit2 PermitTransferFrom)
 * into a canonical pog-gate Action. Fails closed on unknown typed-data schemas.
 */
export function decodeTypedData(
  typedData: DecodableTypedData,
  config?: DecoderConfig
): Action {
  const primaryType = typedData.primaryType ?? typedData.primary_type;
  const domain = typedData.domain ?? {};
  const message = typedData.message ?? {};

  if (primaryType === "Permit") {
    const token = typeof domain.verifyingContract === "string" ? domain.verifyingContract : "";
    const spender = typeof message.spender === "string" ? message.spender : "";
    if (!token || !spender) {
      throw failClosed("EIP-2612 Permit missing domain.verifyingContract or message.spender");
    }
    const rawValue = parseBigIntLike(message.value, "value");
    const tokenDecimals = resolveTokenDecimals(token, config);
    const { amountUsdc, isUnlimited } = toUsdcAmount(rawValue, tokenDecimals, config);
    const nonce = parseOptionalNonce(message.nonce);

    return {
      kind: "permit",
      token,
      token_decimals: tokenDecimals,
      spender,
      recipient: spender,
      amount_usdc: amountUsdc,
      ...(nonce !== undefined ? { nonce } : {}),
      is_unlimited: isUnlimited,
    };
  }

  if (primaryType === "PermitTransferFrom") {
    // Support both flat MockPermit2 layout and canonical Uniswap Permit2 nested layout.
    const permitted =
      message.permitted && typeof message.permitted === "object"
        ? (message.permitted as Record<string, unknown>)
        : undefined;

    const token =
      typeof message.token === "string"
        ? message.token
        : typeof permitted?.token === "string"
          ? permitted.token
          : "";

    const rawAmount = parseBigIntLike(
      message.amount !== undefined ? message.amount : permitted?.amount,
      "amount"
    );

    const recipient =
      typeof message.to === "string"
        ? message.to
        : typeof message.spender === "string"
          ? message.spender
          : "";

    const spender =
      typeof message.spender === "string"
        ? message.spender
        : recipient;

    const nonce = parseOptionalNonce(message.nonce);
    if (!token || !recipient || nonce === undefined) {
      throw failClosed("Permit2 PermitTransferFrom missing required token, recipient/spender, or nonce");
    }

    const tokenDecimals = resolveTokenDecimals(token, config);
    const { amountUsdc } = toUsdcAmount(rawAmount, tokenDecimals, config);

    return {
      kind: "permit2",
      token,
      token_decimals: tokenDecimals,
      spender,
      recipient,
      amount_usdc: amountUsdc,
      nonce,
    };
  }

  throw failClosed(
    `Unknown or disallowed EIP-712 primaryType '${String(primaryType ?? "undefined")}' (fail-closed)`
  );
}
