import { encodeFunctionData, type Abi, type Hex } from "viem";
import {
  guardToolCall,
  PogDeniedError,
  type PogEvaluateResponse,
} from "./cloud.js";
import {
  decodeTransactionCall,
  decodeTypedData,
  type DecodableTransaction,
  type DecodableTypedData,
} from "./decoder.js";
import type { DecoderConfig } from "./types.js";
import type { ViemWriteContractArgs } from "./viem.js";

export interface WithPogCloudOptions {
  apiKey: string;
  baseUrl?: string;
  /** EVM chain ID (default: walletClient.chain.id, else 1). */
  chainId?: number;
  /** Wallet address for ledger isolation (default: walletClient.account.address, else the call's account/from). */
  wallet?: string;
  failClosed?: boolean;
  timeoutMs?: number;
  decoderConfig?: DecoderConfig;
  fetchFn?: typeof fetch;
  /**
   * Called with every ALLOW response (including the signed receipt) before the
   * underlying wallet method executes. Useful for receipt archives / logging.
   */
  onDecision?: (response: PogEvaluateResponse, action: Record<string, unknown>) => void | Promise<void>;
}

type AnyArgs = Record<string, unknown>;
type AnyFn = (...args: unknown[]) => unknown;

const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

function addressOf(value: unknown): string | undefined {
  if (typeof value === "string" && /^0x[0-9a-fA-F]{40}$/.test(value)) return value;
  if (value && typeof value === "object") {
    const addr = (value as { address?: unknown }).address;
    if (typeof addr === "string" && /^0x[0-9a-fA-F]{40}$/.test(addr)) return addr;
  }
  return undefined;
}

function toJsonSafe(value: unknown): unknown {
  if (typeof value === "bigint") return value.toString();
  if (Array.isArray(value)) return value.map(toJsonSafe);
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) out[k] = toJsonSafe(v);
    return out;
  }
  return value;
}

/**
 * Builds the Pog Cloud action for a transaction. Known ERC-20 / router calldata is
 * decoded into a canonical pog-gate Action; anything else is forwarded as a raw
 * transaction envelope (with `to`/`data`/`recipient`) so Pog Cloud still screens
 * the target addresses against the threat feed. If Pog Cloud cannot evaluate the
 * envelope it answers non-2xx and the wrapper fails closed.
 */
export function buildCloudActionForTransaction(
  tx: DecodableTransaction & AnyArgs,
  decoderConfig?: DecoderConfig
): Record<string, unknown> {
  const raw: Record<string, unknown> = {
    to: typeof tx.to === "string" ? tx.to : null,
    data: typeof tx.data === "string" ? tx.data : null,
    value: tx.value !== undefined && tx.value !== null ? String(tx.value) : "0",
  };
  try {
    const decoded = decodeTransactionCall(tx, decoderConfig) as unknown as Record<string, unknown>;
    return { ...decoded, raw };
  } catch {
    return {
      kind: "raw_transaction",
      ...raw,
      ...(typeof tx.to === "string" ? { recipient: tx.to } : {}),
    };
  }
}

export function buildCloudActionForTypedData(
  typed: DecodableTypedData & AnyArgs,
  decoderConfig?: DecoderConfig
): Record<string, unknown> {
  try {
    const decoded = decodeTypedData(typed, decoderConfig) as unknown as Record<string, unknown>;
    return { ...decoded, raw: toJsonSafe({ domain: typed.domain, primaryType: typed.primaryType, message: typed.message }) as Record<string, unknown> };
  } catch {
    const message = (typed.message ?? {}) as Record<string, unknown>;
    return {
      kind: "raw_typed_data",
      primaryType: typed.primaryType ?? typed.primary_type ?? null,
      domain: toJsonSafe(typed.domain ?? {}),
      message: toJsonSafe(message),
      ...(typeof message.spender === "string" ? { spender: message.spender } : {}),
      ...(typeof message.to === "string" ? { recipient: message.to } : {}),
    };
  }
}

/**
 * Wraps a viem WalletClient so that sendTransaction, signTransaction, writeContract,
 * and signTypedData are evaluated by Pog Cloud (POST /v1/evaluate) BEFORE the
 * underlying client signs or broadcasts. Every other property passes through untouched.
 *
 * Throws PogDeniedError on DENY / THREAT_FEED_MATCH (and when Pog Cloud is unreachable
 * unless failClosed === false). The underlying signer is never called in that case.
 */
export function withPogCloud<T extends object>(walletClient: T, options: WithPogCloudOptions): T {
  const client = walletClient as unknown as AnyArgs;

  const resolveChainId = (args: AnyArgs): number => {
    if (typeof options.chainId === "number") return options.chainId;
    const chain = client.chain as { id?: unknown } | undefined;
    if (chain && typeof chain.id === "number") return chain.id;
    if (typeof args.chainId === "number") return args.chainId;
    return 1;
  };

  const resolveWallet = (args: AnyArgs): string => {
    const wallet =
      addressOf(options.wallet) ??
      addressOf(client.account) ??
      addressOf(args.account) ??
      addressOf(args.from);
    if (!wallet) {
      throw new PogDeniedError({
        decision: "UNKNOWN",
        reasonCode: "POG_WALLET_REQUIRED",
        message:
          "withPogCloud could not determine the wallet address. Pass options.wallet or use a walletClient with an account.",
      });
    }
    return wallet.toLowerCase();
  };

  const guard = async (args: AnyArgs, action: Record<string, unknown>): Promise<void> => {
    const response = await guardToolCall({
      apiKey: options.apiKey,
      baseUrl: options.baseUrl,
      chainId: resolveChainId(args),
      wallet: resolveWallet(args) || ZERO_ADDRESS,
      action,
      failClosed: options.failClosed,
      timeoutMs: options.timeoutMs,
      fetchFn: options.fetchFn,
    });
    if (options.onDecision) await options.onDecision(response, action);
  };

  const wrapTx = (original: AnyFn) =>
    async function (this: unknown, args: unknown) {
      const tx = (args ?? {}) as DecodableTransaction & AnyArgs;
      await guard(tx, buildCloudActionForTransaction(tx, options.decoderConfig));
      return original(args);
    };

  const wrapped = new Map<PropertyKey, unknown>();

  return new Proxy(walletClient, {
    get(target, prop, receiver) {
      const value = Reflect.get(target, prop, receiver);

      if (
        (prop === "sendTransaction" || prop === "signTransaction" || prop === "writeContract" || prop === "signTypedData") &&
        typeof value === "function"
      ) {
        if (wrapped.has(prop)) return wrapped.get(prop);
        const original = (value as AnyFn).bind(target);
        let fn: AnyFn;
        if (prop === "writeContract") {
          fn = async (args: unknown) => {
            const wc = (args ?? {}) as ViemWriteContractArgs;
            let data: Hex | undefined;
            try {
              data = encodeFunctionData({
                abi: wc.abi as Abi,
                functionName: wc.functionName,
                args: wc.args,
              });
            } catch {
              data = undefined;
            }
            const tx = {
              to: wc.address,
              data,
              value: wc.value,
              nonce: wc.nonce,
            } as DecodableTransaction & AnyArgs;
            await guard(wc as AnyArgs, buildCloudActionForTransaction(tx, options.decoderConfig));
            return original(args);
          };
        } else if (prop === "signTypedData") {
          fn = async (args: unknown) => {
            const typed = (args ?? {}) as DecodableTypedData & AnyArgs;
            await guard(typed, buildCloudActionForTypedData(typed, options.decoderConfig));
            return original(args);
          };
        } else {
          fn = wrapTx(original);
        }
        wrapped.set(prop, fn);
        return fn;
      }

      return typeof value === "function" ? (value as AnyFn).bind(target) : value;
    },
  });
}
