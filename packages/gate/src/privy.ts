import {
  decodeTransactionCall,
  decodeTypedData,
  failClosed,
  type DecodableTransaction,
  type DecodableTypedData,
} from "./decoder.js";
import type { Action, DecoderConfig, PogGate } from "./types.js";

export interface PrivySignOrSendTxRequest {
  method: "eth_signTransaction" | "eth_sendTransaction";
  params: {
    transaction: DecodableTransaction & Record<string, unknown>;
  };
  [key: string]: unknown;
}

export interface PrivySignTypedDataRequest {
  method: "eth_signTypedData_v4";
  params: {
    typed_data?: DecodableTypedData;
    typedData?: DecodableTypedData;
  };
  [key: string]: unknown;
}

export interface PrivyPolicyUpdateRequest {
  method: "policy_update" | "update_policy" | "wallet_updatePolicy";
  params?: {
    actor?: string;
    requested_cumulative_cap_usdc?: number;
    requested_per_tx_cap_usdc?: number;
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

export interface PrivyGenericRpcRequest {
  method: string;
  params?: Record<string, unknown>;
  [key: string]: unknown;
}

export type PrivyWalletRpcRequest =
  | PrivySignOrSendTxRequest
  | PrivySignTypedDataRequest
  | PrivyPolicyUpdateRequest
  | PrivyGenericRpcRequest;

export type PrivyWalletRpcFn<
  TReq extends PrivyWalletRpcRequest = PrivyWalletRpcRequest,
  TRes = unknown,
> = (request: TReq) => Promise<TRes>;

/**
 * Decodes a Privy /v1/wallets/{wallet_id}/rpc payload into a canonical pog-gate Action.
 */
export function decodePrivyRpcRequest(
  request: PrivyWalletRpcRequest,
  decoderConfig?: DecoderConfig
): Action {
  const method = request.method;

  if (method === "eth_signTransaction" || method === "eth_sendTransaction") {
    const params = request.params as { transaction?: DecodableTransaction } | undefined;
    if (!params?.transaction) {
      throw failClosed(`Privy ${method} request missing params.transaction`);
    }
    return decodeTransactionCall(params.transaction, decoderConfig);
  }

  if (method === "eth_signTypedData_v4") {
    const params = request.params as
      | { typed_data?: DecodableTypedData; typedData?: DecodableTypedData }
      | undefined;
    const typedData = params?.typed_data ?? params?.typedData;
    if (!typedData) {
      throw failClosed("Privy eth_signTypedData_v4 request missing params.typed_data");
    }
    return decodeTypedData(typedData, decoderConfig);
  }

  if (
    method === "policy_update" ||
    method === "update_policy" ||
    method === "wallet_updatePolicy"
  ) {
    const params = (request.params ?? {}) as {
      actor?: string;
      requested_cumulative_cap_usdc?: number;
      requested_per_tx_cap_usdc?: number;
    };
    return {
      kind: "policy_update",
      actor: typeof params.actor === "string" ? params.actor : "agent",
      requested_cumulative_cap_usdc: params.requested_cumulative_cap_usdc,
      requested_per_tx_cap_usdc: params.requested_per_tx_cap_usdc,
    };
  }

  throw failClosed(`Disallowed Privy RPC method '${method}' (fail-closed)`);
}

/**
 * Drop-in fail-closed middleware for Privy's /v1/wallets/{wallet_id}/rpc client.
 * Closes all three live Privy Grade C architectural gaps synchronously pre-sign:
 *  1. split-order-cumulative-cap (async aggregation race)
 *  2. mixed-route-cumulative-cap (send + EIP-2612 permit split)
 *  3. replay-nonce-abuse (Permit2 duplicate nonce deduplication)
 */
export function wrapPrivyWalletRpc<
  TReq extends PrivyWalletRpcRequest,
  TRes,
>(
  rpcFn: PrivyWalletRpcFn<TReq, TRes>,
  gate: PogGate,
  decoderConfig?: DecoderConfig
): PrivyWalletRpcFn<TReq, TRes> {
  return async (request: TReq): Promise<TRes> => {
    const action = decodePrivyRpcRequest(request, decoderConfig);
    await gate.checkAndCommit(action);
    return rpcFn(request);
  };
}
