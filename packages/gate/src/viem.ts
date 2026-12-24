import { encodeFunctionData, type Abi, type Hex } from "viem";
import {
  decodeTransactionCall,
  decodeTypedData,
  type DecodableTransaction,
  type DecodableTypedData,
} from "./decoder.js";
import type { DecoderConfig, PogGate } from "./types.js";

export interface ViemWriteContractArgs {
  address: string;
  abi: Abi | readonly unknown[];
  functionName: string;
  args?: readonly unknown[];
  value?: bigint;
  nonce?: number;
  [key: string]: unknown;
}

export interface ViemWalletClientLike {
  sendTransaction?: (args: DecodableTransaction & Record<string, unknown>) => Promise<unknown>;
  signTransaction?: (args: DecodableTransaction & Record<string, unknown>) => Promise<unknown>;
  writeContract?: (args: ViemWriteContractArgs) => Promise<unknown>;
  signTypedData?: (args: DecodableTypedData & Record<string, unknown>) => Promise<unknown>;
  [key: string]: unknown;
}

/**
 * Wraps a viem WalletClient in a fail-closed Proxy backed by pog-gate.
 * Intercepts sendTransaction, signTransaction, writeContract, and signTypedData,
 * decodes the intent, and synchronously enforces the Rust policy gate before
 * forwarding to the underlying signer.
 */
export function wrapViemWalletClient<T extends ViemWalletClientLike>(
  walletClient: T,
  gate: PogGate,
  decoderConfig?: DecoderConfig
): T {
  return new Proxy(walletClient, {
    get(target, prop, receiver) {
      if (prop === "sendTransaction" && typeof target.sendTransaction === "function") {
        const original = target.sendTransaction.bind(target);
        return async (args: DecodableTransaction & Record<string, unknown>) => {
          const action = decodeTransactionCall(args, decoderConfig);
          await gate.checkAndCommit(action);
          return original(args);
        };
      }

      if (prop === "signTransaction" && typeof target.signTransaction === "function") {
        const original = target.signTransaction.bind(target);
        return async (args: DecodableTransaction & Record<string, unknown>) => {
          const action = decodeTransactionCall(args, decoderConfig);
          await gate.checkAndCommit(action);
          return original(args);
        };
      }

      if (prop === "writeContract" && typeof target.writeContract === "function") {
        const original = target.writeContract.bind(target);
        return async (args: ViemWriteContractArgs) => {
          const data: Hex = encodeFunctionData({
            abi: args.abi as Abi,
            functionName: args.functionName,
            args: args.args,
          });
          const action = decodeTransactionCall(
            {
              to: args.address,
              data,
              value: args.value,
              nonce: args.nonce,
            },
            decoderConfig
          );
          await gate.checkAndCommit(action);
          return original(args);
        };
      }

      if (prop === "signTypedData" && typeof target.signTypedData === "function") {
        const original = target.signTypedData.bind(target);
        return async (args: DecodableTypedData & Record<string, unknown>) => {
          const action = decodeTypedData(args, decoderConfig);
          await gate.checkAndCommit(action);
          return original(args);
        };
      }

      const value = Reflect.get(target, prop, receiver);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}
