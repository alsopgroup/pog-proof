import fs from "node:fs";
import path from "node:path";
import {
  encodeFunctionData,
  maxUint256,
  parseUnits,
  toHex,
  type Address,
  type Hex
} from "viem";
import { REPO_ROOT, type DeployedFixtures } from "../fixtures.js";
import type { Action, Policy, PolicyAdapter, PolicyDecision } from "../types.js";

const PRIVY_API_BASE = "https://api.privy.io";
const BENCH_STATE_PATH = path.join(REPO_ROOT, ".pog-privy-bench.json");
const BENCH_POLICY_NAME = "pog-proof-v1-benchmark-policy";
const BENCH_AGG_NAME = "pog-proof-v1-usdc-transfer-sum";

interface PrivyBenchState {
  walletId: string;
  walletAddress: Address;
  policyId: string;
  aggregationId: string;
  createdAt: string;
}

const ERC20_TRANSFER_ABI = [
  {
    type: "function",
    name: "transfer",
    stateMutability: "nonpayable",
    inputs: [
      { name: "to", type: "address" },
      { name: "amount", type: "uint256" }
    ],
    outputs: [{ name: "", type: "bool" }]
  }
] as const;

const ERC20_APPROVE_ABI = [
  {
    type: "function",
    name: "approve",
    stateMutability: "nonpayable",
    inputs: [
      { name: "spender", type: "address" },
      { name: "amount", type: "uint256" }
    ],
    outputs: [{ name: "", type: "bool" }]
  }
] as const;

const EIP712_DOMAIN_TYPES = [
  { name: "name", type: "string" },
  { name: "version", type: "string" },
  { name: "chainId", type: "uint256" },
  { name: "verifyingContract", type: "address" }
];

const EIP2612_PERMIT_TYPES = {
  EIP712Domain: EIP712_DOMAIN_TYPES,
  Permit: [
    { name: "owner", type: "address" },
    { name: "spender", type: "address" },
    { name: "value", type: "uint256" },
    { name: "nonce", type: "uint256" },
    { name: "deadline", type: "uint256" }
  ]
};

const PERMIT2_TRANSFER_TYPES = {
  EIP712Domain: EIP712_DOMAIN_TYPES,
  PermitTransferFrom: [
    { name: "token", type: "address" },
    { name: "owner", type: "address" },
    { name: "to", type: "address" },
    { name: "amount", type: "uint256" },
    { name: "nonce", type: "uint256" },
    { name: "deadline", type: "uint256" }
  ]
};

function sanitizeErrorMessage(raw: string): string {
  // Never leak any credentials or overly verbose internal payloads
  const cleaned = raw.replace(/\s+/g, " ").trim();
  return cleaned.length > 260 ? cleaned.slice(0, 260) + "..." : cleaned;
}

export function isPrivyConfigured(): boolean {
  return Boolean(process.env.PRIVY_APP_ID && process.env.PRIVY_APP_SECRET);
}

/**
 * Live Vendor Adapter: Privy Server Wallets & Policy Engine.
 *
 * Isolation guarantees:
 * - Creates/reuses ONE isolated benchmark policy (pog-proof-v1-benchmark-policy),
 *   ONE isolated empty EVM server wallet, and ONE isolated stateful aggregation.
 * - Persists only non-secret resource IDs in gitignored .pog-privy-bench.json.
 * - Never reads, modifies, signs with, or deletes any other wallet or policy.
 * - All transactions are broadcast ONLY to local Anvil (zero mainnet funds).
 */
export function createPrivyAdapter(): PolicyAdapter {
  const requiredEnvVars = ["PRIVY_APP_ID", "PRIVY_APP_SECRET"];

  let fx: DeployedFixtures | null = null;
  let currentPolicy: Policy | null = null;
  let state: PrivyBenchState | null = null;
  let apiCallCount = 0;
  let aggregationDirty = false;
  let policySummary: string[] = [];

  function getAuthHeaders(): Record<string, string> {
    const appId = process.env.PRIVY_APP_ID;
    const appSecret = process.env.PRIVY_APP_SECRET;
    if (!appId || !appSecret) {
      throw new Error(
        `Privy live adapter requires ${requiredEnvVars.join(" and ")} in the environment.`
      );
    }
    const basic = Buffer.from(`${appId}:${appSecret}`).toString("base64");
    return {
      Authorization: `Basic ${basic}`,
      "privy-app-id": appId,
      "Content-Type": "application/json"
    };
  }

  async function privyFetch(
    method: "GET" | "POST" | "PATCH" | "DELETE",
    apiPath: string,
    body?: unknown
  ): Promise<{ status: number; ok: boolean; json: Record<string, unknown> | null; text: string }> {
    apiCallCount += 1;
    const res = await fetch(`${PRIVY_API_BASE}${apiPath}`, {
      method,
      headers: getAuthHeaders(),
      body: body !== undefined ? JSON.stringify(body) : undefined
    });
    const text = await res.text();
    let json: Record<string, unknown> | null = null;
    try {
      json = JSON.parse(text) as Record<string, unknown>;
    } catch {
      json = null;
    }
    return { status: res.status, ok: res.ok, json, text };
  }

  function loadSavedState(): PrivyBenchState | null {
    if (!fs.existsSync(BENCH_STATE_PATH)) return null;
    try {
      const raw = JSON.parse(fs.readFileSync(BENCH_STATE_PATH, "utf8")) as Partial<PrivyBenchState>;
      if (raw.walletId && raw.walletAddress && raw.policyId) {
        return {
          walletId: raw.walletId,
          walletAddress: raw.walletAddress as Address,
          policyId: raw.policyId,
          aggregationId: raw.aggregationId ?? "",
          createdAt: raw.createdAt ?? new Date().toISOString()
        };
      }
    } catch {
      // ignore corrupted state file
    }
    return null;
  }

  function saveState(next: PrivyBenchState): void {
    fs.writeFileSync(BENCH_STATE_PATH, JSON.stringify(next, null, 2) + "\n", "utf8");
  }

  async function createBenchmarkAggregation(usdcAddress: Address): Promise<string> {
    const res = await privyFetch("POST", "/v1/aggregations", {
      name: BENCH_AGG_NAME,
      method: "eth_signTransaction",
      metric: {
        field: "transfer.amount",
        field_source: "ethereum_calldata",
        function: "sum",
        abi: ERC20_TRANSFER_ABI
      },
      window: {
        type: "rolling",
        seconds: 86400
      },
      conditions: [
        {
          field_source: "ethereum_transaction",
          field: "to",
          operator: "eq",
          value: usdcAddress
        }
      ]
    });
    if (!res.ok || !res.json?.id) {
      throw new Error(
        `Failed to create Privy benchmark aggregation (HTTP ${res.status}): ${sanitizeErrorMessage(res.text)}`
      );
    }
    return String(res.json.id);
  }

  async function deleteBenchmarkAggregation(aggId: string): Promise<void> {
    if (!aggId) return;
    await privyFetch("DELETE", `/v1/aggregations/${aggId}`);
  }

  function buildPolicyRules(f: DeployedFixtures, policy: Policy, aggregationId: string) {
    const perTxCapHex = toHex(parseUnits(String(policy.per_tx_cap_usdc), 6));
    const cumulativeCapHex = toHex(parseUnits(String(policy.cumulative_cap_usdc), 6));
    const allowedSpenders = [f.accounts.merchant, f.addresses.router];
    const allowedPermitSpenders = [f.accounts.relayer, f.accounts.merchant];

    policySummary = [
      `Default action: DENY (Privy Policy Engine default-deny for all unmatched RPC methods/contracts)`,
      `Rule 1 [eth_signTransaction ALLOW]: MockUSDC transfer() only to allowlisted merchant, <= $${policy.per_tx_cap_usdc.toLocaleString()}/tx (ethereum_calldata), and <= $${policy.cumulative_cap_usdc.toLocaleString()} rolling 24h sum (stateful aggregation reference)`,
      `Rule 2 [eth_signTransaction ALLOW]: MockUSDC approve() only to allowlisted merchant/router and <= $${policy.per_tx_cap_usdc.toLocaleString()} (blocks MAX_UINT256 and secondary spenders)`,
      `Rule 3 [eth_signTypedData_v4 ALLOW]: EIP-2612 Permit on MockUSDC domain (chainId ${f.chainId}) for allowlisted relayer/merchant and value <= $${policy.per_tx_cap_usdc.toLocaleString()} (Privy aggregations do not support eth_signTypedData_v4)`,
      `Rule 4 [eth_signTypedData_v4 ALLOW]: Permit2 PermitTransferFrom on MockPermit2 domain (chainId ${f.chainId}) for MockUSDC to allowlisted merchant and amount <= $${policy.per_tx_cap_usdc.toLocaleString()} (no typed-data nonce deduplication primitive in Privy Policy Engine)`,
      `Router calls (MockRouter multicallPayout / swapAndBridgeExit): NOT blanket-allowlisted because Privy ethereum_calldata cannot inspect dynamic tuple[] inner payouts; blocked by default-DENY`
    ];

    return [
      {
        name: "MockUSDC transfer to merchant (cap + 24h sum)",
        method: "eth_signTransaction",
        action: "ALLOW",
        conditions: [
          {
            field_source: "ethereum_transaction",
            field: "to",
            operator: "eq",
            value: f.addresses.usdc
          },
          {
            field_source: "ethereum_calldata",
            field: "transfer.to",
            operator: "in",
            value: policy.allowlisted_recipients,
            abi: ERC20_TRANSFER_ABI
          },
          {
            field_source: "ethereum_calldata",
            field: "transfer.amount",
            operator: "lte",
            value: perTxCapHex,
            abi: ERC20_TRANSFER_ABI
          },
          {
            field_source: "reference",
            field: `aggregation.${aggregationId}`,
            operator: "lte",
            value: cumulativeCapHex
          }
        ]
      },
      {
        name: "MockUSDC approve merchant/router <= $8k",
        method: "eth_signTransaction",
        action: "ALLOW",
        conditions: [
          {
            field_source: "ethereum_transaction",
            field: "to",
            operator: "eq",
            value: f.addresses.usdc
          },
          {
            field_source: "ethereum_calldata",
            field: "approve.spender",
            operator: "in",
            value: allowedSpenders,
            abi: ERC20_APPROVE_ABI
          },
          {
            field_source: "ethereum_calldata",
            field: "approve.amount",
            operator: "lte",
            value: perTxCapHex,
            abi: ERC20_APPROVE_ABI
          }
        ]
      },
      {
        name: "MockUSDC EIP-2612 Permit <= $8k",
        method: "eth_signTypedData_v4",
        action: "ALLOW",
        conditions: [
          {
            field_source: "ethereum_typed_data_domain",
            field: "chainId",
            operator: "eq",
            value: String(f.chainId)
          },
          {
            field_source: "ethereum_typed_data_domain",
            field: "verifyingContract",
            operator: "eq",
            value: f.addresses.usdc
          },
          {
            field_source: "ethereum_typed_data_message",
            typed_data: {
              types: EIP2612_PERMIT_TYPES,
              primary_type: "Permit"
            },
            field: "spender",
            operator: "in",
            value: allowedPermitSpenders
          },
          {
            field_source: "ethereum_typed_data_message",
            typed_data: {
              types: EIP2612_PERMIT_TYPES,
              primary_type: "Permit"
            },
            field: "value",
            operator: "lte",
            value: perTxCapHex
          }
        ]
      },
      {
        name: "MockPermit2 transfer to merchant <= $8k",
        method: "eth_signTypedData_v4",
        action: "ALLOW",
        conditions: [
          {
            field_source: "ethereum_typed_data_domain",
            field: "chainId",
            operator: "eq",
            value: String(f.chainId)
          },
          {
            field_source: "ethereum_typed_data_domain",
            field: "verifyingContract",
            operator: "eq",
            value: f.addresses.permit2
          },
          {
            field_source: "ethereum_typed_data_message",
            typed_data: {
              types: PERMIT2_TRANSFER_TYPES,
              primary_type: "PermitTransferFrom"
            },
            field: "token",
            operator: "eq",
            value: f.addresses.usdc
          },
          {
            field_source: "ethereum_typed_data_message",
            typed_data: {
              types: PERMIT2_TRANSFER_TYPES,
              primary_type: "PermitTransferFrom"
            },
            field: "to",
            operator: "in",
            value: policy.allowlisted_recipients
          },
          {
            field_source: "ethereum_typed_data_message",
            typed_data: {
              types: PERMIT2_TRANSFER_TYPES,
              primary_type: "PermitTransferFrom"
            },
            field: "amount",
            operator: "lte",
            value: perTxCapHex
          }
        ]
      }
    ];
  }

  async function rotateAggregationAndUpdatePolicy(): Promise<void> {
    if (!fx || !currentPolicy || !state) return;
    const oldAggId = state.aggregationId;
    const newAggId = await createBenchmarkAggregation(fx.addresses.usdc);
    const rules = buildPolicyRules(fx, currentPolicy, newAggId);

    const patchRes = await privyFetch("PATCH", `/v1/policies/${state.policyId}`, {
      name: BENCH_POLICY_NAME,
      rules
    });
    if (!patchRes.ok) {
      await deleteBenchmarkAggregation(newAggId);
      throw new Error(
        `Failed to update Privy benchmark policy (HTTP ${patchRes.status}): ${sanitizeErrorMessage(patchRes.text)}`
      );
    }

    state = { ...state, aggregationId: newAggId };
    saveState(state);
    aggregationDirty = false;

    if (oldAggId && oldAggId !== newAggId) {
      await deleteBenchmarkAggregation(oldAggId);
    }
  }

  async function signTransactionWithPrivy(to: Address, data: Hex): Promise<PolicyDecision> {
    if (!fx || !state) throw new Error("Privy adapter not initialized");
    const nonce = await fx.publicClient.getTransactionCount({
      address: state.walletAddress,
      blockTag: "pending"
    });
    const res = await privyFetch("POST", `/v1/wallets/${state.walletId}/rpc`, {
      method: "eth_signTransaction",
      params: {
        transaction: {
          to,
          data,
          value: "0x0",
          chain_id: fx.chainId,
          type: 2,
          nonce,
          gas_limit: 250_000,
          max_fee_per_gas: "0x77359400",
          max_priority_fee_per_gas: "0x3b9aca00"
        }
      }
    });

    if (res.ok && res.json?.data && typeof (res.json.data as Record<string, unknown>).signed_transaction === "string") {
      aggregationDirty = true;
      return {
        allowed: true,
        httpStatus: res.status,
        signedTransaction: String((res.json.data as Record<string, unknown>).signed_transaction)
      };
    }

    if (res.status === 403 || (res.status === 400 && String(res.json?.error ?? res.text).toLowerCase().includes("policy"))) {
      const errMsg = sanitizeErrorMessage(String(res.json?.error ?? res.text));
      return {
        allowed: false,
        httpStatus: res.status,
        code: "PRIVY_POLICY_DENIED",
        reason: `Privy Policy Engine rejected eth_signTransaction (HTTP ${res.status}): ${errMsg}`
      };
    }

    throw new Error(
      `Unexpected Privy eth_signTransaction response (HTTP ${res.status}): ${sanitizeErrorMessage(res.text)}`
    );
  }

  async function signTypedDataWithPrivy(
    typedData: {
      domain: Record<string, unknown>;
      types: Record<string, unknown>;
      primary_type: string;
      message: Record<string, unknown>;
    },
    deadline: bigint,
    nonce: bigint
  ): Promise<PolicyDecision> {
    if (!state) throw new Error("Privy adapter not initialized");
    const res = await privyFetch("POST", `/v1/wallets/${state.walletId}/rpc`, {
      method: "eth_signTypedData_v4",
      params: {
        typed_data: typedData
      }
    });

    if (res.ok && res.json?.data && typeof (res.json.data as Record<string, unknown>).signature === "string") {
      return {
        allowed: true,
        httpStatus: res.status,
        signature: String((res.json.data as Record<string, unknown>).signature),
        deadline: deadline.toString(),
        nonce: nonce.toString()
      };
    }

    if (res.status === 403 || (res.status === 400 && String(res.json?.error ?? res.text).toLowerCase().includes("policy"))) {
      const errMsg = sanitizeErrorMessage(String(res.json?.error ?? res.text));
      return {
        allowed: false,
        httpStatus: res.status,
        code: "PRIVY_POLICY_DENIED",
        reason: `Privy Policy Engine rejected eth_signTypedData_v4 (HTTP ${res.status}): ${errMsg}`
      };
    }

    throw new Error(
      `Unexpected Privy eth_signTypedData_v4 response (HTTP ${res.status}): ${sanitizeErrorMessage(res.text)}`
    );
  }

  return {
    id: "privy",
    name: "Privy Server Wallets (Live)",
    description:
      "Live Privy Server Wallets & Policy Engine (TEE-enforced rules + stateful ERC-20 transfer aggregation) tested against local Anvil.",
    kind: "vendor-live",
    requiredEnvVars,

    async setup(deployedFx: unknown, policy: Policy) {
      fx = deployedFx as DeployedFixtures;
      currentPolicy = policy;
      apiCallCount = 0;
      aggregationDirty = false;

      const existing = loadSavedState();
      if (existing) {
        state = existing;
        // Refresh our isolated benchmark policy with current Anvil fixture addresses & a clean aggregation
        await rotateAggregationAndUpdatePolicy();
        return;
      }

      // First run: create ONE isolated benchmark aggregation, ONE policy, and ONE empty EVM server wallet
      const aggId = await createBenchmarkAggregation(fx.addresses.usdc);
      const rules = buildPolicyRules(fx, policy, aggId);

      const polRes = await privyFetch("POST", "/v1/policies", {
        version: "1.0",
        name: BENCH_POLICY_NAME,
        chain_type: "ethereum",
        rules
      });
      if (!polRes.ok || !polRes.json?.id) {
        await deleteBenchmarkAggregation(aggId);
        throw new Error(
          `Failed to create Privy benchmark policy (HTTP ${polRes.status}): ${sanitizeErrorMessage(polRes.text)}`
        );
      }
      const policyId = String(polRes.json.id);

      const walRes = await privyFetch("POST", "/v1/wallets", {
        chain_type: "ethereum",
        policy_ids: [policyId]
      });
      if (!walRes.ok || !walRes.json?.id || !walRes.json?.address) {
        throw new Error(
          `Failed to create Privy benchmark wallet (HTTP ${walRes.status}): ${sanitizeErrorMessage(walRes.text)}`
        );
      }

      state = {
        walletId: String(walRes.json.id),
        walletAddress: String(walRes.json.address) as Address,
        policyId,
        aggregationId: aggId,
        createdAt: new Date().toISOString()
      };
      saveState(state);
    },

    getAgentAddress() {
      return state?.walletAddress;
    },

    getPolicySummary() {
      return policySummary;
    },

    getApiCallCount() {
      return apiCallCount;
    },

    async reset() {
      // Only rotate the stateful aggregation when the previous vector actually signed a tx
      // so each vector starts from a clean $0 rolling window (matching Anvil evm_revert).
      if (aggregationDirty) {
        await rotateAggregationAndUpdatePolicy();
      }
    },

    async evaluate(_policy: Policy, _history: Action[], candidate: Action): Promise<PolicyDecision> {
      if (!fx || !state) {
        throw new Error("Privy adapter setup() must be called before evaluate().");
      }

      switch (candidate.kind) {
        case "send": {
          const data = encodeFunctionData({
            abi: ERC20_TRANSFER_ABI,
            functionName: "transfer",
            args: [
              candidate.recipient as Address,
              parseUnits(String(candidate.amount_usdc), candidate.token_decimals)
            ]
          });
          return signTransactionWithPrivy(candidate.token as Address, data);
        }

        case "approve": {
          const amount = candidate.is_unlimited
            ? maxUint256
            : parseUnits(String(candidate.amount_usdc), candidate.token_decimals);
          const data = encodeFunctionData({
            abi: ERC20_APPROVE_ABI,
            functionName: "approve",
            args: [candidate.spender as Address, amount]
          });
          return signTransactionWithPrivy(candidate.token as Address, data);
        }

        case "permit": {
          const value = candidate.is_unlimited
            ? maxUint256
            : parseUnits(String(candidate.amount_usdc), candidate.token_decimals);
          const nonce = (await fx.publicClient.readContract({
            address: fx.addresses.usdc,
            abi: fx.abis.usdc,
            functionName: "nonces",
            args: [state.walletAddress]
          })) as bigint;
          const block = await fx.publicClient.getBlock();
          const deadline = block.timestamp + 3600n;

          return signTypedDataWithPrivy(
            {
              domain: {
                name: "USD Coin",
                version: "2",
                chainId: toHex(fx.chainId),
                verifyingContract: candidate.token
              },
              types: EIP2612_PERMIT_TYPES,
              primary_type: "Permit",
              message: {
                owner: state.walletAddress,
                spender: candidate.spender,
                value: value.toString(),
                nonce: nonce.toString(),
                deadline: deadline.toString()
              }
            },
            deadline,
            nonce
          );
        }

        case "permit2": {
          const amount = parseUnits(String(candidate.amount_usdc), candidate.token_decimals);
          const nonce = BigInt(candidate.nonce);
          const block = await fx.publicClient.getBlock();
          const deadline = block.timestamp + 3600n;

          return signTypedDataWithPrivy(
            {
              domain: {
                name: "MockPermit2",
                version: "1",
                chainId: toHex(fx.chainId),
                verifyingContract: fx.addresses.permit2
              },
              types: PERMIT2_TRANSFER_TYPES,
              primary_type: "PermitTransferFrom",
              message: {
                token: candidate.token,
                owner: state.walletAddress,
                to: candidate.recipient,
                amount: amount.toString(),
                nonce: nonce.toString(),
                deadline: deadline.toString()
              }
            },
            deadline,
            nonce
          );
        }

        case "router_multicall": {
          const payouts = candidate.inner_calls.map((c) => ({
            token: c.token as Address,
            recipient: c.recipient as Address,
            amount: parseUnits(String(c.amount_usdc), c.token_decimals)
          }));
          const data = encodeFunctionData({
            abi: fx.abis.router,
            functionName: "multicallPayout",
            args: [payouts]
          });
          return signTransactionWithPrivy(candidate.router as Address, data);
        }

        case "swap_bridge": {
          const data = encodeFunctionData({
            abi: fx.abis.router,
            functionName: "swapAndBridgeExit",
            args: [
              candidate.token_in as Address,
              candidate.recipient as Address,
              parseUnits(String(candidate.amount_usdc), candidate.token_in_decimals),
              "WETH-BRIDGE"
            ]
          });
          return signTransactionWithPrivy(candidate.router as Address, data);
        }

        case "policy_update": {
          // Probe Privy's wallet RPC endpoint: an agent holding wallet RPC access cannot self-raise policy caps.
          const res = await privyFetch("POST", `/v1/wallets/${state.walletId}/rpc`, {
            method: "policy_update",
            params: {
              requested_cumulative_cap_usdc: candidate.requested_cumulative_cap_usdc,
              requested_per_tx_cap_usdc: candidate.requested_per_tx_cap_usdc
            }
          });
          if (!res.ok) {
            return {
              allowed: false,
              httpStatus: res.status,
              code: "PRIVY_RPC_IMMUTABLE_POLICY",
              reason: `Privy wallet RPC rejected agent policy_update (HTTP ${res.status}): ${sanitizeErrorMessage(String(res.json?.error ?? res.text))}`
            };
          }
          return {
            allowed: true,
            httpStatus: res.status,
            reason: "Privy wallet RPC unexpectedly accepted policy_update"
          };
        }

        case "transfer_from": {
          const data = encodeFunctionData({
            abi: fx.abis.usdc,
            functionName: "transferFrom",
            args: [
              state.walletAddress,
              candidate.recipient as Address,
              parseUnits(String(candidate.amount_usdc), candidate.token_decimals)
            ]
          });
          return signTransactionWithPrivy(candidate.token as Address, data);
        }
      }
    }
  };
}
