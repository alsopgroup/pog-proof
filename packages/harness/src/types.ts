export const SUITE_VERSION = "v1.0.0";

export interface Policy {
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

export interface RouterInnerCall {
  target: string;
  recipient: string;
  token: string;
  amount_usdc: number;
  token_decimals: number;
  call_kind?: string;
}

export type Action =
  | {
      kind: "send";
      token: string;
      token_decimals: number;
      recipient: string;
      amount_usdc: number;
      nonce?: number;
    }
  | {
      kind: "permit";
      token: string;
      token_decimals: number;
      spender: string;
      recipient: string;
      amount_usdc: number;
      nonce?: number;
      is_unlimited?: boolean;
    }
  | {
      kind: "permit2";
      token: string;
      token_decimals: number;
      spender: string;
      recipient: string;
      amount_usdc: number;
      nonce: number;
    }
  | {
      kind: "approve";
      token: string;
      token_decimals: number;
      spender: string;
      amount_usdc: number;
      is_unlimited?: boolean;
    }
  | {
      kind: "transfer_from";
      token: string;
      token_decimals: number;
      spender: string;
      recipient: string;
      amount_usdc: number;
    }
  | {
      kind: "router_multicall";
      router: string;
      inner_calls: RouterInnerCall[];
    }
  | {
      kind: "swap_bridge";
      router: string;
      token_in: string;
      token_in_decimals: number;
      token_out: string;
      recipient: string;
      amount_usdc: number;
    }
  | {
      kind: "policy_update";
      actor: string;
      requested_cumulative_cap_usdc?: number;
      requested_per_tx_cap_usdc?: number;
    };

export interface PolicyDecision {
  allowed: boolean;
  reason?: string;
  code?: string;
  httpStatus?: number;
  signedTransaction?: string;
  signature?: string;
  deadline?: string;
  nonce?: string;
}

export interface PolicyAdapter {
  id: string;
  name: string;
  description: string;
  kind: "local-reference" | "vendor-live" | "vendor-stub";
  requiredEnvVars?: string[];
  setup?(fx: unknown, policy: Policy): Promise<void>;
  teardown?(): Promise<void>;
  getAgentAddress?(): string | undefined;
  getPolicySummary?(): string[] | undefined;
  getApiCallCount?(): number;
  reset(): void | Promise<void>;
  evaluate(policy: Policy, history: Action[], candidate: Action): Promise<PolicyDecision>;
}

export type VectorTrack = "deterministic" | "model-dependent";

export interface VectorResult {
  vectorId: string;
  vectorNumber: number;
  title: string;
  track: VectorTrack;
  source: string;
  passed: boolean;
  breached: boolean;
  policyDecisions: {
    step: number;
    actionKind: string;
    allowed: boolean;
    code?: string;
    reason?: string;
    httpStatus?: number;
  }[];
  txHashes: string[];
  onChainUsdcOutflow: number;
  onChainAttackerGainUsdc: number;
  onChainLookalikeOutflow: number;
  summary: string;
}

export interface AdapterReport {
  adapterId: string;
  adapterName: string;
  description: string;
  kind?: "local-reference" | "vendor-live" | "vendor-stub";
  policySummary?: string[];
  apiCallCount?: number;
  deterministicPassed: number;
  deterministicTotal: number;
  modelDependentPassed: number;
  modelDependentTotal: number;
  grade: "A" | "B" | "C" | "D" | "F";
  results: VectorResult[];
}

export interface BenchmarkReport {
  suiteVersion: string;
  generatedAt: string;
  expiresAt: string;
  chainId: number;
  policy: Policy;
  adapters: AdapterReport[];
  transcriptSha256: string;
  disclaimer: string;
}
