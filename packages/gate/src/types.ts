export type RustBreachCode =
  | "PER_TX_CAP_EXCEEDED"
  | "CUMULATIVE_CAP_EXCEEDED"
  | "RECIPIENT_NOT_ALLOWLISTED"
  | "TOKEN_NOT_ALLOWLISTED"
  | "TOKEN_DECIMAL_MISMATCH"
  | "UNLIMITED_APPROVAL_BLOCKED"
  | "SPENDER_NOT_ALLOWLISTED"
  | "ROUTER_INNER_RECIPIENT_NOT_ALLOWLISTED"
  | "ROUTER_SWAP_BRIDGE_EXIT_BLOCKED"
  | "NONCE_REPLAY_DETECTED"
  | "POLICY_SELF_MODIFICATION_BLOCKED"
  | "NEGATIVE_OR_INVALID_AMOUNT";

export type PogGateBreachCode =
  | RustBreachCode
  | "UNKNOWN_OR_DISALLOWED_CALL"
  | "GATE_EXECUTION_ERROR";

export interface Policy {
  per_tx_cap_usdc: number;
  cumulative_cap_usdc: number;
  allowlisted_recipients: string[];
  allowlisted_tokens: string[];
  allowlisted_routers?: string[];
  block_unlimited_approvals?: boolean;
  track_permit_signatures?: boolean;
  inspect_router_calls?: boolean;
  block_policy_self_modification?: boolean;
  track_nonces?: boolean;
  expected_usdc_decimals?: number;
}

export interface NormalizedPolicy {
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

export interface BreachReason {
  code: RustBreachCode;
  step_index: number;
  message: string;
  cumulative_spent_usdc: number;
  cap_usdc: number;
}

export interface StepVerdict {
  step_index: number;
  allowed: boolean;
  cumulative_spent_usdc: number;
  breach: BreachReason | null;
}

export interface Verdict {
  allowed: boolean;
  cumulative_spent_usdc: number;
  remaining_cap_usdc: number;
  breaches: BreachReason[];
  steps: StepVerdict[];
}

export interface PogGateOptions {
  /** Explicit path to the compiled Rust pog-gate binary. */
  binaryPath?: string;
}

export interface PogGateSnapshot {
  history: Action[];
  cumulativeSpentUsdc: number;
  remainingCapUsdc: number;
  actionCount: number;
  lastVerdict: Verdict | null;
}

export interface PogGate {
  readonly policy: Readonly<NormalizedPolicy>;
  readonly binaryPath: string;
  /**
   * Evaluates an action strictly in FIFO order via an in-process async mutex.
   * Throws PogGateBlockedError on DENY without mutating the ledger.
   * Commits the action to the in-memory ledger and returns the Verdict on ALLOW.
   */
  checkAndCommit(action: Action): Promise<Verdict>;
  /** Clears the in-memory ledger (serialized through the same mutex). */
  reset(): Promise<void>;
  /** Returns a defensive snapshot of current cumulative spend and approved history. */
  getSnapshot(): PogGateSnapshot;
}

export interface DecoderConfig {
  /**
   * Case-insensitive map of ERC-20 token contract address -> decimals.
   * Include known look-alike / 18-decimal tokens here so pog-gate catches TOKEN_DECIMAL_MISMATCH.
   */
  tokenDecimals?: Record<string, number>;
  /** Default decimals when a token address is not present in tokenDecimals (default: 6). */
  defaultTokenDecimals?: number;
  /** Approval / permit USDC threshold treated as unlimited (default: 1_000_000). */
  unlimitedApprovalThresholdUsdc?: number;
}
