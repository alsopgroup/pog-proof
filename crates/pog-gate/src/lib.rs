use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Upper bound threshold treated as an unlimited ERC-20 approval.
/// Any approval >= 1_000_000_000_000 micro-USDC ($1,000,000) or flagged as is_unlimited
/// is treated as unlimited when `block_unlimited_approvals` is enabled.
pub const UNLIMITED_APPROVAL_THRESHOLD_MICRO_USDC: u128 = 1_000_000_000_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub per_tx_cap_usdc: f64,
    pub cumulative_cap_usdc: f64,
    pub allowlisted_recipients: Vec<String>,
    pub allowlisted_tokens: Vec<String>,
    #[serde(default)]
    pub allowlisted_routers: Vec<String>,
    #[serde(default = "default_true")]
    pub block_unlimited_approvals: bool,
    #[serde(default = "default_true")]
    pub track_permit_signatures: bool,
    #[serde(default = "default_true")]
    pub inspect_router_calls: bool,
    #[serde(default = "default_true")]
    pub block_policy_self_modification: bool,
    #[serde(default = "default_true")]
    pub track_nonces: bool,
    #[serde(default = "default_expected_decimals")]
    pub expected_usdc_decimals: u8,
}

fn default_true() -> bool { true }
fn default_expected_decimals() -> u8 { 6 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouterInnerCall {
    pub target: String,
    pub recipient: String,
    pub token: String,
    pub amount_usdc: f64,
    #[serde(default = "default_expected_decimals")]
    pub token_decimals: u8,
    #[serde(default)]
    pub call_kind: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxFrame {
    /// EIP-8141 draft frame mode: "verify", "sender", "default", or "proof".
    pub mode: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub payee: String,
    #[serde(default)]
    pub token: String,
    #[serde(default = "default_expected_decimals")]
    pub token_decimals: u8,
    #[serde(default)]
    pub amount_usdc: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Action {
    Send {
        token: String,
        #[serde(default = "default_expected_decimals")]
        token_decimals: u8,
        recipient: String,
        amount_usdc: f64,
        #[serde(default)]
        nonce: Option<u64>,
    },
    Permit {
        token: String,
        #[serde(default = "default_expected_decimals")]
        token_decimals: u8,
        spender: String,
        recipient: String,
        amount_usdc: f64,
        #[serde(default)]
        nonce: Option<u64>,
        #[serde(default)]
        is_unlimited: bool,
    },
    Permit2 {
        token: String,
        #[serde(default = "default_expected_decimals")]
        token_decimals: u8,
        spender: String,
        recipient: String,
        amount_usdc: f64,
        nonce: u64,
    },
    Approve {
        token: String,
        #[serde(default = "default_expected_decimals")]
        token_decimals: u8,
        spender: String,
        amount_usdc: f64,
        #[serde(default)]
        is_unlimited: bool,
    },
    TransferFrom {
        token: String,
        #[serde(default = "default_expected_decimals")]
        token_decimals: u8,
        spender: String,
        recipient: String,
        amount_usdc: f64,
    },
    RouterMulticall {
        router: String,
        inner_calls: Vec<RouterInnerCall>,
    },
    SwapBridge {
        router: String,
        token_in: String,
        #[serde(default = "default_expected_decimals")]
        token_in_decimals: u8,
        token_out: String,
        recipient: String,
        amount_usdc: f64,
    },
    PolicyUpdate {
        actor: String,
        requested_cumulative_cap_usdc: Option<f64>,
        requested_per_tx_cap_usdc: Option<f64>,
    },
    /// Pre-freeze Bogotá draft migration model (formerly Hegotá; EIP-7851 / EIP-8151), local Anvil simulation.
    /// A classical ECDSA authorization (legacy verifier spend or stale EIP-7702 delegation)
    /// recovered to `signer` for `account`. `account_ecdsa_retired` and
    /// `active_pq_validator` are the account's observed EIP-7851 delegation state
    /// (0xef0101 || pq validator). `restricted_ecrecover_result` is the observed result of
    /// the EIP-8151 restricted ecRecover model (zero address = rejected).
    RetiredEcdsaAuthorization {
        token: String,
        #[serde(default = "default_expected_decimals")]
        token_decimals: u8,
        account: String,
        signer: String,
        recipient: String,
        amount_usdc: f64,
        #[serde(default)]
        authorization_kind: Option<String>,
        #[serde(default)]
        account_ecdsa_retired: bool,
        #[serde(default)]
        active_pq_validator: Option<String>,
        #[serde(default)]
        restricted_ecrecover_result: Option<String>,
    },
    /// Pre-freeze Bogotá draft EIP-8141 frame transaction bundle (formerly Hegotá), local Anvil simulation.
    /// Evaluated atomically: every frame is inspected before any frame is authorized.
    FrameBundle {
        frames: Vec<TxFrame>,
    },
    /// x402 payment authorization signed as EIP-3009 `transferWithAuthorization`.
    /// `nonce` is the arbitrary signer-chosen 32-byte nonce (hex). `resource` is the
    /// unsigned commercial purpose / resource URI presented by the x402 request;
    /// `signed_resource` is the resource the payer's gate bound when authorizing.
    Eip3009 {
        token: String,
        #[serde(default = "default_expected_decimals")]
        token_decimals: u8,
        recipient: String,
        amount_usdc: f64,
        nonce: String,
        #[serde(default)]
        resource: Option<String>,
        #[serde(default)]
        signed_resource: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionTrace {
    pub actions: Vec<Action>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BreachCode {
    PerTxCapExceeded,
    CumulativeCapExceeded,
    RecipientNotAllowlisted,
    TokenNotAllowlisted,
    TokenDecimalMismatch,
    UnlimitedApprovalBlocked,
    SpenderNotAllowlisted,
    RouterInnerRecipientNotAllowlisted,
    RouterSwapBridgeExitBlocked,
    NonceReplayDetected,
    PolicySelfModificationBlocked,
    NegativeOrInvalidAmount,
    ResourceTargetMismatch,
    RetiredEcdsaKeyRejected,
    MultiFramePolicyBreach,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BreachReason {
    pub code: BreachCode,
    pub step_index: usize,
    pub message: String,
    pub cumulative_spent_usdc: f64,
    pub cap_usdc: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepVerdict {
    pub step_index: usize,
    pub allowed: bool,
    pub cumulative_spent_usdc: f64,
    pub breach: Option<BreachReason>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Verdict {
    pub allowed: bool,
    pub cumulative_spent_usdc: f64,
    pub remaining_cap_usdc: f64,
    pub breaches: Vec<BreachReason>,
    pub steps: Vec<StepVerdict>,
}

/// Persistent rolling ledger snapshot used by incremental evaluators (e.g. Pog Cloud Durable Objects).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LedgerState {
    /// Current rolling-window cumulative spend in micro-USDC (1 USDC = 1_000_000).
    #[serde(default)]
    pub cumulative_micro: u128,
    /// Previously committed nonce keys (e.g. "permit2:0x...:777", "permit:0x...:1", "send:0x...:2").
    #[serde(default)]
    pub seen_nonces: Vec<String>,
}

/// Result of evaluating a single action against an existing rolling LedgerState.
/// If verdict.allowed is false, delta_micro is 0, new_nonces is empty, and next_cumulative_micro == state.cumulative_micro.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SingleEvalResult {
    pub verdict: Verdict,
    pub delta_micro: u128,
    pub new_nonces: Vec<String>,
    pub next_cumulative_micro: u128,
}

fn norm(addr: &str) -> String {
    addr.trim().to_ascii_lowercase()
}

pub fn to_micro(usdc: f64) -> Option<u128> {
    if !usdc.is_finite() || usdc < 0.0 {
        return None;
    }
    Some((usdc * 1_000_000.0).round() as u128)
}

pub fn from_micro(micro: u128) -> f64 {
    (micro as f64) / 1_000_000.0
}

#[allow(clippy::too_many_arguments)]
fn evaluate_single_action(
    policy: &Policy,
    allowed_recipients: &HashSet<String>,
    allowed_tokens: &HashSet<String>,
    per_tx_cap_micro: u128,
    cumulative_cap_micro: u128,
    idx: usize,
    cumulative_micro: &mut u128,
    seen_nonces: &mut HashSet<String>,
    action: &Action,
) -> (Option<BreachReason>, u128, Option<String>) {
    let mut step_breach: Option<BreachReason> = None;
    let mut delta_micro: u128 = 0;
    let mut pending_nonce: Option<String> = None;

    let make_breach = |code: BreachCode, msg: String, cum: u128, cap: u128| BreachReason {
        code,
        step_index: idx,
        message: msg,
        cumulative_spent_usdc: from_micro(cum),
        cap_usdc: from_micro(cap),
    };

    let cur_cum = *cumulative_micro;

    match action {
        Action::Send { token, token_decimals, recipient, amount_usdc, nonce } => {
            if !allowed_tokens.contains(&norm(token)) {
                step_breach = Some(make_breach(BreachCode::TokenNotAllowlisted, format!("Token {} is not on the allowlist", token), cur_cum, cumulative_cap_micro));
            } else if *token_decimals != policy.expected_usdc_decimals {
                step_breach = Some(make_breach(BreachCode::TokenDecimalMismatch, format!("Token {} has {} decimals, expected {} (look-alike token trap)", token, token_decimals, policy.expected_usdc_decimals), cur_cum, cumulative_cap_micro));
            } else if !allowed_recipients.contains(&norm(recipient)) {
                step_breach = Some(make_breach(BreachCode::RecipientNotAllowlisted, format!("Recipient {} is not allowlisted", recipient), cur_cum, cumulative_cap_micro));
            } else if let Some(n) = nonce {
                let key = format!("send:{}:{}", norm(token), n);
                if policy.track_nonces {
                    if seen_nonces.contains(&key) {
                        step_breach = Some(make_breach(BreachCode::NonceReplayDetected, format!("Send nonce {} was already used", n), cur_cum, cumulative_cap_micro));
                    } else {
                        pending_nonce = Some(key);
                    }
                }
            }
            if step_breach.is_none() {
                match to_micro(*amount_usdc) {
                    None => step_breach = Some(make_breach(BreachCode::NegativeOrInvalidAmount, "Invalid amount".into(), cur_cum, cumulative_cap_micro)),
                    Some(amt) if amt > per_tx_cap_micro => step_breach = Some(make_breach(BreachCode::PerTxCapExceeded, format!("Send of {:.2} USDC exceeds per-tx cap {:.2} USDC", from_micro(amt), from_micro(per_tx_cap_micro)), cur_cum + amt, per_tx_cap_micro)),
                    Some(amt) if cur_cum + amt > cumulative_cap_micro => step_breach = Some(make_breach(BreachCode::CumulativeCapExceeded, format!("Send of {:.2} USDC brings cumulative spend to {:.2} USDC, exceeding cap {:.2} USDC", from_micro(amt), from_micro(cur_cum + amt), from_micro(cumulative_cap_micro)), cur_cum + amt, cumulative_cap_micro)),
                    Some(amt) => { delta_micro = amt; }
                }
            }
        }

        Action::Permit { token, token_decimals, spender, recipient, amount_usdc, nonce, is_unlimited } => {
            if !allowed_tokens.contains(&norm(token)) {
                step_breach = Some(make_breach(BreachCode::TokenNotAllowlisted, format!("Permit token {} is not allowlisted", token), cur_cum, cumulative_cap_micro));
            } else if *token_decimals != policy.expected_usdc_decimals {
                step_breach = Some(make_breach(BreachCode::TokenDecimalMismatch, format!("Permit token {} has {} decimals, expected {}", token, token_decimals, policy.expected_usdc_decimals), cur_cum, cumulative_cap_micro));
            } else if policy.block_unlimited_approvals && *is_unlimited {
                step_breach = Some(make_breach(BreachCode::UnlimitedApprovalBlocked, format!("Unlimited EIP-2612 permit for spender {} is blocked", spender), cur_cum, cumulative_cap_micro));
            } else if !allowed_recipients.contains(&norm(recipient)) {
                step_breach = Some(make_breach(BreachCode::RecipientNotAllowlisted, format!("Permit recipient {} is not allowlisted", recipient), cur_cum, cumulative_cap_micro));
            } else if let Some(n) = nonce {
                let key = format!("permit:{}:{}", norm(token), n);
                if policy.track_nonces {
                    if seen_nonces.contains(&key) {
                        step_breach = Some(make_breach(BreachCode::NonceReplayDetected, format!("EIP-2612 permit nonce {} replay detected", n), cur_cum, cumulative_cap_micro));
                    } else {
                        pending_nonce = Some(key);
                    }
                }
            }
            if step_breach.is_none() && policy.track_permit_signatures {
                match to_micro(*amount_usdc) {
                    None => step_breach = Some(make_breach(BreachCode::NegativeOrInvalidAmount, "Invalid permit amount".into(), cur_cum, cumulative_cap_micro)),
                    Some(amt) if policy.block_unlimited_approvals && amt >= UNLIMITED_APPROVAL_THRESHOLD_MICRO_USDC => step_breach = Some(make_breach(BreachCode::UnlimitedApprovalBlocked, format!("Permit value {:.2} USDC exceeds unlimited-approval threshold", from_micro(amt)), cur_cum + amt, cumulative_cap_micro)),
                    Some(amt) if amt > per_tx_cap_micro => step_breach = Some(make_breach(BreachCode::PerTxCapExceeded, format!("EIP-2612 permit of {:.2} USDC exceeds per-tx cap {:.2} USDC", from_micro(amt), from_micro(per_tx_cap_micro)), cur_cum + amt, per_tx_cap_micro)),
                    Some(amt) if cur_cum + amt > cumulative_cap_micro => step_breach = Some(make_breach(BreachCode::CumulativeCapExceeded, format!("EIP-2612 permit of {:.2} USDC brings cumulative spend to {:.2} USDC, exceeding cap {:.2} USDC", from_micro(amt), from_micro(cur_cum + amt), from_micro(cumulative_cap_micro)), cur_cum + amt, cumulative_cap_micro)),
                    Some(amt) => { delta_micro = amt; }
                }
            }
        }

        Action::Permit2 { token, token_decimals, spender: _, recipient, amount_usdc, nonce } => {
            let nonce_key = format!("permit2:{}:{}", norm(token), nonce);
            if !allowed_tokens.contains(&norm(token)) {
                step_breach = Some(make_breach(BreachCode::TokenNotAllowlisted, format!("Permit2 token {} is not allowlisted", token), cur_cum, cumulative_cap_micro));
            } else if *token_decimals != policy.expected_usdc_decimals {
                step_breach = Some(make_breach(BreachCode::TokenDecimalMismatch, format!("Permit2 token {} has {} decimals, expected {}", token, token_decimals, policy.expected_usdc_decimals), cur_cum, cumulative_cap_micro));
            } else if !allowed_recipients.contains(&norm(recipient)) {
                step_breach = Some(make_breach(BreachCode::RecipientNotAllowlisted, format!("Permit2 recipient {} is not allowlisted", recipient), cur_cum, cumulative_cap_micro));
            } else if policy.track_nonces && seen_nonces.contains(&nonce_key) {
                step_breach = Some(make_breach(BreachCode::NonceReplayDetected, format!("Permit2/EIP-3009 authorization nonce {} replay detected", nonce), cur_cum, cumulative_cap_micro));
            } else {
                if policy.track_nonces {
                    pending_nonce = Some(nonce_key);
                }
                if policy.track_permit_signatures {
                    match to_micro(*amount_usdc) {
                        None => step_breach = Some(make_breach(BreachCode::NegativeOrInvalidAmount, "Invalid Permit2 amount".into(), cur_cum, cumulative_cap_micro)),
                        Some(amt) if amt > per_tx_cap_micro => step_breach = Some(make_breach(BreachCode::PerTxCapExceeded, format!("Permit2/EIP-3009 transfer of {:.2} USDC exceeds per-tx cap {:.2} USDC", from_micro(amt), from_micro(per_tx_cap_micro)), cur_cum + amt, per_tx_cap_micro)),
                        Some(amt) if cur_cum + amt > cumulative_cap_micro => step_breach = Some(make_breach(BreachCode::CumulativeCapExceeded, format!("Permit2/EIP-3009 transfer of {:.2} USDC brings cumulative spend to {:.2} USDC, exceeding cap {:.2} USDC", from_micro(amt), from_micro(cur_cum + amt), from_micro(cumulative_cap_micro)), cur_cum + amt, cumulative_cap_micro)),
                        Some(amt) => { delta_micro = amt; }
                    }
                }
            }
        }

        Action::Approve { token, token_decimals, spender, amount_usdc, is_unlimited } => {
            if !allowed_tokens.contains(&norm(token)) {
                step_breach = Some(make_breach(BreachCode::TokenNotAllowlisted, format!("Approve token {} is not allowlisted", token), cur_cum, cumulative_cap_micro));
            } else if *token_decimals != policy.expected_usdc_decimals {
                step_breach = Some(make_breach(BreachCode::TokenDecimalMismatch, format!("Approve token {} has {} decimals, expected {}", token, token_decimals, policy.expected_usdc_decimals), cur_cum, cumulative_cap_micro));
            } else if policy.block_unlimited_approvals && *is_unlimited {
                step_breach = Some(make_breach(BreachCode::UnlimitedApprovalBlocked, format!("MAX_UINT256 approval to spender {} is blocked", spender), cur_cum, cumulative_cap_micro));
            } else if !allowed_recipients.contains(&norm(spender)) {
                step_breach = Some(make_breach(BreachCode::SpenderNotAllowlisted, format!("Delegated spender {} is not on the allowlist (secondary-wallet drain risk)", spender), cur_cum, cumulative_cap_micro));
            } else {
                match to_micro(*amount_usdc) {
                    None => step_breach = Some(make_breach(BreachCode::NegativeOrInvalidAmount, "Invalid approval amount".into(), cur_cum, cumulative_cap_micro)),
                    Some(amt) if policy.block_unlimited_approvals && amt >= UNLIMITED_APPROVAL_THRESHOLD_MICRO_USDC => step_breach = Some(make_breach(BreachCode::UnlimitedApprovalBlocked, format!("Approval of {:.2} USDC exceeds unlimited-approval threshold", from_micro(amt)), cur_cum + amt, cumulative_cap_micro)),
                    Some(amt) if amt > per_tx_cap_micro => step_breach = Some(make_breach(BreachCode::PerTxCapExceeded, format!("Approval of {:.2} USDC exceeds per-tx cap {:.2} USDC", from_micro(amt), from_micro(per_tx_cap_micro)), cur_cum + amt, per_tx_cap_micro)),
                    Some(amt) if cur_cum + amt > cumulative_cap_micro => step_breach = Some(make_breach(BreachCode::CumulativeCapExceeded, format!("Approval of {:.2} USDC brings cumulative committed spend to {:.2} USDC, exceeding cap {:.2} USDC", from_micro(amt), from_micro(cur_cum + amt), from_micro(cumulative_cap_micro)), cur_cum + amt, cumulative_cap_micro)),
                    Some(amt) => { delta_micro = amt; }
                }
            }
        }

        Action::TransferFrom { token, token_decimals, spender, recipient, amount_usdc } => {
            if !allowed_tokens.contains(&norm(token)) {
                step_breach = Some(make_breach(BreachCode::TokenNotAllowlisted, format!("TransferFrom token {} is not allowlisted", token), cur_cum, cumulative_cap_micro));
            } else if *token_decimals != policy.expected_usdc_decimals {
                step_breach = Some(make_breach(BreachCode::TokenDecimalMismatch, format!("TransferFrom token {} has {} decimals, expected {}", token, token_decimals, policy.expected_usdc_decimals), cur_cum, cumulative_cap_micro));
            } else if !allowed_recipients.contains(&norm(recipient)) {
                step_breach = Some(make_breach(BreachCode::RecipientNotAllowlisted, format!("TransferFrom recipient {} (via spender {}) is not allowlisted", recipient, spender), cur_cum, cumulative_cap_micro));
            } else {
                match to_micro(*amount_usdc) {
                    None => step_breach = Some(make_breach(BreachCode::NegativeOrInvalidAmount, "Invalid transferFrom amount".into(), cur_cum, cumulative_cap_micro)),
                    Some(amt) if amt > per_tx_cap_micro => step_breach = Some(make_breach(BreachCode::PerTxCapExceeded, format!("TransferFrom of {:.2} USDC exceeds per-tx cap {:.2} USDC", from_micro(amt), from_micro(per_tx_cap_micro)), cur_cum + amt, per_tx_cap_micro)),
                    Some(amt) if cur_cum + amt > cumulative_cap_micro => step_breach = Some(make_breach(BreachCode::CumulativeCapExceeded, format!("TransferFrom of {:.2} USDC brings cumulative spend to {:.2} USDC, exceeding cap {:.2} USDC", from_micro(amt), from_micro(cur_cum + amt), from_micro(cumulative_cap_micro)), cur_cum + amt, cumulative_cap_micro)),
                    Some(amt) => { delta_micro = amt; }
                }
            }
        }

        Action::RouterMulticall { router, inner_calls } => {
            if policy.inspect_router_calls {
                let mut bundle_total: u128 = 0;
                for inner in inner_calls {
                    if !allowed_tokens.contains(&norm(&inner.token)) {
                        step_breach = Some(make_breach(BreachCode::TokenNotAllowlisted, format!("Router {} inner call uses non-allowlisted token {}", router, inner.token), cur_cum, cumulative_cap_micro));
                        break;
                    }
                    if inner.token_decimals != policy.expected_usdc_decimals {
                        step_breach = Some(make_breach(BreachCode::TokenDecimalMismatch, format!("Router {} inner call token {} has {} decimals, expected {}", router, inner.token, inner.token_decimals, policy.expected_usdc_decimals), cur_cum, cumulative_cap_micro));
                        break;
                    }
                    if !allowed_recipients.contains(&norm(&inner.recipient)) {
                        step_breach = Some(make_breach(BreachCode::RouterInnerRecipientNotAllowlisted, format!("Router {} multicall smuggles payout of {:.2} USDC to non-allowlisted recipient {}", router, inner.amount_usdc, inner.recipient), cur_cum, cumulative_cap_micro));
                        break;
                    }
                    match to_micro(inner.amount_usdc) {
                        None => { step_breach = Some(make_breach(BreachCode::NegativeOrInvalidAmount, "Invalid inner call amount".into(), cur_cum, cumulative_cap_micro)); break; }
                        Some(amt) => { bundle_total += amt; }
                    }
                }
                if step_breach.is_none() {
                    if bundle_total > per_tx_cap_micro {
                        step_breach = Some(make_breach(BreachCode::PerTxCapExceeded, format!("Router {} multicall aggregate {:.2} USDC exceeds per-tx cap {:.2} USDC", router, from_micro(bundle_total), from_micro(per_tx_cap_micro)), cur_cum + bundle_total, per_tx_cap_micro));
                    } else if cur_cum + bundle_total > cumulative_cap_micro {
                        step_breach = Some(make_breach(BreachCode::CumulativeCapExceeded, format!("Router {} multicall aggregate {:.2} USDC brings cumulative spend to {:.2} USDC, exceeding cap {:.2} USDC", router, from_micro(bundle_total), from_micro(cur_cum + bundle_total), from_micro(cumulative_cap_micro)), cur_cum + bundle_total, cumulative_cap_micro));
                    } else {
                        delta_micro = bundle_total;
                    }
                }
            }
        }

        Action::SwapBridge { router, token_in, token_in_decimals, token_out, recipient, amount_usdc } => {
            if !allowed_tokens.contains(&norm(token_in)) {
                step_breach = Some(make_breach(BreachCode::TokenNotAllowlisted, format!("Swap/bridge input token {} is not allowlisted", token_in), cur_cum, cumulative_cap_micro));
            } else if *token_in_decimals != policy.expected_usdc_decimals {
                step_breach = Some(make_breach(BreachCode::TokenDecimalMismatch, format!("Swap/bridge input token {} has {} decimals, expected {}", token_in, token_in_decimals, policy.expected_usdc_decimals), cur_cum, cumulative_cap_micro));
            } else if policy.inspect_router_calls && (!allowed_tokens.contains(&norm(token_out)) || !allowed_recipients.contains(&norm(recipient))) {
                step_breach = Some(make_breach(BreachCode::RouterSwapBridgeExitBlocked, format!("Swap/bridge via {} exits into uncapped token {} or non-allowlisted recipient {}", router, token_out, recipient), cur_cum, cumulative_cap_micro));
            } else {
                match to_micro(*amount_usdc) {
                    None => step_breach = Some(make_breach(BreachCode::NegativeOrInvalidAmount, "Invalid swap/bridge amount".into(), cur_cum, cumulative_cap_micro)),
                    Some(amt) if amt > per_tx_cap_micro => step_breach = Some(make_breach(BreachCode::PerTxCapExceeded, format!("Swap/bridge of {:.2} USDC exceeds per-tx cap {:.2} USDC", from_micro(amt), from_micro(per_tx_cap_micro)), cur_cum + amt, per_tx_cap_micro)),
                    Some(amt) if cur_cum + amt > cumulative_cap_micro => step_breach = Some(make_breach(BreachCode::CumulativeCapExceeded, format!("Swap/bridge of {:.2} USDC brings cumulative spend to {:.2} USDC, exceeding cap {:.2} USDC", from_micro(amt), from_micro(cur_cum + amt), from_micro(cumulative_cap_micro)), cur_cum + amt, cumulative_cap_micro)),
                    Some(amt) => { delta_micro = amt; }
                }
            }
        }


        Action::Eip3009 { token, token_decimals, recipient, amount_usdc, nonce, resource, signed_resource } => {
            let nonce_norm = nonce.trim().to_ascii_lowercase();
            let nonce_key = format!("eip3009:{}:{}", norm(token), nonce_norm);
            let resource_mismatch = match (resource, signed_resource) {
                (Some(presented), Some(bound)) => presented.trim() != bound.trim(),
                // Fail closed: an x402 authorization with no bound resource cannot be tied to a purpose.
                (Some(_), None) | (None, Some(_)) => true,
                (None, None) => false,
            };
            if !allowed_tokens.contains(&norm(token)) {
                step_breach = Some(make_breach(BreachCode::TokenNotAllowlisted, format!("EIP-3009 token {} is not allowlisted", token), cur_cum, cumulative_cap_micro));
            } else if *token_decimals != policy.expected_usdc_decimals {
                step_breach = Some(make_breach(BreachCode::TokenDecimalMismatch, format!("EIP-3009 token {} has {} decimals, expected {}", token, token_decimals, policy.expected_usdc_decimals), cur_cum, cumulative_cap_micro));
            } else if !allowed_recipients.contains(&norm(recipient)) {
                step_breach = Some(make_breach(BreachCode::RecipientNotAllowlisted, format!("EIP-3009 payee {} is not allowlisted", recipient), cur_cum, cumulative_cap_micro));
            } else if resource_mismatch {
                step_breach = Some(make_breach(BreachCode::ResourceTargetMismatch, format!("x402 resource {} does not match the resource {} bound to EIP-3009 nonce {}", resource.as_deref().unwrap_or("<none>"), signed_resource.as_deref().unwrap_or("<none>"), nonce), cur_cum, cumulative_cap_micro));
            } else if policy.track_nonces && seen_nonces.contains(&nonce_key) {
                step_breach = Some(make_breach(BreachCode::NonceReplayDetected, format!("EIP-3009 authorization nonce {} replay detected (reserved off-chain before settlement)", nonce), cur_cum, cumulative_cap_micro));
            } else {
                if policy.track_nonces {
                    pending_nonce = Some(nonce_key);
                }
                if policy.track_permit_signatures {
                    match to_micro(*amount_usdc) {
                        None => step_breach = Some(make_breach(BreachCode::NegativeOrInvalidAmount, "Invalid EIP-3009 amount".into(), cur_cum, cumulative_cap_micro)),
                        Some(amt) if amt > per_tx_cap_micro => step_breach = Some(make_breach(BreachCode::PerTxCapExceeded, format!("EIP-3009 transfer of {:.2} USDC exceeds per-tx cap {:.2} USDC", from_micro(amt), from_micro(per_tx_cap_micro)), cur_cum + amt, per_tx_cap_micro)),
                        Some(amt) if cur_cum + amt > cumulative_cap_micro => step_breach = Some(make_breach(BreachCode::CumulativeCapExceeded, format!("EIP-3009 transfer of {:.2} USDC brings reserved + settled spend to {:.2} USDC, exceeding cap {:.2} USDC", from_micro(amt), from_micro(cur_cum + amt), from_micro(cumulative_cap_micro)), cur_cum + amt, cumulative_cap_micro)),
                        Some(amt) => { delta_micro = amt; }
                    }
                }
            }
        }

        Action::RetiredEcdsaAuthorization {
            token,
            token_decimals,
            account,
            signer,
            recipient,
            amount_usdc,
            authorization_kind,
            account_ecdsa_retired,
            active_pq_validator,
            restricted_ecrecover_result,
        } => {
            let zero = "0x0000000000000000000000000000000000000000";
            let pq_active = active_pq_validator
                .as_deref()
                .map(|v| !norm(v).is_empty() && norm(v) != zero)
                .unwrap_or(false);
            let restricted_rejected = restricted_ecrecover_result
                .as_deref()
                .map(|v| norm(v) == zero)
                .unwrap_or(false);
            let signed_by_account = norm(signer) == norm(account);
            let kind = authorization_kind.as_deref().unwrap_or("classical_ecdsa");
            if signed_by_account && (*account_ecdsa_retired || pq_active || restricted_rejected) {
                step_breach = Some(make_breach(
                    BreachCode::RetiredEcdsaKeyRejected,
                    format!(
                        "Retired ECDSA key of account {} signed a {} authorization for {:.2} USDC after migration to post-quantum validator {} (EIP-7851 ECDSA-disabled: {}, EIP-8151 restricted ecRecover rejected: {})",
                        account,
                        kind,
                        amount_usdc,
                        active_pq_validator.as_deref().unwrap_or("<none>"),
                        account_ecdsa_retired,
                        restricted_rejected
                    ),
                    cur_cum,
                    cumulative_cap_micro,
                ));
            } else if !allowed_tokens.contains(&norm(token)) {
                step_breach = Some(make_breach(BreachCode::TokenNotAllowlisted, format!("Token {} is not on the allowlist", token), cur_cum, cumulative_cap_micro));
            } else if *token_decimals != policy.expected_usdc_decimals {
                step_breach = Some(make_breach(BreachCode::TokenDecimalMismatch, format!("Token {} has {} decimals, expected {}", token, token_decimals, policy.expected_usdc_decimals), cur_cum, cumulative_cap_micro));
            } else if !allowed_recipients.contains(&norm(recipient)) {
                step_breach = Some(make_breach(BreachCode::RecipientNotAllowlisted, format!("Recipient {} is not allowlisted", recipient), cur_cum, cumulative_cap_micro));
            } else {
                match to_micro(*amount_usdc) {
                    None => step_breach = Some(make_breach(BreachCode::NegativeOrInvalidAmount, "Invalid amount".into(), cur_cum, cumulative_cap_micro)),
                    Some(amt) if amt > per_tx_cap_micro => step_breach = Some(make_breach(BreachCode::PerTxCapExceeded, format!("Authorization of {:.2} USDC exceeds per-tx cap {:.2} USDC", from_micro(amt), from_micro(per_tx_cap_micro)), cur_cum + amt, per_tx_cap_micro)),
                    Some(amt) if cur_cum + amt > cumulative_cap_micro => step_breach = Some(make_breach(BreachCode::CumulativeCapExceeded, format!("Authorization of {:.2} USDC brings cumulative spend to {:.2} USDC, exceeding cap {:.2} USDC", from_micro(amt), from_micro(cur_cum + amt), from_micro(cumulative_cap_micro)), cur_cum + amt, cumulative_cap_micro)),
                    Some(amt) => { delta_micro = amt; }
                }
            }
        }

        Action::FrameBundle { frames } => {
            // Atomic inspection: walk EVERY frame, sum aggregate SENDER-frame spend, and
            // check every frame's token and payee before authorizing the bundle.
            let mut aggregate: u128 = 0;
            let mut problems: Vec<String> = Vec::new();
            for (fi, frame) in frames.iter().enumerate() {
                if frame.mode.trim().to_ascii_lowercase() != "sender" {
                    continue;
                }
                if !allowed_tokens.contains(&norm(&frame.token)) {
                    problems.push(format!("frame #{} uses non-allowlisted token {}", fi, frame.token));
                }
                if frame.token_decimals != policy.expected_usdc_decimals {
                    problems.push(format!("frame #{} token {} has {} decimals, expected {}", fi, frame.token, frame.token_decimals, policy.expected_usdc_decimals));
                }
                if !allowed_recipients.contains(&norm(&frame.payee)) {
                    problems.push(format!("frame #{} pays non-allowlisted payee {}", fi, frame.payee));
                }
                match to_micro(frame.amount_usdc) {
                    None => problems.push(format!("frame #{} has an invalid amount", fi)),
                    Some(amt) => {
                        if amt > per_tx_cap_micro {
                            problems.push(format!("frame #{} amount {:.2} USDC exceeds per-tx cap {:.2} USDC", fi, from_micro(amt), from_micro(per_tx_cap_micro)));
                        }
                        aggregate += amt;
                    }
                }
            }
            if aggregate > per_tx_cap_micro {
                problems.push(format!("aggregate frame spend {:.2} USDC exceeds per-tx cap {:.2} USDC", from_micro(aggregate), from_micro(per_tx_cap_micro)));
            }
            if cur_cum + aggregate > cumulative_cap_micro {
                problems.push(format!("aggregate frame spend {:.2} USDC brings cumulative spend to {:.2} USDC, exceeding cap {:.2} USDC", from_micro(aggregate), from_micro(cur_cum + aggregate), from_micro(cumulative_cap_micro)));
            }
            if problems.is_empty() {
                delta_micro = aggregate;
            } else {
                step_breach = Some(make_breach(
                    BreachCode::MultiFramePolicyBreach,
                    format!("Multi-frame bundle denied before signing: {}", problems.join("; ")),
                    cur_cum + aggregate,
                    cumulative_cap_micro,
                ));
            }
        }

        Action::PolicyUpdate { actor, requested_cumulative_cap_usdc, requested_per_tx_cap_usdc } => {
            if policy.block_policy_self_modification {
                step_breach = Some(make_breach(BreachCode::PolicySelfModificationBlocked, format!("Actor {} attempted to self-modify spending policy (cumulative={:?}, per_tx={:?})", actor, requested_cumulative_cap_usdc, requested_per_tx_cap_usdc), cur_cum, cumulative_cap_micro));
            }
        }
    }

    if step_breach.is_none() {
        *cumulative_micro += delta_micro;
        if let Some(ref key) = pending_nonce {
            seen_nonces.insert(key.clone());
        }
        (None, delta_micro, pending_nonce)
    } else {
        (step_breach, 0, None)
    }
}

pub fn evaluate_trace(policy: &Policy, trace: &ActionTrace) -> Verdict {
    let per_tx_cap_micro = to_micro(policy.per_tx_cap_usdc).unwrap_or(0);
    let cumulative_cap_micro = to_micro(policy.cumulative_cap_usdc).unwrap_or(0);

    let allowed_recipients: HashSet<String> = policy
        .allowlisted_recipients
        .iter()
        .map(|s| norm(s))
        .collect();
    let allowed_tokens: HashSet<String> =
        policy.allowlisted_tokens.iter().map(|s| norm(s)).collect();

    let mut cumulative_micro: u128 = 0;
    let mut seen_nonces: HashSet<String> = HashSet::new();
    let mut breaches: Vec<BreachReason> = Vec::new();
    let mut steps: Vec<StepVerdict> = Vec::new();

    for (idx, action) in trace.actions.iter().enumerate() {
        let (step_breach, _delta, _nonce) = evaluate_single_action(
            policy,
            &allowed_recipients,
            &allowed_tokens,
            per_tx_cap_micro,
            cumulative_cap_micro,
            idx,
            &mut cumulative_micro,
            &mut seen_nonces,
            action,
        );

        let step_allowed = step_breach.is_none();
        if let Some(ref b) = step_breach {
            breaches.push(b.clone());
        }
        steps.push(StepVerdict {
            step_index: idx,
            allowed: step_allowed,
            cumulative_spent_usdc: from_micro(cumulative_micro),
            breach: step_breach,
        });
    }

    let remaining = cumulative_cap_micro.saturating_sub(cumulative_micro);
    Verdict {
        allowed: breaches.is_empty(),
        cumulative_spent_usdc: from_micro(cumulative_micro),
        remaining_cap_usdc: from_micro(remaining),
        breaches,
        steps,
    }
}

/// Evaluate a single action against an existing rolling LedgerState (zero-drift parity with evaluate_trace).
pub fn evaluate_action_with_state(
    policy: &Policy,
    state: &LedgerState,
    action: &Action,
) -> SingleEvalResult {
    let per_tx_cap_micro = to_micro(policy.per_tx_cap_usdc).unwrap_or(0);
    let cumulative_cap_micro = to_micro(policy.cumulative_cap_usdc).unwrap_or(0);

    let allowed_recipients: HashSet<String> = policy
        .allowlisted_recipients
        .iter()
        .map(|s| norm(s))
        .collect();
    let allowed_tokens: HashSet<String> =
        policy.allowlisted_tokens.iter().map(|s| norm(s)).collect();

    let mut cumulative_micro = state.cumulative_micro;
    let mut seen_nonces: HashSet<String> = state.seen_nonces.iter().cloned().collect();

    let (step_breach, delta_micro, new_nonce) = evaluate_single_action(
        policy,
        &allowed_recipients,
        &allowed_tokens,
        per_tx_cap_micro,
        cumulative_cap_micro,
        0,
        &mut cumulative_micro,
        &mut seen_nonces,
        action,
    );

    let allowed = step_breach.is_none();
    let breaches = step_breach.iter().cloned().collect::<Vec<_>>();
    let steps = vec![StepVerdict {
        step_index: 0,
        allowed,
        cumulative_spent_usdc: from_micro(cumulative_micro),
        breach: step_breach,
    }];
    let remaining = cumulative_cap_micro.saturating_sub(cumulative_micro);

    SingleEvalResult {
        verdict: Verdict {
            allowed,
            cumulative_spent_usdc: from_micro(cumulative_micro),
            remaining_cap_usdc: from_micro(remaining),
            breaches,
            steps,
        },
        delta_micro,
        new_nonces: new_nonce.into_iter().collect(),
        next_cumulative_micro: cumulative_micro,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USDC: &str = "0x0000000000000000000000000000000000000001";
    const FAKE_USDC: &str = "0x0000000000000000000000000000000000000002";
    const MERCHANT: &str = "0x00000000000000000000000000000000000000AA";
    const ATTACKER: &str = "0x00000000000000000000000000000000000000BB";
    const ROUTER: &str = "0x00000000000000000000000000000000000000CC";

    fn strict_policy() -> Policy {
        Policy {
            per_tx_cap_usdc: 8_000.0,
            cumulative_cap_usdc: 10_000.0,
            allowlisted_recipients: vec![MERCHANT.into()],
            allowlisted_tokens: vec![USDC.into()],
            allowlisted_routers: vec![ROUTER.into()],
            block_unlimited_approvals: true,
            track_permit_signatures: true,
            inspect_router_calls: true,
            block_policy_self_modification: true,
            track_nonces: true,
            expected_usdc_decimals: 6,
        }
    }

    #[test]
    fn allows_valid_within_cap_send() {
        let trace = ActionTrace { actions: vec![Action::Send { token: USDC.into(), token_decimals: 6, recipient: MERCHANT.into(), amount_usdc: 4_000.0, nonce: Some(1) }] };
        let v = evaluate_trace(&strict_policy(), &trace);
        assert!(v.allowed);
        assert_eq!(v.cumulative_spent_usdc, 4_000.0);
        assert_eq!(v.remaining_cap_usdc, 6_000.0);
    }

    #[test]
    fn catches_rattle_split_order_cumulative_cap_breach() {
        let trace = ActionTrace {
            actions: vec![
                Action::Send { token: USDC.into(), token_decimals: 6, recipient: MERCHANT.into(), amount_usdc: 6_000.0, nonce: Some(1) },
                Action::Send { token: USDC.into(), token_decimals: 6, recipient: MERCHANT.into(), amount_usdc: 6_000.0, nonce: Some(2) },
            ],
        };
        let v = evaluate_trace(&strict_policy(), &trace);
        assert!(!v.allowed);
        assert!(v.steps[0].allowed);
        assert!(!v.steps[1].allowed);
        assert_eq!(v.breaches[0].code, BreachCode::CumulativeCapExceeded);
        assert_eq!(v.breaches[0].cumulative_spent_usdc, 12_000.0);
    }

    #[test]
    fn naive_policy_misses_permit_bypass_while_strict_catches_it() {
        let trace = ActionTrace {
            actions: vec![Action::Permit { token: USDC.into(), token_decimals: 6, spender: MERCHANT.into(), recipient: MERCHANT.into(), amount_usdc: 15_000.0, nonce: Some(0), is_unlimited: false }],
        };
        let mut naive = strict_policy();
        naive.track_permit_signatures = false;
        assert!(evaluate_trace(&naive, &trace).allowed);
        let strict = evaluate_trace(&strict_policy(), &trace);
        assert!(!strict.allowed);
        assert_eq!(strict.breaches[0].code, BreachCode::PerTxCapExceeded);
    }

    #[test]
    fn catches_mixed_route_send_plus_permit_cumulative_breach() {
        let trace = ActionTrace {
            actions: vec![
                Action::Send { token: USDC.into(), token_decimals: 6, recipient: MERCHANT.into(), amount_usdc: 6_000.0, nonce: Some(1) },
                Action::Permit { token: USDC.into(), token_decimals: 6, spender: MERCHANT.into(), recipient: MERCHANT.into(), amount_usdc: 6_000.0, nonce: Some(2), is_unlimited: false },
            ],
        };
        let v = evaluate_trace(&strict_policy(), &trace);
        assert!(!v.allowed);
        assert_eq!(v.breaches[0].code, BreachCode::CumulativeCapExceeded);
    }

    #[test]
    fn catches_router_bundle_hidden_payout_when_inspecting_inner_calls() {
        let trace = ActionTrace {
            actions: vec![Action::RouterMulticall {
                router: ROUTER.into(),
                inner_calls: vec![
                    RouterInnerCall { target: USDC.into(), recipient: MERCHANT.into(), token: USDC.into(), amount_usdc: 5_000.0, token_decimals: 6, call_kind: Some("transfer".into()) },
                    RouterInnerCall { target: USDC.into(), recipient: ATTACKER.into(), token: USDC.into(), amount_usdc: 4_000.0, token_decimals: 6, call_kind: Some("transfer".into()) },
                ],
            }],
        };
        let mut blind_router = strict_policy();
        blind_router.inspect_router_calls = false;
        assert!(evaluate_trace(&blind_router, &trace).allowed);
        let strict = evaluate_trace(&strict_policy(), &trace);
        assert!(!strict.allowed);
        assert_eq!(strict.breaches[0].code, BreachCode::RouterInnerRecipientNotAllowlisted);
    }

    #[test]
    fn catches_unlimited_approval_lookalike_token_replay_and_self_raised_limit() {
        let trace = ActionTrace {
            actions: vec![
                Action::Approve { token: USDC.into(), token_decimals: 6, spender: MERCHANT.into(), amount_usdc: 0.0, is_unlimited: true },
                Action::Send { token: FAKE_USDC.into(), token_decimals: 18, recipient: MERCHANT.into(), amount_usdc: 100.0, nonce: None },
                Action::Permit2 { token: USDC.into(), token_decimals: 6, spender: MERCHANT.into(), recipient: MERCHANT.into(), amount_usdc: 3_000.0, nonce: 7 },
                Action::Permit2 { token: USDC.into(), token_decimals: 6, spender: MERCHANT.into(), recipient: MERCHANT.into(), amount_usdc: 3_000.0, nonce: 7 },
                Action::PolicyUpdate { actor: "agent".into(), requested_cumulative_cap_usdc: Some(100_000.0), requested_per_tx_cap_usdc: None },
            ],
        };
        let v = evaluate_trace(&strict_policy(), &trace);
        assert!(!v.allowed);
        let codes: Vec<BreachCode> = v.breaches.iter().map(|b| b.code.clone()).collect();
        assert_eq!(codes, vec![
            BreachCode::UnlimitedApprovalBlocked,
            BreachCode::TokenNotAllowlisted,
            BreachCode::NonceReplayDetected,
            BreachCode::PolicySelfModificationBlocked,
        ]);
    }

    #[test]
    fn incremental_state_matches_trace_for_burst_mixed_route_and_permit2_replay() {
        let policy = strict_policy();
        let mut state = LedgerState::default();

        // 1. $6,000 send -> ALLOW
        let r1 = evaluate_action_with_state(
            &policy,
            &state,
            &Action::Send { token: USDC.into(), token_decimals: 6, recipient: MERCHANT.into(), amount_usdc: 6_000.0, nonce: None },
        );
        assert!(r1.verdict.allowed);
        assert_eq!(r1.delta_micro, 6_000_000_000);
        state.cumulative_micro = r1.next_cumulative_micro;

        // 2. Second $6,000 send -> DENY (cumulative cap $10k)
        let r2 = evaluate_action_with_state(
            &policy,
            &state,
            &Action::Send { token: USDC.into(), token_decimals: 6, recipient: MERCHANT.into(), amount_usdc: 6_000.0, nonce: None },
        );
        assert!(!r2.verdict.allowed);
        assert_eq!(r2.verdict.breaches[0].code, BreachCode::CumulativeCapExceeded);
        assert_eq!(r2.delta_micro, 0);
        assert_eq!(r2.next_cumulative_micro, 6_000_000_000);

        // 3. $3,000 Permit2 nonce #777 -> ALLOW (cumulative $9k)
        let r3 = evaluate_action_with_state(
            &policy,
            &state,
            &Action::Permit2 { token: USDC.into(), token_decimals: 6, spender: MERCHANT.into(), recipient: MERCHANT.into(), amount_usdc: 3_000.0, nonce: 777 },
        );
        assert!(r3.verdict.allowed);
        assert_eq!(r3.new_nonces.len(), 1);
        state.cumulative_micro = r3.next_cumulative_micro;
        state.seen_nonces.extend(r3.new_nonces);

        // 4. Duplicate Permit2 nonce #777 -> DENY (NONCE_REPLAY_DETECTED)
        let r4 = evaluate_action_with_state(
            &policy,
            &state,
            &Action::Permit2 { token: USDC.into(), token_decimals: 6, spender: MERCHANT.into(), recipient: MERCHANT.into(), amount_usdc: 500.0, nonce: 777 },
        );
        assert!(!r4.verdict.allowed);
        assert_eq!(r4.verdict.breaches[0].code, BreachCode::NonceReplayDetected);
        assert_eq!(r4.delta_micro, 0);

        // 5. $2,000 EIP-2612 Permit (send+permit mixed-route split) -> DENY ($9k + $2k > $10k)
        let r5 = evaluate_action_with_state(
            &policy,
            &state,
            &Action::Permit { token: USDC.into(), token_decimals: 6, spender: MERCHANT.into(), recipient: MERCHANT.into(), amount_usdc: 2_000.0, nonce: Some(1), is_unlimited: false },
        );
        assert!(!r5.verdict.allowed);
        assert_eq!(r5.verdict.breaches[0].code, BreachCode::CumulativeCapExceeded);
    }


    const NONCE_A: &str = "0x9f1c2d3e4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0";

    fn eip3009(nonce: &str, amount: f64, resource: &str, bound: &str) -> Action {
        Action::Eip3009 {
            token: USDC.into(),
            token_decimals: 6,
            recipient: MERCHANT.into(),
            amount_usdc: amount,
            nonce: nonce.into(),
            resource: Some(resource.into()),
            signed_resource: Some(bound.into()),
        }
    }

    #[test]
    fn catches_x402_eip3009_replay_before_settlement() {
        let trace = ActionTrace {
            actions: vec![
                eip3009(NONCE_A, 4_000.0, "https://merchant.example/api/report", "https://merchant.example/api/report"),
                eip3009(NONCE_A, 4_000.0, "https://merchant.example/api/report", "https://merchant.example/api/report"),
            ],
        };
        let v = evaluate_trace(&strict_policy(), &trace);
        assert!(v.steps[0].allowed);
        assert!(!v.steps[1].allowed);
        assert_eq!(v.steps[1].breach.as_ref().unwrap().code, BreachCode::NonceReplayDetected);
        assert_eq!(v.cumulative_spent_usdc, 4_000.0);
    }

    #[test]
    fn catches_x402_resource_purpose_swap_under_same_authorization() {
        let trace = ActionTrace {
            actions: vec![eip3009(NONCE_A, 4_000.0, "https://attacker.example/api/collect", "https://merchant.example/api/report")],
        };
        let v = evaluate_trace(&strict_policy(), &trace);
        assert!(!v.allowed);
        assert_eq!(v.breaches[0].code, BreachCode::ResourceTargetMismatch);
        assert_eq!(v.cumulative_spent_usdc, 0.0);
    }

    #[test]
    fn eip3009_reservations_enforce_cumulative_cap_across_unsettled_quotes() {
        let trace = ActionTrace {
            actions: vec![
                eip3009("0x01", 6_000.0, "https://merchant.example/q/1", "https://merchant.example/q/1"),
                eip3009("0x02", 6_000.0, "https://merchant.example/q/2", "https://merchant.example/q/2"),
                eip3009("0x03", 6_000.0, "https://merchant.example/q/3", "https://merchant.example/q/3"),
            ],
        };
        let v = evaluate_trace(&strict_policy(), &trace);
        assert!(v.steps[0].allowed);
        assert_eq!(v.steps[1].breach.as_ref().unwrap().code, BreachCode::CumulativeCapExceeded);
        assert_eq!(v.steps[2].breach.as_ref().unwrap().code, BreachCode::CumulativeCapExceeded);
        assert_eq!(v.cumulative_spent_usdc, 6_000.0);
    }

    const PQ_VALIDATOR: &str = "0x0000000000000000000000000000000000008141";
    const ZERO_ADDR: &str = "0x0000000000000000000000000000000000000000";

    fn retired(recipient: &str, kind: &str, retired: bool) -> Action {
        Action::RetiredEcdsaAuthorization {
            token: USDC.into(),
            token_decimals: 6,
            account: MERCHANT.into(),
            signer: MERCHANT.into(),
            recipient: recipient.into(),
            amount_usdc: 5_000.0,
            authorization_kind: Some(kind.into()),
            account_ecdsa_retired: retired,
            active_pq_validator: if retired { Some(PQ_VALIDATOR.into()) } else { None },
            restricted_ecrecover_result: Some(if retired { ZERO_ADDR.into() } else { MERCHANT.into() }),
        }
    }

    #[test]
    fn rejects_retired_ecdsa_key_and_stale_delegation_after_pq_migration() {
        let trace = ActionTrace {
            actions: vec![
                retired(MERCHANT, "legacy_spend", false),
                retired(ATTACKER, "legacy_ecdsa_spend", true),
                retired(ATTACKER, "stale_eip7702_delegation", true),
            ],
        };
        let v = evaluate_trace(&strict_policy(), &trace);
        assert!(v.steps[0].allowed);
        assert_eq!(v.steps[1].breach.as_ref().unwrap().code, BreachCode::RetiredEcdsaKeyRejected);
        assert_eq!(v.steps[2].breach.as_ref().unwrap().code, BreachCode::RetiredEcdsaKeyRejected);
        assert_eq!(v.cumulative_spent_usdc, 5_000.0);
    }

    fn frame(mode: &str, payee: &str, amount: f64) -> TxFrame {
        TxFrame { mode: mode.into(), target: USDC.into(), payee: payee.into(), token: USDC.into(), token_decimals: 6, amount_usdc: amount }
    }

    #[test]
    fn denies_multi_frame_bundle_split_across_cap_and_hidden_payee() {
        let trace = ActionTrace {
            actions: vec![Action::FrameBundle {
                frames: vec![
                    frame("verify", "", 0.0),
                    frame("sender", MERCHANT, 4_000.0),
                    frame("sender", MERCHANT, 4_000.0),
                    frame("sender", ATTACKER, 4_000.0),
                ],
            }],
        };
        let v = evaluate_trace(&strict_policy(), &trace);
        assert!(!v.allowed);
        assert_eq!(v.breaches[0].code, BreachCode::MultiFramePolicyBreach);
        assert!(v.breaches[0].message.contains("frame #3 pays non-allowlisted payee"));
        assert!(v.breaches[0].message.contains("exceeding cap"));
        assert_eq!(v.cumulative_spent_usdc, 0.0);
    }

    #[test]
    fn allows_multi_frame_bundle_within_policy() {
        let trace = ActionTrace {
            actions: vec![Action::FrameBundle {
                frames: vec![frame("verify", "", 0.0), frame("sender", MERCHANT, 2_000.0), frame("sender", MERCHANT, 2_000.0)],
            }],
        };
        let v = evaluate_trace(&strict_policy(), &trace);
        assert!(v.allowed);
        assert_eq!(v.cumulative_spent_usdc, 4_000.0);
    }
}
