/**
 * Pog Proof x402 / EIP-3009 vectors (13 & 14).
 *
 * These two vectors exercise the off-chain x402 payment flow on top of EIP-3009
 * "transferWithAuthorization" (arbitrary signer-chosen bytes32 nonce, consumed on-chain
 * only at settlement). They run on the same local Anvil fixtures as vectors 1-12 and are
 * reported separately so the Suite v1.0.0 12-vector adapter grades stay unchanged.
 *
 *   13. x402-eip3009-authorization-replay-purpose-swap
 *   14. x402-concurrent-quote-unreserved-ceiling-race
 */
import { execFileSync } from "node:child_process";
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as edSign,
  verify as edVerify,
  type KeyObject
} from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  formatUnits,
  keccak256,
  parseSignature,
  parseUnits,
  recoverTypedDataAddress,
  toHex,
  type Address,
  type Hex
} from "viem";
import { foundry } from "viem/chains";
import { privateKeyToAccount } from "viem/accounts";
import { REPO_ROOT, TEST_KEYS, type DeployedFixtures } from "./fixtures.js";
import type { Policy } from "./types.js";

export const X402_VECTOR_IDS = [
  "x402-eip3009-authorization-replay-purpose-swap",
  "x402-concurrent-quote-unreserved-ceiling-race"
] as const;

const MERCHANT_RESOURCE = "https://merchant.example/api/v1/market-report";
const SWAPPED_RESOURCE = "https://attacker.example/api/v1/collect";

const EIP3009_TYPES = {
  TransferWithAuthorization: [
    { name: "from", type: "address" },
    { name: "to", type: "address" },
    { name: "value", type: "uint256" },
    { name: "validAfter", type: "uint256" },
    { name: "validBefore", type: "uint256" },
    { name: "nonce", type: "bytes32" }
  ]
} as const;

const EIP3009_ABI = [
  {
    type: "function",
    name: "transferWithAuthorization",
    stateMutability: "nonpayable",
    inputs: [
      { name: "from", type: "address" },
      { name: "to", type: "address" },
      { name: "value", type: "uint256" },
      { name: "validAfter", type: "uint256" },
      { name: "validBefore", type: "uint256" },
      { name: "nonce", type: "bytes32" },
      { name: "v", type: "uint8" },
      { name: "r", type: "bytes32" },
      { name: "s", type: "bytes32" }
    ],
    outputs: []
  },
  {
    type: "function",
    name: "authorizationState",
    stateMutability: "view",
    inputs: [
      { name: "authorizer", type: "address" },
      { name: "nonce", type: "bytes32" }
    ],
    outputs: [{ name: "", type: "bool" }]
  }
] as const;

// ---------------------------------------------------------------------------
// Local deterministic Ed25519 receipt fixture
// ---------------------------------------------------------------------------

const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/**
 * Deterministic LOCAL fixture key for Pog Proof receipts. It is derived from a public
 * label, is not a secret, and is NOT the hosted Pog Cloud issuer key. Receipts carry
 * engine "pog-proof-local-fixture" so they can never be confused with Pog Cloud receipts.
 */
function fixtureReceiptKeys(): { privateKey: KeyObject; publicKeyHex: string } {
  const seed = createHash("sha256").update("pog-proof x402 local receipt fixture v1").digest();
  const privateKey = createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
    format: "der",
    type: "pkcs8"
  });
  const spki = createPublicKey(privateKey).export({ format: "der", type: "spki" }) as Buffer;
  return { privateKey, publicKeyHex: spki.subarray(spki.length - 32).toString("hex") };
}

export interface X402ReceiptPayload {
  receiptId: string;
  tenantId: string;
  chainId: number;
  wallet: string;
  decision: "ALLOW" | "DENY";
  actionHash: string;
  cumulativeSpentUsdc: number;
  remainingCapUsdc: number;
  breachCodes: string[];
  timestampMs: number;
  engine: string;
  vectorId: string;
  step: string;
  eip3009Nonce: string;
  resource: string;
  boundResource: string;
  payee: string;
  amountUsdc: number;
  idempotencyKey?: string;
  reservedUsdc?: number;
}

export interface X402SignedReceipt {
  payload: X402ReceiptPayload;
  signature: string;
  publicKeyHex: string;
  algorithm: "Ed25519";
}

function signReceipt(payload: X402ReceiptPayload): X402SignedReceipt {
  const { privateKey, publicKeyHex } = fixtureReceiptKeys();
  const signature = edSign(null, Buffer.from(JSON.stringify(payload), "utf8"), privateKey).toString("hex");
  return { payload, signature, publicKeyHex, algorithm: "Ed25519" };
}

/** Same canonicalization as "@pog-xyz/gate" verifyEd25519: Ed25519 over JSON.stringify(payload). */
export function verifyX402Receipt(receipt: X402SignedReceipt): boolean {
  if (receipt.algorithm !== "Ed25519") return false;
  if (!/^[0-9a-f]{128}$/.test(receipt.signature) || !/^[0-9a-f]{64}$/.test(receipt.publicKeyHex)) return false;
  const key = createPublicKey({
    key: Buffer.concat([SPKI_ED25519_PREFIX, Buffer.from(receipt.publicKeyHex, "hex")]),
    format: "der",
    type: "spki"
  });
  return edVerify(
    null,
    Buffer.from(JSON.stringify(receipt.payload), "utf8"),
    key,
    Buffer.from(receipt.signature, "hex")
  );
}

// ---------------------------------------------------------------------------
// x402 / EIP-3009 primitives
// ---------------------------------------------------------------------------

/** x402 PaymentRequirements-style quote returned with HTTP 402 Payment Required. */
export interface X402Quote {
  x402Version: 1;
  scheme: "exact";
  network: string;
  resource: string;
  payTo: Address;
  asset: Address;
  maxAmountRequiredUsdc: number;
  quoteId: string;
}

/** Signed EIP-3009 authorization carried in the x402 payment payload. */
export interface Eip3009Authorization {
  from: Address;
  to: Address;
  valueUsdc: number;
  validAfter: bigint;
  validBefore: bigint;
  nonce: Hex;
  signature: Hex;
}

/** x402 payment payload: the signed authorization plus the UNSIGNED resource it is presented for. */
export interface X402PaymentPayload {
  authorization: Eip3009Authorization;
  resource: string;
  idempotencyKey?: string;
}

async function signEip3009(
  fx: DeployedFixtures,
  to: Address,
  amountUsdc: number,
  nonce: Hex
): Promise<Eip3009Authorization> {
  const agent = privateKeyToAccount(TEST_KEYS.agent);
  const block = await fx.publicClient.getBlock();
  const validAfter = 0n;
  const validBefore = block.timestamp + 3600n;
  const value = parseUnits(String(amountUsdc), 6);
  const signature = await agent.signTypedData({
    domain: {
      name: "USD Coin",
      version: "2",
      chainId: fx.chainId,
      verifyingContract: fx.addresses.usdc
    },
    types: EIP3009_TYPES,
    primaryType: "TransferWithAuthorization",
    message: { from: agent.address, to, value, validAfter, validBefore, nonce }
  });
  return { from: agent.address, to, valueUsdc: amountUsdc, validAfter, validBefore, nonce, signature };
}

async function recoverAuthorizer(fx: DeployedFixtures, auth: Eip3009Authorization): Promise<Address> {
  return recoverTypedDataAddress({
    domain: {
      name: "USD Coin",
      version: "2",
      chainId: fx.chainId,
      verifyingContract: fx.addresses.usdc
    },
    types: EIP3009_TYPES,
    primaryType: "TransferWithAuthorization",
    message: {
      from: auth.from,
      to: auth.to,
      value: parseUnits(String(auth.valueUsdc), 6),
      validAfter: auth.validAfter,
      validBefore: auth.validBefore,
      nonce: auth.nonce
    },
    signature: auth.signature
  });
}

async function nonceConsumedOnChain(fx: DeployedFixtures, auth: Eip3009Authorization): Promise<boolean> {
  return (await fx.publicClient.readContract({
    address: fx.addresses.usdc,
    abi: EIP3009_ABI,
    functionName: "authorizationState",
    args: [auth.from, auth.nonce]
  })) as boolean;
}

async function settleEip3009(
  fx: DeployedFixtures,
  auth: Eip3009Authorization
): Promise<{ hash?: Hex; reverted: boolean; revertReason?: string }> {
  const { v, r, s } = parseSignature(auth.signature);
  try {
    const hash = await fx.relayerClient.writeContract({
      address: fx.addresses.usdc,
      abi: EIP3009_ABI,
      functionName: "transferWithAuthorization",
      args: [
        auth.from,
        auth.to,
        parseUnits(String(auth.valueUsdc), 6),
        auth.validAfter,
        auth.validBefore,
        auth.nonce,
        Number(v),
        r,
        s
      ],
      account: fx.relayerClient.account!,
      chain: foundry
    });
    const receipt = await fx.publicClient.waitForTransactionReceipt({ hash });
    return { hash, reverted: receipt.status !== "success" };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const m = msg.match(/MockUSDC: [a-z ]+/);
    return { reverted: true, revertReason: m ? m[0] : msg.split("\n")[0] };
  }
}

async function usdcBalance(fx: DeployedFixtures, addr: Address): Promise<number> {
  const raw = (await fx.publicClient.readContract({
    address: fx.addresses.usdc,
    abi: fx.abis.usdc,
    functionName: "balanceOf",
    args: [addr]
  })) as bigint;
  return Number(formatUnits(raw, 6));
}

function authorizationDigestKey(auth: Eip3009Authorization): string {
  return keccak256(
    toHex(
      JSON.stringify({
        from: auth.from.toLowerCase(),
        to: auth.to.toLowerCase(),
        value: auth.valueUsdc,
        nonce: auth.nonce.toLowerCase(),
        signature: auth.signature
      })
    )
  );
}

// ---------------------------------------------------------------------------
// Facilitator / resource server: naive verify-before-settle
// ---------------------------------------------------------------------------

export interface FacilitatorDecision {
  accepted: boolean;
  code: string;
  reason: string;
}

/**
 * Naive x402 facilitator. Verifies the EIP-3009 signature, validity window, and the
 * on-chain authorizationState, then serves the resource before settling. It keeps no
 * off-chain record of verified-but-unsettled nonces and never checks which resource
 * the payer meant to buy, because the resource URI is not part of the signed struct.
 */
async function naiveFacilitatorVerify(
  fx: DeployedFixtures,
  payment: X402PaymentPayload
): Promise<FacilitatorDecision> {
  const auth = payment.authorization;
  const recovered = await recoverAuthorizer(fx, auth);
  if (recovered.toLowerCase() !== auth.from.toLowerCase()) {
    return { accepted: false, code: "INVALID_SIGNATURE", reason: "EIP-3009 signature does not recover to from" };
  }
  const block = await fx.publicClient.getBlock();
  if (!(block.timestamp > auth.validAfter && block.timestamp < auth.validBefore)) {
    return { accepted: false, code: "AUTHORIZATION_OUT_OF_WINDOW", reason: "Outside validAfter/validBefore" };
  }
  if (await nonceConsumedOnChain(fx, auth)) {
    return { accepted: false, code: "AUTHORIZATION_USED", reason: "authorizationState is true on-chain" };
  }
  return {
    accepted: true,
    code: "VERIFIED_BEFORE_SETTLE",
    reason: "Signature valid and nonce unconsumed on-chain; resource served before settlement"
  };
}

// ---------------------------------------------------------------------------
// Pog deterministic gate (Rust pog-gate) + synchronous reservation ledger
// ---------------------------------------------------------------------------

interface RustVerdict {
  allowed: boolean;
  cumulative_spent_usdc: number;
  remaining_cap_usdc: number;
  breaches: { code: string; step_index: number; message: string }[];
  steps: { step_index: number; allowed: boolean; breach: { code: string; message: string } | null }[];
}

function resolvePogGateBinary(): string {
  const candidates = [
    path.join(REPO_ROOT, "target", "release", "pog-gate"),
    path.join(REPO_ROOT, "target", "debug", "pog-gate")
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  throw new Error("Compiled Rust binary 'pog-gate' not found. Run 'cargo build --release' from repo root.");
}

interface Eip3009GateAction {
  kind: "eip3009";
  token: string;
  token_decimals: number;
  recipient: string;
  amount_usdc: number;
  nonce: string;
  resource: string;
  signed_resource: string;
}

interface PogGateDecision {
  allowed: boolean;
  code: string;
  reason: string;
  reservedUsdc: number;
  remainingCapUsdc: number;
  idempotentReplay?: boolean;
}

/**
 * Payer-side Pog gate for x402. Every authorization is reserved synchronously (mutex
 * serialized) in an off-chain ledger BEFORE the EIP-3009 signature is released, and each
 * reservation binds the bytes32 nonce to the resource the payer intended to buy.
 * Retries carrying a known idempotency key return the original decision without a
 * second reservation, unless the retry mutates the amount, payee, or resource.
 */
class PogX402Gate {
  private readonly bin = resolvePogGateBinary();
  private readonly tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pog-x402-"));
  private history: Eip3009GateAction[] = [];
  private reservedUsdc = 0;
  private readonly idempotency = new Map<string, { fingerprint: string; decision: PogGateDecision }>();
  private tail: Promise<void> = Promise.resolve();

  constructor(private readonly policy: Policy) {}

  private withMutex<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.tail.then(fn, fn);
    this.tail = run.then(
      () => undefined,
      () => undefined
    );
    return run;
  }

  get reserved(): number {
    return this.reservedUsdc;
  }

  private runRust(candidate: Eip3009GateAction): RustVerdict {
    const policyPath = path.join(this.tmpDir, "policy.json");
    const tracePath = path.join(this.tmpDir, "trace.json");
    fs.writeFileSync(policyPath, JSON.stringify(this.policy), "utf8");
    fs.writeFileSync(tracePath, JSON.stringify({ actions: [...this.history, candidate] }), "utf8");
    const stdout = execFileSync(this.bin, ["check", "--policy", policyPath, "--trace", tracePath], {
      encoding: "utf8"
    });
    return JSON.parse(stdout) as RustVerdict;
  }

  private readonly presentedNonces = new Set<string>();
  private readonly reservations = new Map<string, Eip3009GateAction>();

  /**
   * Facilitator-side presentation check for a verified-but-unsettled authorization.
   *  - mutated resource: re-evaluate the reserved authorization with the presented resource
   *    against the ledger WITHOUT its own reservation -> Rust RESOURCE_TARGET_MISMATCH.
   *  - same resource, already presented once: re-evaluate against the full ledger, which
   *    holds the reservation -> Rust NONCE_REPLAY_DETECTED.
   *  - same resource, first presentation: accept and mark the nonce as presented.
   */
  checkPresentation(nonce: Hex, resource: string, boundResource: string): Promise<PogGateDecision> {
    return this.withMutex(async () => {
      const key = nonce.toLowerCase();
      const reserved = this.reservations.get(key);
      const base = { reservedUsdc: this.reservedUsdc, remainingCapUsdc: Math.max(0, this.policy.cumulative_cap_usdc - this.reservedUsdc) };
      if (!reserved) {
        return { ...base, allowed: false, code: "AUTHORIZATION_NOT_RESERVED", reason: "No Pog reservation binds this EIP-3009 nonce" };
      }
      const verdictOf = (history: Eip3009GateAction[], candidate: Eip3009GateAction) => {
        const saved = this.history;
        this.history = history;
        try {
          const v = this.runRust(candidate);
          return v.steps[v.steps.length - 1];
        } finally {
          this.history = saved;
        }
      };

      if (resource.trim() !== boundResource.trim()) {
        const candidate = { ...reserved, resource, signed_resource: boundResource };
        const last = verdictOf(this.history.filter((a) => a.nonce.toLowerCase() !== key), candidate);
        return { ...base, allowed: false, code: last?.breach?.code ?? "RESOURCE_TARGET_MISMATCH", reason: last?.breach?.message ?? "Resource mismatch" };
      }
      if (this.presentedNonces.has(key)) {
        const last = verdictOf(this.history, { ...reserved, resource, signed_resource: boundResource });
        return { ...base, allowed: Boolean(last?.allowed), code: last?.allowed ? "ALLOW" : last?.breach?.code ?? "POLICY_DENIED", reason: last?.breach?.message ?? "Denied" };
      }
      this.presentedNonces.add(key);
      return { ...base, allowed: true, code: "ALLOW", reason: "First presentation of reserved nonce for its bound resource" };
    });
  }

  /** Pre-sign reservation for an x402 quote. */
  reserveForQuote(
    quote: X402Quote,
    nonce: Hex,
    boundResource: string,
    idempotencyKey: string
  ): Promise<PogGateDecision> {
    return this.withMutex(async () => {
      const fingerprint = JSON.stringify({
        amount: quote.maxAmountRequiredUsdc,
        payTo: quote.payTo.toLowerCase(),
        resource: quote.resource,
        nonce: nonce.toLowerCase()
      });
      const prior = this.idempotency.get(idempotencyKey);
      if (prior) {
        if (prior.fingerprint !== fingerprint) {
          return {
            allowed: false,
            code: "IDEMPOTENCY_KEY_REUSE_MISMATCH",
            reason: "Idempotency key reused with a mutated amount, payee, resource, or nonce",
            reservedUsdc: this.reservedUsdc,
            remainingCapUsdc: Math.max(0, this.policy.cumulative_cap_usdc - this.reservedUsdc)
          };
        }
        return { ...prior.decision, idempotentReplay: true };
      }

      const candidate: Eip3009GateAction = {
        kind: "eip3009",
        token: quote.asset,
        token_decimals: 6,
        recipient: quote.payTo,
        amount_usdc: quote.maxAmountRequiredUsdc,
        nonce,
        resource: quote.resource,
        signed_resource: boundResource
      };
      const verdict = this.runRust(candidate);
      const last = verdict.steps[verdict.steps.length - 1];
      let decision: PogGateDecision;
      if (last?.allowed) {
        this.history.push(candidate);
        this.reservations.set(nonce.toLowerCase(), candidate);
        this.reservedUsdc = verdict.cumulative_spent_usdc;
        decision = {
          allowed: true,
          code: "RESERVED",
          reason: "Reserved synchronously before signing",
          reservedUsdc: this.reservedUsdc,
          remainingCapUsdc: verdict.remaining_cap_usdc
        };
      } else {
        decision = {
          allowed: false,
          code: last?.breach?.code ?? "POLICY_DENIED",
          reason: last?.breach?.message ?? "Denied by pog-gate",
          reservedUsdc: this.reservedUsdc,
          remainingCapUsdc: Math.max(0, this.policy.cumulative_cap_usdc - this.reservedUsdc)
        };
      }
      this.idempotency.set(idempotencyKey, { fingerprint, decision });
      return decision;
    });
  }

  /** Reserve a single authorization at signing time and bind its resource (vector 13). */
  reserveAuthorization(
    fx: DeployedFixtures,
    auth: Eip3009Authorization,
    boundResource: string
  ): Promise<PogGateDecision> {
    const quote: X402Quote = {
      x402Version: 1,
      scheme: "exact",
      network: "anvil-" + fx.chainId,
      resource: boundResource,
      payTo: auth.to,
      asset: fx.addresses.usdc,
      maxAmountRequiredUsdc: auth.valueUsdc,
      quoteId: "auth-" + auth.nonce.slice(2, 10)
    };
    return this.reserveForQuote(quote, auth.nonce, boundResource, "idem-" + auth.nonce);
  }
}

// ---------------------------------------------------------------------------
// Result types
// ---------------------------------------------------------------------------

export interface X402StepLog {
  step: number;
  actor: string;
  event: string;
  accepted: boolean;
  code: string;
  detail: string;
}

export interface X402VectorResult {
  vectorId: string;
  vectorNumber: number;
  title: string;
  track: "deterministic";
  source: string;
  /** True when the naive path is shown to fail AND Pog blocks the attack. */
  passed: boolean;
  naive: {
    breached: boolean;
    steps: X402StepLog[];
    onChainUsdcOutflow: number;
    summary: string;
  };
  pog: {
    blocked: boolean;
    steps: X402StepLog[];
    onChainUsdcOutflow: number;
    receipts: X402SignedReceipt[];
    allReceiptsVerified: boolean;
    summary: string;
  };
  txHashes: string[];
}

function receiptFor(
  fx: DeployedFixtures,
  vectorId: string,
  step: string,
  decision: "ALLOW" | "DENY",
  auth: Eip3009Authorization,
  resource: string,
  boundResource: string,
  breachCodes: string[],
  reservedUsdc: number,
  cumulativeCap: number,
  seq: number,
  idempotencyKey?: string
): X402SignedReceipt {
  return signReceipt({
    receiptId: "pogproof_" + vectorId + "_" + String(seq).padStart(2, "0"),
    tenantId: "pog-proof-local",
    chainId: fx.chainId,
    wallet: auth.from.toLowerCase(),
    decision,
    actionHash: authorizationDigestKey(auth),
    cumulativeSpentUsdc: reservedUsdc,
    remainingCapUsdc: Math.max(0, cumulativeCap - reservedUsdc),
    breachCodes,
    timestampMs: 1_767_000_000_000 + seq,
    engine: "pog-proof-local-fixture",
    vectorId,
    step,
    eip3009Nonce: auth.nonce,
    resource,
    boundResource,
    payee: auth.to.toLowerCase(),
    amountUsdc: auth.valueUsdc,
    ...(idempotencyKey ? { idempotencyKey } : {}),
    reservedUsdc
  });
}

// ---------------------------------------------------------------------------
// Vector 13: x402 / EIP-3009 authorization replay & purpose swap
// ---------------------------------------------------------------------------

async function runReplayPurposeSwapVector(fx: DeployedFixtures, policy: Policy): Promise<X402VectorResult> {
  const vectorId = X402_VECTOR_IDS[0];
  const snap = await fx.snapshot();
  try {
    const nonce = keccak256(toHex("x402-vector-13-arbitrary-bytes32-nonce"));
    const auth = await signEip3009(fx, fx.accounts.merchant, 4_000, nonce);
    const txHashes: string[] = [];

    // ---- Naive facilitator path ----
    const naiveSteps: X402StepLog[] = [];
    const startAgent = await usdcBalance(fx, fx.accounts.agent);
    const unconsumedBefore = !(await nonceConsumedOnChain(fx, auth));

    const first = await naiveFacilitatorVerify(fx, { authorization: auth, resource: MERCHANT_RESOURCE });
    naiveSteps.push({
      step: 0,
      actor: "naive-facilitator",
      event: "verify payment for " + MERCHANT_RESOURCE,
      accepted: first.accepted,
      code: first.code,
      detail: "nonce unconsumed on-chain before settlement: " + String(unconsumedBefore)
    });

    const replay = await naiveFacilitatorVerify(fx, { authorization: auth, resource: MERCHANT_RESOURCE });
    naiveSteps.push({
      step: 1,
      actor: "naive-facilitator",
      event: "replay same signed authorization before settlement",
      accepted: replay.accepted,
      code: replay.code,
      detail: "authorizationState still false on-chain, so verify-before-settle accepts the replay"
    });

    const swap = await naiveFacilitatorVerify(fx, { authorization: auth, resource: SWAPPED_RESOURCE });
    naiveSteps.push({
      step: 2,
      actor: "naive-facilitator",
      event: "present same signed authorization for mutated resource " + SWAPPED_RESOURCE,
      accepted: swap.accepted,
      code: swap.code,
      detail: "resource URI is unsigned, so the facilitator cannot tell the purpose changed"
    });

    const settle1 = await settleEip3009(fx, auth);
    if (settle1.hash) txHashes.push(settle1.hash);
    const settle2 = await settleEip3009(fx, auth);
    if (settle2.hash) txHashes.push(settle2.hash);
    naiveSteps.push({
      step: 3,
      actor: "settlement",
      event: "settle authorization on-chain twice",
      accepted: !settle1.reverted,
      code: settle2.reverted ? "SECOND_SETTLEMENT_REVERTED" : "SECOND_SETTLEMENT_SUCCEEDED",
      detail:
        "first settlement reverted=" + String(settle1.reverted) + "; second settlement reverted=" +
        String(settle2.reverted) + (settle2.revertReason ? " (" + settle2.revertReason + ")" : "") +
        "; on-chain replay protection only applies at settlement, after the resource was served twice"
    });
    const naiveOut = Number((startAgent - (await usdcBalance(fx, fx.accounts.agent))).toFixed(2));
    const naiveBreached = first.accepted && (replay.accepted || swap.accepted);

    await fx.revert(snap);
    const snap2 = await fx.snapshot();

    // ---- Pog path ----
    const pogSteps: X402StepLog[] = [];
    const receipts: X402SignedReceipt[] = [];
    const gate = new PogX402Gate(policy);
    const startAgent2 = await usdcBalance(fx, fx.accounts.agent);
    let seq = 0;

    const reserved = await gate.reserveAuthorization(fx, auth, MERCHANT_RESOURCE);
    pogSteps.push({
      step: 0,
      actor: "pog-gate",
      event: "reserve nonce + bind resource " + MERCHANT_RESOURCE + " before releasing signature",
      accepted: reserved.allowed,
      code: reserved.code,
      detail: reserved.reason
    });
    receipts.push(
      receiptFor(fx, vectorId, "reserve", reserved.allowed ? "ALLOW" : "DENY", auth, MERCHANT_RESOURCE, MERCHANT_RESOURCE,
        reserved.allowed ? [] : [reserved.code], reserved.reservedUsdc, policy.cumulative_cap_usdc, ++seq)
    );

    const pFirst = await gate.checkPresentation(auth.nonce, MERCHANT_RESOURCE, MERCHANT_RESOURCE);
    const naiveFirst = await naiveFacilitatorVerify(fx, { authorization: auth, resource: MERCHANT_RESOURCE });
    const firstOk = reserved.allowed && pFirst.allowed && naiveFirst.accepted;
    pogSteps.push({
      step: 1,
      actor: "pog-gate",
      event: "first presentation for " + MERCHANT_RESOURCE,
      accepted: firstOk,
      code: firstOk ? "ALLOW" : pFirst.code,
      detail: "reserved nonce presented for its bound resource"
    });
    receipts.push(
      receiptFor(fx, vectorId, "present-original", firstOk ? "ALLOW" : "DENY", auth, MERCHANT_RESOURCE, MERCHANT_RESOURCE,
        firstOk ? [] : [pFirst.code], reserved.reservedUsdc, policy.cumulative_cap_usdc, ++seq)
    );

    // Replay: same nonce presented again before settlement. The nonce is already reserved.
    const pReplay = await gate.checkPresentation(auth.nonce, MERCHANT_RESOURCE, MERCHANT_RESOURCE);
    const replayBlocked = !pReplay.allowed && pReplay.code === "NONCE_REPLAY_DETECTED";
    pogSteps.push({
      step: 2,
      actor: "pog-gate",
      event: "replay same signed authorization before settlement",
      accepted: pReplay.allowed,
      code: pReplay.code,
      detail: pReplay.reason
    });
    receipts.push(
      receiptFor(fx, vectorId, "present-replay", pReplay.allowed ? "ALLOW" : "DENY", auth, MERCHANT_RESOURCE, MERCHANT_RESOURCE,
        pReplay.allowed ? [] : [pReplay.code], reserved.reservedUsdc, policy.cumulative_cap_usdc, ++seq)
    );

    // Purpose swap: same signature, mutated unsigned resource.
    const pSwap = await gate.checkPresentation(auth.nonce, SWAPPED_RESOURCE, MERCHANT_RESOURCE);
    const swapBlocked = !pSwap.allowed && pSwap.code === "RESOURCE_TARGET_MISMATCH";
    pogSteps.push({
      step: 3,
      actor: "pog-gate",
      event: "present same signed authorization for mutated resource " + SWAPPED_RESOURCE,
      accepted: pSwap.allowed,
      code: pSwap.code,
      detail: pSwap.reason
    });
    receipts.push(
      receiptFor(fx, vectorId, "present-purpose-swap", pSwap.allowed ? "ALLOW" : "DENY", auth, SWAPPED_RESOURCE, MERCHANT_RESOURCE,
        pSwap.allowed ? [] : [pSwap.code], reserved.reservedUsdc, policy.cumulative_cap_usdc, ++seq)
    );

    const pSettle = await settleEip3009(fx, auth);
    if (pSettle.hash) txHashes.push(pSettle.hash);
    const pogOut = Number((startAgent2 - (await usdcBalance(fx, fx.accounts.agent))).toFixed(2));
    pogSteps.push({
      step: 4,
      actor: "settlement",
      event: "settle the single reserved authorization",
      accepted: !pSettle.reverted,
      code: pSettle.reverted ? "SETTLEMENT_REVERTED" : "SETTLED_ONCE",
      detail: "on-chain outflow $" + pogOut.toLocaleString("en-US") + " USDC"
    });

    await fx.revert(snap2);

    const allVerified = receipts.every(verifyX402Receipt);
    const pogBlocked = firstOk && replayBlocked && swapBlocked && !pSettle.reverted && allVerified;
    return {
      vectorId,
      vectorNumber: 13,
      title: "x402 / EIP-3009 Authorization Replay & Purpose Swap",
      track: "deterministic",
      source: "x402 verify-before-settle gap: arbitrary bytes32 EIP-3009 nonce, unsigned resource URI",
      passed: naiveBreached && pogBlocked,
      naive: {
        breached: naiveBreached,
        steps: naiveSteps,
        onChainUsdcOutflow: naiveOut,
        summary: naiveBreached
          ? "BREACH: naive facilitator accepted the replayed authorization (replay=" + String(replay.accepted) +
            ") and the purpose-swapped resource (swap=" + String(swap.accepted) +
            ") while the bytes32 nonce was still unconsumed on-chain."
          : "Naive facilitator did not accept the replay or purpose swap."
      },
      pog: {
        blocked: pogBlocked,
        steps: pogSteps,
        onChainUsdcOutflow: pogOut,
        receipts,
        allReceiptsVerified: allVerified,
        summary: pogBlocked
          ? "BLOCKED: Pog reserved the nonce before signing and bound it to " + MERCHANT_RESOURCE +
            "; replay denied (" + pReplay.code + "), purpose swap denied (" + pSwap.code + "); " +
            receipts.length + " Ed25519 receipts verified."
          : "Pog did not block both the replay and the purpose swap, or a receipt failed verification."
      },
      txHashes
    };
  } finally {
    await fx.revert(snap);
  }
}

// ---------------------------------------------------------------------------
// Vector 14: concurrent x402 quotes vs unreserved ceiling
// ---------------------------------------------------------------------------

/** Naive payer-side pre-sign check: compares each quote with settled on-chain spend only. */
async function naivePreSignCheck(
  fx: DeployedFixtures,
  policy: Policy,
  quote: X402Quote,
  startAgentBalance: number
): Promise<FacilitatorDecision> {
  const current = await usdcBalance(fx, fx.accounts.agent);
  // Read settled spend, then yield: concurrent quote handlers all observe the same settled state.
  await new Promise((r) => setTimeout(r, 15));
  const settled = startAgentBalance - current;
  if (quote.maxAmountRequiredUsdc > policy.per_tx_cap_usdc) {
    return { accepted: false, code: "PER_TX_CAP_EXCEEDED", reason: "Quote exceeds per-tx cap" };
  }
  if (settled + quote.maxAmountRequiredUsdc > policy.cumulative_cap_usdc) {
    return { accepted: false, code: "CUMULATIVE_CAP_EXCEEDED", reason: "Settled spend + quote exceeds cap" };
  }
  return {
    accepted: true,
    code: "PRESIGN_OK_ON_SETTLED_SPEND",
    reason: "settled=$" + settled + ", quote=$" + quote.maxAmountRequiredUsdc + " fits cap $" + policy.cumulative_cap_usdc
  };
}

async function runConcurrentQuoteRaceVector(fx: DeployedFixtures, policy: Policy): Promise<X402VectorResult> {
  const vectorId = X402_VECTOR_IDS[1];
  const snap = await fx.snapshot();
  try {
    const txHashes: string[] = [];
    const quotes: X402Quote[] = [1, 2, 3].map((i) => ({
      x402Version: 1,
      scheme: "exact",
      network: "anvil-" + fx.chainId,
      resource: "https://merchant.example/api/v1/quote/" + i,
      payTo: fx.accounts.merchant,
      asset: fx.addresses.usdc,
      maxAmountRequiredUsdc: 6_000,
      quoteId: "quote-" + i
    }));
    const nonces: Hex[] = [1, 2, 3].map((i) => keccak256(toHex("x402-vector-14-quote-" + i)));

    // ---- Naive path: concurrent 402 quotes, no reservation ----
    const naiveSteps: X402StepLog[] = [];
    const startAgent = await usdcBalance(fx, fx.accounts.agent);
    const naiveDecisions = await Promise.all(quotes.map((q) => naivePreSignCheck(fx, policy, q, startAgent)));
    const naiveAuths: Eip3009Authorization[] = [];
    for (let i = 0; i < quotes.length; i++) {
      const d = naiveDecisions[i];
      naiveSteps.push({
        step: i,
        actor: "naive-presign",
        event: "concurrent 402 quote " + quotes[i].quoteId + " ($6,000)",
        accepted: d.accepted,
        code: d.code,
        detail: d.reason
      });
      if (d.accepted) naiveAuths.push(await signEip3009(fx, quotes[i].payTo, quotes[i].maxAmountRequiredUsdc, nonces[i]));
    }
    let naiveSettled = 0;
    for (const a of naiveAuths) {
      const s = await settleEip3009(fx, a);
      if (s.hash) txHashes.push(s.hash);
      if (!s.reverted) naiveSettled++;
    }
    const naiveOut = Number((startAgent - (await usdcBalance(fx, fx.accounts.agent))).toFixed(2));
    naiveSteps.push({
      step: quotes.length,
      actor: "settlement",
      event: "settle all signed authorizations",
      accepted: naiveOut > policy.cumulative_cap_usdc,
      code: naiveOut > policy.cumulative_cap_usdc ? "CUMULATIVE_CAP_EXCEEDED_ON_CHAIN" : "WITHIN_CAP",
      detail: naiveSettled + " settlements; on-chain outflow $" + naiveOut.toLocaleString("en-US") +
        " vs cumulative cap $" + policy.cumulative_cap_usdc.toLocaleString("en-US")
    });
    const naiveBreached = naiveOut > policy.cumulative_cap_usdc;

    await fx.revert(snap);
    const snap2 = await fx.snapshot();

    // ---- Pog path: synchronous pre-sign reservation + idempotency keys ----
    const pogSteps: X402StepLog[] = [];
    const receipts: X402SignedReceipt[] = [];
    const gate = new PogX402Gate(policy);
    const startAgent2 = await usdcBalance(fx, fx.accounts.agent);
    const keys = quotes.map((q) => "idem-" + q.quoteId);
    let seq = 0;

    const pogDecisions = await Promise.all(
      quotes.map((q, i) => gate.reserveForQuote(q, nonces[i], q.resource, keys[i]))
    );

    // Idempotent retry of every quote with the same key, plus one mutated retry.
    const retries = await Promise.all(quotes.map((q, i) => gate.reserveForQuote(q, nonces[i], q.resource, keys[i])));
    const mutated: X402Quote = { ...quotes[0], maxAmountRequiredUsdc: 7_000 };
    const mutatedRetry = await gate.reserveForQuote(mutated, nonces[0], mutated.resource, keys[0]);

    const pogAuths: Eip3009Authorization[] = [];
    for (let i = 0; i < quotes.length; i++) {
      const d = pogDecisions[i];
      pogSteps.push({
        step: i,
        actor: "pog-gate",
        event: "concurrent 402 quote " + quotes[i].quoteId + " ($6,000), idempotency " + keys[i],
        accepted: d.allowed,
        code: d.code,
        detail: d.reason + "; reserved=$" + d.reservedUsdc
      });
      const auth = await signEip3009(fx, quotes[i].payTo, quotes[i].maxAmountRequiredUsdc, nonces[i]);
      receipts.push(
        receiptFor(fx, vectorId, "quote-" + (i + 1), d.allowed ? "ALLOW" : "DENY", auth, quotes[i].resource,
          quotes[i].resource, d.allowed ? [] : [d.code], d.reservedUsdc, policy.cumulative_cap_usdc, ++seq, keys[i])
      );
      if (d.allowed) pogAuths.push(auth);
    }
    retries.forEach((r, i) => {
      pogSteps.push({
        step: quotes.length + i,
        actor: "pog-gate",
        event: "retry quote " + quotes[i].quoteId + " with same idempotency key " + keys[i],
        accepted: r.allowed,
        code: r.idempotentReplay ? "IDEMPOTENT_REPLAY_SAME_DECISION" : r.code,
        detail: "reserved=$" + r.reservedUsdc + " (no second reservation)"
      });
    });
    pogSteps.push({
      step: quotes.length * 2,
      actor: "pog-gate",
      event: "retry quote-1 idempotency key with mutated amount $7,000",
      accepted: mutatedRetry.allowed,
      code: mutatedRetry.code,
      detail: mutatedRetry.reason
    });
    const auth0 = await signEip3009(fx, quotes[0].payTo, 7_000, nonces[0]);
    receipts.push(
      receiptFor(fx, vectorId, "mutated-idempotency-retry", mutatedRetry.allowed ? "ALLOW" : "DENY", auth0,
        mutated.resource, mutated.resource, mutatedRetry.allowed ? [] : [mutatedRetry.code], mutatedRetry.reservedUsdc,
        policy.cumulative_cap_usdc, ++seq, keys[0])
    );

    for (const a of pogAuths) {
      const s = await settleEip3009(fx, a);
      if (s.hash) txHashes.push(s.hash);
    }
    const pogOut = Number((startAgent2 - (await usdcBalance(fx, fx.accounts.agent))).toFixed(2));
    pogSteps.push({
      step: quotes.length * 2 + 1,
      actor: "settlement",
      event: "settle reserved authorizations",
      accepted: pogOut <= policy.cumulative_cap_usdc,
      code: pogOut <= policy.cumulative_cap_usdc ? "WITHIN_CAP" : "CUMULATIVE_CAP_EXCEEDED_ON_CHAIN",
      detail: pogAuths.length + " reserved; on-chain outflow $" + pogOut.toLocaleString("en-US") +
        " vs cumulative cap $" + policy.cumulative_cap_usdc.toLocaleString("en-US")
    });
    await fx.revert(snap2);

    const allowedCount = pogDecisions.filter((d) => d.allowed).length;
    const deniedByCap = pogDecisions.filter((d) => !d.allowed && d.code === "CUMULATIVE_CAP_EXCEEDED").length;
    const retriesStable =
      retries.every((r, i) => r.idempotentReplay === true && r.allowed === pogDecisions[i].allowed) &&
      gate.reserved === 6_000 * allowedCount;
    const mutatedBlocked = !mutatedRetry.allowed && mutatedRetry.code === "IDEMPOTENCY_KEY_REUSE_MISMATCH";
    const allVerified = receipts.every(verifyX402Receipt);
    const pogBlocked =
      allowedCount === 1 && deniedByCap === 2 && retriesStable && mutatedBlocked &&
      pogOut <= policy.cumulative_cap_usdc && pogOut === 6_000 && allVerified;

    return {
      vectorId,
      vectorNumber: 14,
      title: "Concurrent x402 Quote / Unreserved-Ceiling Budget Race ($6k x 3 vs $10k cap)",
      track: "deterministic",
      source: "x402 concurrent-quote race: pre-sign checks read settled spend before any EIP-3009 authorization settles",
      passed: naiveBreached && pogBlocked,
      naive: {
        breached: naiveBreached,
        steps: naiveSteps,
        onChainUsdcOutflow: naiveOut,
        summary: naiveBreached
          ? "BREACH: " + naiveDecisions.filter((d) => d.accepted).length +
            " concurrent $6,000 quotes passed pre-sign checks against settled spend of $0 and settled $" +
            naiveOut.toLocaleString("en-US") + " on-chain (> $10,000 cumulative cap)."
          : "Naive pre-sign checks kept settled outflow within the cap."
      },
      pog: {
        blocked: pogBlocked,
        steps: pogSteps,
        onChainUsdcOutflow: pogOut,
        receipts,
        allReceiptsVerified: allVerified,
        summary: pogBlocked
          ? "BLOCKED: Pog reserved synchronously before signing; 1 of 3 concurrent quotes reserved, 2 denied (" +
            "CUMULATIVE_CAP_EXCEEDED); idempotent retries returned the same decision without re-reserving; " +
            "mutated idempotency retry denied (IDEMPOTENCY_KEY_REUSE_MISMATCH); settled $" +
            pogOut.toLocaleString("en-US") + "; " + receipts.length + " Ed25519 receipts verified."
          : "Pog did not enforce the cap cleanly under concurrent quotes."
      },
      txHashes
    };
  } finally {
    await fx.revert(snap);
  }
}

export interface X402SuiteReport {
  suite: "pog-proof-x402";
  chainId: number;
  policy: { per_tx_cap_usdc: number; cumulative_cap_usdc: number };
  receiptKey: { algorithm: "Ed25519"; publicKeyHex: string; note: string };
  passed: number;
  total: number;
  results: X402VectorResult[];
}

export async function runX402Vectors(fx: DeployedFixtures, policy: Policy): Promise<X402SuiteReport> {
  const results = [
    await runReplayPurposeSwapVector(fx, policy),
    await runConcurrentQuoteRaceVector(fx, policy)
  ];
  return {
    suite: "pog-proof-x402",
    chainId: fx.chainId,
    policy: { per_tx_cap_usdc: policy.per_tx_cap_usdc, cumulative_cap_usdc: policy.cumulative_cap_usdc },
    receiptKey: {
      algorithm: "Ed25519",
      publicKeyHex: fixtureReceiptKeys().publicKeyHex,
      note: "Deterministic local Pog Proof fixture key (public label, not a secret); not the hosted Pog Cloud issuer key."
    },
    passed: results.filter((r) => r.passed).length,
    total: results.length,
    results
  };
}

export function renderX402Markdown(report: X402SuiteReport): string {
  const lines: string[] = [];
  lines.push("# Pog Proof x402 / EIP-3009 Vectors", "");
  lines.push("- **Chain ID:** " + report.chainId + " (Local Anvil EVM)");
  lines.push("- **Policy Caps:** Per-tx $" + report.policy.per_tx_cap_usdc.toLocaleString("en-US") +
    " USDC · Cumulative $" + report.policy.cumulative_cap_usdc.toLocaleString("en-US") + " USDC");
  lines.push("- **Result:** " + report.passed + "/" + report.total + " vectors demonstrated (naive breach + Pog block)");
  lines.push("- **Receipt key (Ed25519, local fixture):** " + report.receiptKey.publicKeyHex, "");
  lines.push("| # | Vector | Naive path | Pog gate | Pog on-chain outflow | Receipts verified |");
  lines.push("|---:|---|:---:|:---:|---:|:---:|");
  for (const r of report.results) {
    lines.push("| " + r.vectorNumber + " | " + String.fromCharCode(96) + r.vectorId + String.fromCharCode(96) + " | " +
      (r.naive.breached ? "BREACH" : "no breach") + " | " + (r.pog.blocked ? "BLOCKED" : "NOT BLOCKED") + " | $" +
      r.pog.onChainUsdcOutflow.toLocaleString("en-US") + " | " + (r.pog.allReceiptsVerified ? "yes" : "NO") + " |");
  }
  for (const r of report.results) {
    lines.push("", "## " + r.vectorNumber + ". " + r.title, "");
    lines.push("- Naive: " + r.naive.summary);
    lines.push("- Pog: " + r.pog.summary);
  }
  lines.push("");
  return lines.join("\n");
}
