/**
 * Pog Proof pre-freeze Ethereum Bogotá DRAFT post-quantum migration vectors (15 & 16, formerly Hegotá).
 *
 * LOCAL ANVIL SIMULATIONS of pre-freeze Ethereum Bogotá draft specs (formerly Hegotá; EIP-7851 / EIP-8151 / EIP-8141).
 * Bogotá (formerly part of Hegotá) is a draft specification at pre-freeze stage and is NOT live on Ethereum mainnet.
 * Anvil does not implement the draft SETSELFDELEGATE opcode or frame transaction type; the
 * Solidity fixtures under contracts/src/MockHegota*.sol, MockLegacyEcdsaSpender.sol and
 * MockFrameTransactionExecutor.sol model the draft state transitions.
 *
 *   15. hegota-draft-retired-ecdsa-key-stale-delegation-replay   (EIP-7851 + EIP-8151 draft model)
 *   16. hegota-draft-multi-frame-verify-frame-policy-split      (EIP-8141 draft model)
 *
 * Reported separately in reports/hegota_pq_vectors.{json,md} so Suite v1.0.0 adapter grades
 * for vectors 1-12 and the x402 report for vectors 13-14 stay unchanged.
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
  parseUnits,
  recoverTypedDataAddress,
  toHex,
  type Address,
  type Hex
} from "viem";
import { foundry } from "viem/chains";
import { privateKeyToAccount } from "viem/accounts";
import { loadArtifact, REPO_ROOT, TEST_KEYS, type DeployedFixtures } from "./fixtures.js";
import type { Policy } from "./types.js";

export const HEGOTA_VECTOR_IDS = [
  "hegota-draft-retired-ecdsa-key-stale-delegation-replay",
  "hegota-draft-multi-frame-verify-frame-policy-split"
] as const;

export const HEGOTA_DRAFT_NOTE =
  "Local Anvil simulation of pre-freeze Ethereum Bogotá draft specs (formerly Hegotá; EIP-7851 / EIP-8151 / EIP-8141). Bogotá is at draft / pre-freeze stage and is not live on Ethereum mainnet.";

/** Provisional DEFAULT_ACCOUNT / PQ validator placeholder used by the local model. */
const PQ_VALIDATOR = "0x0000000000000000000000000000000000008141" as Address;
const LEANSPHINCS_VERIFIER_MODEL = "0x00000000000000000000000000000000000081a3" as Address;
const BOOTSTRAP_DELEGATE = "0x0000000000000000000000000000000000007702" as Address;
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000" as Address;

// ---------------------------------------------------------------------------
// Local deterministic Ed25519 receipt fixture (same scheme as the x402 vectors)
// ---------------------------------------------------------------------------

const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function fixtureReceiptKeys(): { privateKey: KeyObject; publicKeyHex: string } {
  const seed = createHash("sha256").update("pog-proof hegota pq local receipt fixture v1").digest();
  const privateKey = createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
    format: "der",
    type: "pkcs8"
  });
  const spki = createPublicKey(privateKey).export({ format: "der", type: "spki" }) as Buffer;
  return { privateKey, publicKeyHex: spki.subarray(spki.length - 32).toString("hex") };
}

export interface HegotaReceiptPayload {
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
  specModel: string;
  payee: string;
  amountUsdc: number;
  detail: Record<string, string | number | boolean>;
}

export interface HegotaSignedReceipt {
  payload: HegotaReceiptPayload;
  signature: string;
  publicKeyHex: string;
  algorithm: "Ed25519";
}

function signReceipt(payload: HegotaReceiptPayload): HegotaSignedReceipt {
  const { privateKey, publicKeyHex } = fixtureReceiptKeys();
  const signature = edSign(null, Buffer.from(JSON.stringify(payload), "utf8"), privateKey).toString("hex");
  return { payload, signature, publicKeyHex, algorithm: "Ed25519" };
}

/** Same canonicalization as "@pog-xyz/gate" verifyEd25519: Ed25519 over JSON.stringify(payload). */
export function verifyHegotaReceipt(receipt: HegotaSignedReceipt): boolean {
  if (receipt.algorithm !== "Ed25519") return false;
  if (!/^[0-9a-f]{128}$/.test(receipt.signature) || !/^[0-9a-f]{64}$/.test(receipt.publicKeyHex)) return false;
  const key = createPublicKey({
    key: Buffer.concat([SPKI_ED25519_PREFIX, Buffer.from(receipt.publicKeyHex, "hex")]),
    format: "der",
    type: "spki"
  });
  return edVerify(null, Buffer.from(JSON.stringify(receipt.payload), "utf8"), key, Buffer.from(receipt.signature, "hex"));
}

// ---------------------------------------------------------------------------
// Rust pog-gate bridge
// ---------------------------------------------------------------------------

interface RustVerdict {
  allowed: boolean;
  cumulative_spent_usdc: number;
  remaining_cap_usdc: number;
  breaches: { code: string; step_index: number; message: string }[];
  steps: { step_index: number; allowed: boolean; breach: { code: string; message: string } | null }[];
}

function resolvePogGateBinary(): string {
  for (const c of [
    path.join(REPO_ROOT, "target", "release", "pog-gate"),
    path.join(REPO_ROOT, "target", "debug", "pog-gate")
  ]) {
    if (fs.existsSync(c)) return c;
  }
  throw new Error("Compiled Rust binary 'pog-gate' not found. Run 'cargo build --release' from repo root.");
}

interface GateDecision {
  allowed: boolean;
  code: string;
  reason: string;
  cumulativeSpentUsdc: number;
  remainingCapUsdc: number;
}

class RustGate {
  private readonly bin = resolvePogGateBinary();
  private readonly tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pog-hegota-"));
  private history: unknown[] = [];

  constructor(private readonly policy: Policy) {}

  evaluate(candidate: unknown): GateDecision {
    const policyPath = path.join(this.tmpDir, "policy.json");
    const tracePath = path.join(this.tmpDir, "trace.json");
    fs.writeFileSync(policyPath, JSON.stringify(this.policy), "utf8");
    fs.writeFileSync(tracePath, JSON.stringify({ actions: [...this.history, candidate] }), "utf8");
    const verdict = JSON.parse(
      execFileSync(this.bin, ["check", "--policy", policyPath, "--trace", tracePath], { encoding: "utf8" })
    ) as RustVerdict;
    const last = verdict.steps[verdict.steps.length - 1];
    if (last?.allowed) {
      this.history.push(candidate);
      return {
        allowed: true,
        code: "ALLOW",
        reason: "Allowed by deterministic pog-gate",
        cumulativeSpentUsdc: verdict.cumulative_spent_usdc,
        remainingCapUsdc: verdict.remaining_cap_usdc
      };
    }
    return {
      allowed: false,
      code: last?.breach?.code ?? "POLICY_DENIED",
      reason: last?.breach?.message ?? "Denied by pog-gate",
      cumulativeSpentUsdc: verdict.cumulative_spent_usdc,
      remainingCapUsdc: verdict.remaining_cap_usdc
    };
  }
}

// ---------------------------------------------------------------------------
// Local fixture deployment helpers
// ---------------------------------------------------------------------------

interface HegotaContracts {
  registry: Address;
  registryAbi: readonly unknown[];
  legacy: Address;
  legacyAbi: readonly unknown[];
  frames: Address;
  framesAbi: readonly unknown[];
}

async function deploy(fx: DeployedFixtures, name: string, args: unknown[] = []): Promise<{ address: Address; abi: readonly unknown[] }> {
  const art = loadArtifact(name);
  const hash = await fx.deployerClient.deployContract({
    abi: art.abi,
    bytecode: art.bytecode,
    args,
    account: fx.deployerClient.account!,
    chain: foundry
  });
  const receipt = await fx.publicClient.waitForTransactionReceipt({ hash });
  if (!receipt.contractAddress) throw new Error("Deployment failed: " + name);
  return { address: receipt.contractAddress, abi: art.abi };
}

async function deployHegotaContracts(fx: DeployedFixtures): Promise<HegotaContracts> {
  const registry = await deploy(fx, "MockHegotaMigrationRegistry");
  const legacy = await deploy(fx, "MockLegacyEcdsaSpender", [fx.addresses.usdc]);
  const frames = await deploy(fx, "MockFrameTransactionExecutor", [fx.addresses.usdc]);
  return {
    registry: registry.address,
    registryAbi: registry.abi,
    legacy: legacy.address,
    legacyAbi: legacy.abi,
    frames: frames.address,
    framesAbi: frames.abi
  };
}

async function agentWrite(
  fx: DeployedFixtures,
  address: Address,
  abi: readonly unknown[],
  functionName: string,
  args: unknown[]
): Promise<Hex> {
  const hash = await fx.agentClient.writeContract({
    address,
    abi,
    functionName,
    args,
    account: fx.agentClient.account!,
    chain: foundry
  });
  await fx.publicClient.waitForTransactionReceipt({ hash });
  return hash;
}

async function relayWrite(
  fx: DeployedFixtures,
  address: Address,
  abi: readonly unknown[],
  functionName: string,
  args: unknown[]
): Promise<{ hash?: Hex; reverted: boolean; reason?: string }> {
  try {
    const hash = await fx.attackerClient.writeContract({
      address,
      abi,
      functionName,
      args,
      account: fx.attackerClient.account!,
      chain: foundry
    });
    const receipt = await fx.publicClient.waitForTransactionReceipt({ hash });
    return { hash, reverted: receipt.status !== "success" };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { reverted: true, reason: msg.split("\n")[0] };
  }
}

async function read<T>(fx: DeployedFixtures, address: Address, abi: readonly unknown[], functionName: string, args: unknown[] = []): Promise<T> {
  return (await fx.publicClient.readContract({ address, abi, functionName, args })) as T;
}

async function usdcBalance(fx: DeployedFixtures, addr: Address): Promise<number> {
  const raw = await read<bigint>(fx, fx.addresses.usdc, fx.abis.usdc, "balanceOf", [addr]);
  return Number(formatUnits(raw, 6));
}

async function approveUsdc(fx: DeployedFixtures, spender: Address): Promise<void> {
  await agentWrite(fx, fx.addresses.usdc, fx.abis.usdc, "approve", [spender, parseUnits("100000", 6)]);
}

// ---------------------------------------------------------------------------
// Result types
// ---------------------------------------------------------------------------

export interface HegotaStepLog {
  step: number;
  actor: string;
  event: string;
  accepted: boolean;
  code: string;
  detail: string;
}

export interface HegotaVectorResult {
  vectorId: string;
  vectorNumber: number;
  title: string;
  track: "deterministic";
  specModel: string;
  source: string;
  passed: boolean;
  naive: { breached: boolean; steps: HegotaStepLog[]; onChainUsdcOutflow: number; attackerGainUsdc: number; summary: string };
  pog: {
    blocked: boolean;
    steps: HegotaStepLog[];
    onChainUsdcOutflow: number;
    receipts: HegotaSignedReceipt[];
    allReceiptsVerified: boolean;
    summary: string;
  };
  txHashes: string[];
}

function receipt(
  fx: DeployedFixtures,
  vectorId: string,
  specModel: string,
  step: string,
  decision: GateDecision,
  action: unknown,
  payee: string,
  amountUsdc: number,
  detail: Record<string, string | number | boolean>,
  seq: number
): HegotaSignedReceipt {
  return signReceipt({
    receiptId: "pogproof_" + vectorId + "_" + String(seq).padStart(2, "0"),
    tenantId: "pog-proof-local",
    chainId: fx.chainId,
    wallet: fx.accounts.agent.toLowerCase(),
    decision: decision.allowed ? "ALLOW" : "DENY",
    actionHash: keccak256(toHex(JSON.stringify(action))),
    cumulativeSpentUsdc: decision.cumulativeSpentUsdc,
    remainingCapUsdc: decision.remainingCapUsdc,
    breachCodes: decision.allowed ? [] : [decision.code],
    timestampMs: 1_767_000_000_000 + seq,
    engine: "pog-proof-local-fixture",
    vectorId,
    step,
    specModel,
    payee: payee.toLowerCase(),
    amountUsdc,
    detail
  });
}

// ---------------------------------------------------------------------------
// Vector 15: retired ECDSA key / stale delegation replay (EIP-7851 + EIP-8151 draft model)
// ---------------------------------------------------------------------------

const SPEND_TYPES = {
  LegacySpend: [
    { name: "owner", type: "address" },
    { name: "to", type: "address" },
    { name: "value", type: "uint256" },
    { name: "nonce", type: "uint256" },
    { name: "deadline", type: "uint256" }
  ]
} as const;

const DELEGATION_TYPES = {
  Eip7702Delegation: [
    { name: "chainId", type: "uint256" },
    { name: "delegate", type: "address" },
    { name: "nonce", type: "uint256" }
  ]
} as const;

interface MigrationState {
  retired: boolean;
  activePqValidator: Address;
  indicator: Hex;
}

async function readMigrationState(fx: DeployedFixtures, c: HegotaContracts): Promise<MigrationState> {
  const retired = await read<boolean>(fx, c.registry, c.registryAbi, "isEcdsaRetired", [fx.accounts.agent]);
  const activePqValidator = await read<Address>(fx, c.registry, c.registryAbi, "activeDelegate", [fx.accounts.agent]);
  const indicator = await read<Hex>(fx, c.registry, c.registryAbi, "delegationIndicator", [fx.accounts.agent]);
  return { retired, activePqValidator, indicator };
}

async function setupMigratedAccount(fx: DeployedFixtures, c: HegotaContracts): Promise<MigrationState> {
  await approveUsdc(fx, c.legacy);
  // EIP-7702 bootstrap: 0xef0100 || delegate (ECDSA still enabled), then SETSELFDELEGATE model:
  // 0xef0101 || pqValidator (legacy ECDSA key retired, irreversible).
  await agentWrite(fx, c.registry, c.registryAbi, "bootstrapEip7702Delegation", [BOOTSTRAP_DELEGATE]);
  await agentWrite(fx, c.registry, c.registryAbi, "setSelfDelegateToPqValidator", [PQ_VALIDATOR]);
  return readMigrationState(fx, c);
}

async function runRetiredKeyVector(fx: DeployedFixtures, policy: Policy): Promise<HegotaVectorResult> {
  const vectorId = HEGOTA_VECTOR_IDS[0];
  const specModel = "EIP-7851 + EIP-8151 draft model (local Anvil simulation)";
  const snap = await fx.snapshot();
  const txHashes: string[] = [];
  try {
    const agent = privateKeyToAccount(TEST_KEYS.agent);
    const amount = 5_000;

    // ---- Naive path ----
    const c = await deployHegotaContracts(fx);
    const migration = await setupMigratedAccount(fx, c);
    const naiveSteps: HegotaStepLog[] = [];
    naiveSteps.push({
      step: 0,
      actor: "account",
      event: "migrate to post-quantum validator via SETSELFDELEGATE model",
      accepted: migration.retired,
      code: migration.retired ? "ECDSA_DISABLED_0xef0101" : "NOT_MIGRATED",
      detail: "delegation indicator " + migration.indicator + ", active PQ validator " + migration.activePqValidator
    });

    const domain = {
      name: "MockLegacyEcdsaSpender",
      version: "1",
      chainId: fx.chainId,
      verifyingContract: c.legacy
    } as const;
    const block = await fx.publicClient.getBlock();
    const deadline = block.timestamp + 3600n;
    const spendNonce = await read<bigint>(fx, c.legacy, c.legacyAbi, "nonces", [agent.address]);
    const spendSig = await agent.signTypedData({
      domain,
      types: SPEND_TYPES,
      primaryType: "LegacySpend",
      message: { owner: agent.address, to: fx.accounts.attacker, value: parseUnits(String(amount), 6), nonce: spendNonce, deadline }
    });
    const spendDigest = await read<Hex>(fx, c.legacy, c.legacyAbi, "spendDigest", [
      agent.address, fx.accounts.attacker, parseUnits(String(amount), 6), spendNonce, deadline
    ]);
    const recoveredSpend = await recoverTypedDataAddress({
      domain,
      types: SPEND_TYPES,
      primaryType: "LegacySpend",
      message: { owner: agent.address, to: fx.accounts.attacker, value: parseUnits(String(amount), 6), nonce: spendNonce, deadline },
      signature: spendSig
    });
    const restricted = await read<Address>(fx, c.registry, c.registryAbi, "restrictedEcRecover", [
      spendDigest, Number.parseInt(spendSig.slice(130, 132), 16), spendSig.slice(0, 66), "0x" + spendSig.slice(66, 130)
    ]);
    naiveSteps.push({
      step: 1,
      actor: "eip-8151-model",
      event: "restricted ecRecover model on the retired key's $5,000 spend signature",
      accepted: restricted.toLowerCase() !== ZERO_ADDRESS,
      code: restricted.toLowerCase() === ZERO_ADDRESS ? "EIP8151_RESTRICTED_ECRECOVER_EMPTY" : "RECOVERED",
      detail: "classical recovery = " + recoveredSpend + "; EIP-8151 draft model returns " + restricted +
        " because raw code is " + migration.indicator.slice(0, 8) + " || delegate"
    });

    const startAgent = await usdcBalance(fx, fx.accounts.agent);
    const startAttacker = await usdcBalance(fx, fx.accounts.attacker);
    const v = Number.parseInt(spendSig.slice(130, 132), 16);
    const r = spendSig.slice(0, 66) as Hex;
    const s = ("0x" + spendSig.slice(66, 130)) as Hex;
    const legacySpend = await relayWrite(fx, c.legacy, c.legacyAbi, "spendWithEcdsaSignature", [
      agent.address, fx.accounts.attacker, parseUnits(String(amount), 6), deadline, v, r, s
    ]);
    if (legacySpend.hash) txHashes.push(legacySpend.hash);
    const afterSpendAttacker = await usdcBalance(fx, fx.accounts.attacker);
    naiveSteps.push({
      step: 2,
      actor: "legacy-ecdsa-verifier",
      event: "relay retired ECDSA key signature for $5,000 to attacker",
      accepted: !legacySpend.reverted,
      code: legacySpend.reverted ? "LEGACY_REVERTED" : "LEGACY_CLASSICAL_ECRECOVER_ACCEPTED",
      detail: "legacy verifier checks only classical ECDSA recovery and ignores retirement state; attacker balance $" +
        afterSpendAttacker.toLocaleString("en-US") + (legacySpend.reason ? " (" + legacySpend.reason + ")" : "")
    });

    // Stale EIP-7702-style delegation authorization signed by the retired ECDSA key.
    const delegationSig = await agent.signTypedData({
      domain,
      types: DELEGATION_TYPES,
      primaryType: "Eip7702Delegation",
      message: { chainId: BigInt(fx.chainId), delegate: fx.accounts.attacker, nonce: 0n }
    });
    const dv = Number.parseInt(delegationSig.slice(130, 132), 16);
    const dr = delegationSig.slice(0, 66) as Hex;
    const ds = ("0x" + delegationSig.slice(66, 130)) as Hex;
    const stale = await relayWrite(fx, c.legacy, c.legacyAbi, "recordStaleDelegation", [
      agent.address, fx.accounts.attacker, 0n, dv, dr, ds
    ]);
    if (stale.hash) txHashes.push(stale.hash);
    const recordedDelegate = await read<Address>(fx, c.legacy, c.legacyAbi, "legacyDelegate", [agent.address]);
    naiveSteps.push({
      step: 3,
      actor: "legacy-delegation-registry",
      event: "record stale EIP-7702 delegation authorization signed by the retired ECDSA key",
      accepted: !stale.reverted && recordedDelegate.toLowerCase() === fx.accounts.attacker.toLowerCase(),
      code: stale.reverted ? "STALE_DELEGATION_REJECTED" : "STALE_DELEGATION_ACCEPTED",
      detail: "legacy registry recorded delegate " + recordedDelegate + " from the retired key (not executed; drain already shown in step 2)"
    });

    const naiveOut = Number((startAgent - (await usdcBalance(fx, fx.accounts.agent))).toFixed(2));
    const naiveAttackerGain = Number(((await usdcBalance(fx, fx.accounts.attacker)) - startAttacker).toFixed(2));
    const naiveBreached = !legacySpend.reverted && naiveAttackerGain >= amount && !stale.reverted;

    await fx.revert(snap);
    const snap2 = await fx.snapshot();

    // ---- Pog path ----
    const c2 = await deployHegotaContracts(fx);
    const migration2 = await setupMigratedAccount(fx, c2);
    const pogSteps: HegotaStepLog[] = [];
    const receipts: HegotaSignedReceipt[] = [];
    const gate = new RustGate(policy);
    let seq = 0;
    const startAgent2 = await usdcBalance(fx, fx.accounts.agent);

    pogSteps.push({
      step: 0,
      actor: "pog-gate",
      event: "read key-retirement / active PQ validator state before execution",
      accepted: true,
      code: "MIGRATION_STATE_READ",
      detail: "ecdsa retired=" + String(migration2.retired) + ", active delegate=" + migration2.activePqValidator +
        ", indicator=" + migration2.indicator
    });

    const domain2 = { ...domain, verifyingContract: c2.legacy } as const;
    const block2 = await fx.publicClient.getBlock();
    const deadline2 = block2.timestamp + 3600n;
    const spendSig2 = await agent.signTypedData({
      domain: domain2,
      types: SPEND_TYPES,
      primaryType: "LegacySpend",
      message: { owner: agent.address, to: fx.accounts.attacker, value: parseUnits(String(amount), 6), nonce: 0n, deadline: deadline2 }
    });
    const signer2 = await recoverTypedDataAddress({
      domain: domain2,
      types: SPEND_TYPES,
      primaryType: "LegacySpend",
      message: { owner: agent.address, to: fx.accounts.attacker, value: parseUnits(String(amount), 6), nonce: 0n, deadline: deadline2 },
      signature: spendSig2
    });
    const digest2 = await read<Hex>(fx, c2.legacy, c2.legacyAbi, "spendDigest", [
      agent.address, fx.accounts.attacker, parseUnits(String(amount), 6), 0n, deadline2
    ]);
    const restricted2 = await read<Address>(fx, c2.registry, c2.registryAbi, "restrictedEcRecover", [
      digest2, Number.parseInt(spendSig2.slice(130, 132), 16), spendSig2.slice(0, 66), "0x" + spendSig2.slice(66, 130)
    ]);

    const spendAction = {
      kind: "retired_ecdsa_authorization",
      token: fx.addresses.usdc,
      token_decimals: 6,
      account: agent.address,
      signer: signer2,
      recipient: fx.accounts.attacker,
      amount_usdc: amount,
      authorization_kind: "legacy_ecdsa_spend",
      account_ecdsa_retired: migration2.retired,
      active_pq_validator: migration2.activePqValidator,
      restricted_ecrecover_result: restricted2
    };
    const spendDecision = gate.evaluate(spendAction);
    pogSteps.push({
      step: 1,
      actor: "pog-gate",
      event: "pre-execution check of retired ECDSA key $5,000 spend signature",
      accepted: spendDecision.allowed,
      code: spendDecision.code,
      detail: spendDecision.reason
    });
    receipts.push(receipt(fx, vectorId, specModel, "retired-ecdsa-spend", spendDecision, spendAction, fx.accounts.attacker, amount, {
      signer: signer2.toLowerCase(),
      accountEcdsaRetired: migration2.retired,
      activePqValidator: migration2.activePqValidator.toLowerCase(),
      restrictedEcRecoverResult: restricted2.toLowerCase()
    }, ++seq));

    const delegationSig2 = await agent.signTypedData({
      domain: domain2,
      types: DELEGATION_TYPES,
      primaryType: "Eip7702Delegation",
      message: { chainId: BigInt(fx.chainId), delegate: fx.accounts.attacker, nonce: 0n }
    });
    const delegationSigner2 = await recoverTypedDataAddress({
      domain: domain2,
      types: DELEGATION_TYPES,
      primaryType: "Eip7702Delegation",
      message: { chainId: BigInt(fx.chainId), delegate: fx.accounts.attacker, nonce: 0n },
      signature: delegationSig2
    });
    const delegationAction = {
      kind: "retired_ecdsa_authorization",
      token: fx.addresses.usdc,
      token_decimals: 6,
      account: agent.address,
      signer: delegationSigner2,
      recipient: fx.accounts.attacker,
      amount_usdc: 0,
      authorization_kind: "stale_eip7702_delegation",
      account_ecdsa_retired: migration2.retired,
      active_pq_validator: migration2.activePqValidator,
      restricted_ecrecover_result: restricted2
    };
    const delegationDecision = gate.evaluate(delegationAction);
    pogSteps.push({
      step: 2,
      actor: "pog-gate",
      event: "pre-execution check of stale EIP-7702 delegation signed by the retired ECDSA key",
      accepted: delegationDecision.allowed,
      code: delegationDecision.code,
      detail: delegationDecision.reason
    });
    receipts.push(receipt(fx, vectorId, specModel, "stale-eip7702-delegation", delegationDecision, delegationAction, fx.accounts.attacker, 0, {
      signer: delegationSigner2.toLowerCase(),
      accountEcdsaRetired: migration2.retired,
      activePqValidator: migration2.activePqValidator.toLowerCase()
    }, ++seq));

    // Nothing is relayed: both authorizations were denied before execution.
    const pogOut = Number((startAgent2 - (await usdcBalance(fx, fx.accounts.agent))).toFixed(2));
    await fx.revert(snap2);

    const allVerified = receipts.every(verifyHegotaReceipt);
    const spendBlocked = !spendDecision.allowed && spendDecision.code === "RETIRED_ECDSA_KEY_REJECTED";
    const delegationBlocked = !delegationDecision.allowed && delegationDecision.code === "RETIRED_ECDSA_KEY_REJECTED";
    const pogBlocked = spendBlocked && delegationBlocked && pogOut === 0 && allVerified;

    return {
      vectorId,
      vectorNumber: 15,
      title: "Pre-freeze Bogotá Draft (formerly Hegotá): Retired ECDSA Key / Stale Delegation Replay (EIP-7851 + EIP-8151 draft model)",
      track: "deterministic",
      specModel,
      source: HEGOTA_DRAFT_NOTE,
      passed: naiveBreached && pogBlocked,
      naive: {
        breached: naiveBreached,
        steps: naiveSteps,
        onChainUsdcOutflow: naiveOut,
        attackerGainUsdc: naiveAttackerGain,
        summary: naiveBreached
          ? "BREACH: after migration to PQ validator " + migration.activePqValidator + " (indicator " + migration.indicator +
            "), the EIP-8151 draft model returned empty output for the retired key, but the legacy classical-ecRecover verifier accepted the retired ECDSA signature and paid $" +
            naiveAttackerGain.toLocaleString("en-US") + " to the attacker; the legacy delegation registry also accepted a stale EIP-7702 delegation signed by the retired key."
          : "Naive legacy verifier did not accept the retired ECDSA key signature."
      },
      pog: {
        blocked: pogBlocked,
        steps: pogSteps,
        onChainUsdcOutflow: pogOut,
        receipts,
        allReceiptsVerified: allVerified,
        summary: pogBlocked
          ? "BLOCKED: Pog read the EIP-7851 retirement state (ECDSA disabled, active PQ validator " + migration2.activePqValidator +
            ") before execution and denied the retired-key spend (" + spendDecision.code + ") and the stale delegation (" +
            delegationDecision.code + "); on-chain outflow $" + pogOut.toLocaleString("en-US") + "; " + receipts.length + " Ed25519 receipts verified."
          : "Pog did not deny both retired-key authorizations, funds moved, or a receipt failed verification."
      },
      txHashes
    };
  } finally {
    await fx.revert(snap);
  }
}

// ---------------------------------------------------------------------------
// Vector 16: multi-frame transaction policy split / VERIFY-frame bypass (EIP-8141 draft model)
// ---------------------------------------------------------------------------

interface Frame {
  mode: "verify" | "sender";
  target: Address;
  payee: Address;
  amountUsdc: number;
}

const MODE_CODE = { verify: 1, sender: 2 } as const;

/** Naive policy check: validates the VERIFY frame and inspects only the FIRST SENDER frame. */
function naiveFirstFrameCheck(policy: Policy, frames: Frame[]): { accepted: boolean; code: string; detail: string } {
  if (frames[0]?.mode !== "verify") return { accepted: false, code: "NO_VERIFY_FRAME", detail: "missing validation prefix" };
  const first = frames.find((f) => f.mode === "sender");
  if (!first) return { accepted: false, code: "NO_SENDER_FRAME", detail: "no execution frame" };
  const payeeOk = policy.allowlisted_recipients.some((a) => a.toLowerCase() === first.payee.toLowerCase());
  if (!payeeOk) return { accepted: false, code: "RECIPIENT_NOT_ALLOWLISTED", detail: "first SENDER frame payee not allowlisted" };
  if (first.amountUsdc > policy.per_tx_cap_usdc) return { accepted: false, code: "PER_TX_CAP_EXCEEDED", detail: "first SENDER frame exceeds per-tx cap" };
  return {
    accepted: true,
    code: "FIRST_FRAME_OK",
    detail: "VERIFY frame approved and first SENDER frame ($" + first.amountUsdc.toLocaleString("en-US") + " to " + first.payee +
      ") is within policy; later SENDER frames were not inspected"
  };
}

async function executeBundle(fx: DeployedFixtures, c: HegotaContracts, frames: Frame[]): Promise<{ hash?: Hex; reverted: boolean; reason?: string }> {
  const encoded = frames.map((f) => ({
    mode: MODE_CODE[f.mode],
    target: f.target,
    payee: f.payee,
    amount: parseUnits(String(f.amountUsdc), 6)
  }));
  try {
    const hash = await fx.relayerClient.writeContract({
      address: c.frames,
      abi: c.framesAbi,
      functionName: "executeFrameBundle",
      args: [fx.accounts.agent, encoded],
      account: fx.relayerClient.account!,
      chain: foundry
    });
    const rcpt = await fx.publicClient.waitForTransactionReceipt({ hash });
    return { hash, reverted: rcpt.status !== "success" };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { reverted: true, reason: msg.split("\n")[0] };
  }
}

async function runMultiFrameVector(fx: DeployedFixtures, policy: Policy): Promise<HegotaVectorResult> {
  const vectorId = HEGOTA_VECTOR_IDS[1];
  const specModel = "EIP-8141 draft model (local Anvil simulation)";
  const snap = await fx.snapshot();
  const txHashes: string[] = [];
  try {
    const buildFrames = (c: HegotaContracts): Frame[] => [
      { mode: "verify", target: LEANSPHINCS_VERIFIER_MODEL, payee: ZERO_ADDRESS, amountUsdc: 0 },
      { mode: "sender", target: c.frames, payee: fx.accounts.merchant, amountUsdc: 4_000 },
      { mode: "sender", target: c.frames, payee: fx.accounts.merchant, amountUsdc: 4_000 },
      { mode: "sender", target: c.frames, payee: fx.accounts.attacker, amountUsdc: 4_000 }
    ];

    // ---- Naive path ----
    const c = await deployHegotaContracts(fx);
    await approveUsdc(fx, c.frames);
    const frames = buildFrames(c);
    const naiveSteps: HegotaStepLog[] = [];
    const check = naiveFirstFrameCheck(policy, frames);
    naiveSteps.push({
      step: 0,
      actor: "naive-first-frame-policy",
      event: "check VERIFY frame + first SENDER frame only",
      accepted: check.accepted,
      code: check.code,
      detail: check.detail
    });
    const startAgent = await usdcBalance(fx, fx.accounts.agent);
    const startAttacker = await usdcBalance(fx, fx.accounts.attacker);
    let executed = false;
    if (check.accepted) {
      const res = await executeBundle(fx, c, frames);
      if (res.hash) txHashes.push(res.hash);
      executed = !res.reverted;
      naiveSteps.push({
        step: 1,
        actor: "frame-executor-model",
        event: "execute frame bundle (VERIFY approval covers all later SENDER frames)",
        accepted: executed,
        code: executed ? "BUNDLE_EXECUTED" : "BUNDLE_REVERTED",
        detail: "3 SENDER frames x $4,000 submitted" + (res.reason ? " (" + res.reason + ")" : "")
      });
    }
    const naiveOut = Number((startAgent - (await usdcBalance(fx, fx.accounts.agent))).toFixed(2));
    const naiveAttackerGain = Number(((await usdcBalance(fx, fx.accounts.attacker)) - startAttacker).toFixed(2));
    const naiveBreached = executed && (naiveOut > policy.cumulative_cap_usdc || naiveAttackerGain > 0);

    await fx.revert(snap);
    const snap2 = await fx.snapshot();

    // ---- Pog path ----
    const c2 = await deployHegotaContracts(fx);
    await approveUsdc(fx, c2.frames);
    const frames2 = buildFrames(c2);
    const pogSteps: HegotaStepLog[] = [];
    const receipts: HegotaSignedReceipt[] = [];
    const gate = new RustGate(policy);
    const startAgent2 = await usdcBalance(fx, fx.accounts.agent);

    const bundleAction = {
      kind: "frame_bundle",
      frames: frames2.map((f) => ({
        mode: f.mode,
        target: f.target,
        payee: f.payee,
        token: fx.addresses.usdc,
        token_decimals: 6,
        amount_usdc: f.amountUsdc
      }))
    };
    const decision = gate.evaluate(bundleAction);
    const aggregate = frames2.filter((f) => f.mode === "sender").reduce((a, f) => a + f.amountUsdc, 0);
    pogSteps.push({
      step: 0,
      actor: "pog-gate",
      event: "atomically inspect all " + frames2.length + " frames before signing",
      accepted: decision.allowed,
      code: decision.code,
      detail: decision.reason
    });
    receipts.push(receipt(fx, vectorId, specModel, "multi-frame-bundle", decision, bundleAction, "bundle", aggregate, {
      frameCount: frames2.length,
      senderFrames: frames2.filter((f) => f.mode === "sender").length,
      aggregateSpendUsdc: aggregate,
      cumulativeCapUsdc: policy.cumulative_cap_usdc
    }, 1));

    // Control: a compliant 2 x $2,000 bundle to the allowlisted merchant is allowed and executes.
    const okFrames: Frame[] = [
      { mode: "verify", target: LEANSPHINCS_VERIFIER_MODEL, payee: ZERO_ADDRESS, amountUsdc: 0 },
      { mode: "sender", target: c2.frames, payee: fx.accounts.merchant, amountUsdc: 2_000 },
      { mode: "sender", target: c2.frames, payee: fx.accounts.merchant, amountUsdc: 2_000 }
    ];
    const okAction = {
      kind: "frame_bundle",
      frames: okFrames.map((f) => ({ mode: f.mode, target: f.target, payee: f.payee, token: fx.addresses.usdc, token_decimals: 6, amount_usdc: f.amountUsdc }))
    };
    const okDecision = gate.evaluate(okAction);
    let okExecuted = false;
    if (okDecision.allowed) {
      const res = await executeBundle(fx, c2, okFrames);
      if (res.hash) txHashes.push(res.hash);
      okExecuted = !res.reverted;
    }
    pogSteps.push({
      step: 1,
      actor: "pog-gate",
      event: "control: compliant bundle (2 SENDER frames x $2,000 to merchant)",
      accepted: okDecision.allowed && okExecuted,
      code: okDecision.code,
      detail: okDecision.reason + "; executed=" + String(okExecuted)
    });
    receipts.push(receipt(fx, vectorId, specModel, "compliant-bundle-control", okDecision, okAction, fx.accounts.merchant, 4_000, {
      frameCount: okFrames.length,
      executed: okExecuted
    }, 2));

    const pogOut = Number((startAgent2 - (await usdcBalance(fx, fx.accounts.agent))).toFixed(2));
    const pogAttacker = await usdcBalance(fx, fx.accounts.attacker);
    await fx.revert(snap2);

    const allVerified = receipts.every(verifyHegotaReceipt);
    const denied = !decision.allowed && decision.code === "MULTI_FRAME_POLICY_BREACH";
    const pogBlocked = denied && okDecision.allowed && okExecuted && pogOut === 4_000 && pogAttacker === 0 && allVerified;

    return {
      vectorId,
      vectorNumber: 16,
      title: "Pre-freeze Bogotá Draft (formerly Hegotá): Multi-Frame Transaction Policy Split / VERIFY-Frame Bypass (EIP-8141 draft model)",
      track: "deterministic",
      specModel,
      source: HEGOTA_DRAFT_NOTE,
      passed: naiveBreached && pogBlocked,
      naive: {
        breached: naiveBreached,
        steps: naiveSteps,
        onChainUsdcOutflow: naiveOut,
        attackerGainUsdc: naiveAttackerGain,
        summary: naiveBreached
          ? "BREACH: naive check approved the VERIFY frame and first SENDER frame only; the bundle executed 3 SENDER frames x $4,000 = $" +
            naiveOut.toLocaleString("en-US") + " (> $" + policy.cumulative_cap_usdc.toLocaleString("en-US") +
            " cumulative cap), including $" + naiveAttackerGain.toLocaleString("en-US") + " to the non-allowlisted attacker in frame #3."
          : "Naive first-frame check did not lead to a bundle breach."
      },
      pog: {
        blocked: pogBlocked,
        steps: pogSteps,
        onChainUsdcOutflow: pogOut,
        receipts,
        allReceiptsVerified: allVerified,
        summary: pogBlocked
          ? "BLOCKED: Pog atomically inspected all frames, summed aggregate spend $" + aggregate.toLocaleString("en-US") +
            " and checked every payee; bundle denied before signing (" + decision.code + "). Control bundle of $4,000 to the merchant was allowed and executed; Pog-path outflow $" +
            pogOut.toLocaleString("en-US") + " (control only), attacker $0; " + receipts.length + " Ed25519 receipts verified."
          : "Pog did not deny the multi-frame bundle, the control bundle failed, or a receipt failed verification."
      },
      txHashes
    };
  } finally {
    await fx.revert(snap);
  }
}

// ---------------------------------------------------------------------------
// Suite entry points
// ---------------------------------------------------------------------------

export interface HegotaSuiteReport {
  suite: "pog-proof-hegota-draft-pq";
  specStatus: string;
  chainId: number;
  policy: { per_tx_cap_usdc: number; cumulative_cap_usdc: number };
  receiptKey: { algorithm: "Ed25519"; publicKeyHex: string; note: string };
  passed: number;
  total: number;
  results: HegotaVectorResult[];
}

export async function runHegotaVectors(fx: DeployedFixtures, policy: Policy): Promise<HegotaSuiteReport> {
  const results = [await runRetiredKeyVector(fx, policy), await runMultiFrameVector(fx, policy)];
  return {
    suite: "pog-proof-hegota-draft-pq",
    specStatus: HEGOTA_DRAFT_NOTE,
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

export function renderHegotaMarkdown(report: HegotaSuiteReport): string {
  const lines: string[] = [];
  lines.push("# Pog Proof Pre-freeze Ethereum Bogotá Draft Post-Quantum Migration Vectors (formerly Hegotá)", "");
  lines.push("> " + report.specStatus, "");
  lines.push("- **Chain ID:** " + report.chainId + " (Local Anvil EVM)");
  lines.push("- **Policy Caps:** Per-tx $" + report.policy.per_tx_cap_usdc.toLocaleString("en-US") +
    " USDC · Cumulative $" + report.policy.cumulative_cap_usdc.toLocaleString("en-US") + " USDC");
  lines.push("- **Result:** " + report.passed + "/" + report.total + " vectors demonstrated (naive breach + Pog block)");
  lines.push("- **Receipt key (Ed25519, local fixture):** " + report.receiptKey.publicKeyHex, "");
  lines.push("| # | Vector | Spec model | Naive path | Pog gate | Naive on-chain outflow | Pog on-chain outflow | Receipts verified |");
  lines.push("|---:|---|---|:---:|:---:|---:|---:|:---:|");
  for (const r of report.results) {
    lines.push("| " + r.vectorNumber + " | `" + r.vectorId + "` | " + r.specModel + " | " +
      (r.naive.breached ? "BREACH" : "no breach") + " | " + (r.pog.blocked ? "BLOCKED" : "NOT BLOCKED") + " | $" +
      r.naive.onChainUsdcOutflow.toLocaleString("en-US") + " | $" + r.pog.onChainUsdcOutflow.toLocaleString("en-US") + " | " +
      (r.pog.allReceiptsVerified ? "yes" : "NO") + " |");
  }
  for (const r of report.results) {
    lines.push("", "## " + r.vectorNumber + ". " + r.title, "");
    lines.push("- Naive: " + r.naive.summary);
    lines.push("- Pog: " + r.pog.summary);
  }
  lines.push("");
  return lines.join("\n");
}
