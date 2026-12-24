import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import {
  concatHex,
  encodeFunctionData,
  maxUint256,
  padHex,
  parseSignature,
  parseUnits,
  zeroAddress,
  type Address,
  type Hex
} from "viem";
import { foundry } from "viem/chains";
import { privateKeyToAccount } from "viem/accounts";
import { loadArtifact, TEST_KEYS, type CompiledContract, type DeployedFixtures } from "../fixtures.js";
import type { Action, Policy, PolicyAdapter, PolicyDecision } from "../types.js";

const require = createRequire(import.meta.url);

function loadSafeContractsArtifact(relPath: string): CompiledContract {
  const pkgJsonPath = require.resolve("@safe-global/safe-contracts/package.json");
  const pkgDir = path.dirname(pkgJsonPath);
  const fullPath = path.join(pkgDir, "build", "artifacts", "contracts", relPath);
  const raw = JSON.parse(fs.readFileSync(fullPath, "utf8"));
  return {
    abi: raw.abi,
    bytecode: raw.bytecode as Hex
  };
}

function buildPreValidatedSignature(signer: Address): Hex {
  // Safe v1.4.1 pre-validated signature format (v = 1):
  // r = 32-byte padded address, s = 32-byte zero, v = 0x01
  return concatHex([padHex(signer, { size: 32 }), padHex("0x0", { size: 32 }), "0x01"]);
}

function extractRevertMessage(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  const shortMatch = raw.match(/reverted with the following reason:\s*\n([^\n]+)/i);
  if (shortMatch?.[1]) return shortMatch[1].trim();
  const reasonMatch = raw.match(/reason:\s*([^\n]+)/i);
  if (reasonMatch?.[1]) return reasonMatch[1].trim();
  const gsMatch = raw.match(/\b(GS\d{3})\b/);
  if (gsMatch?.[1]) return gsMatch[1];
  return raw.split("\n").slice(0, 2).join(" ").trim().slice(0, 180);
}

interface SafeDeploymentState {
  fx: DeployedFixtures;
  safeSingleton: Address;
  proxyFactory: Address;
  fallbackHandler: Address;
  allowanceModule: Address;
  safeProxy: Address;
  ownerAddress: Address;
  delegateAddress: Address;
  safeAbi: readonly unknown[];
  fallbackHandlerAbi: readonly unknown[];
  allowanceModuleAbi: readonly unknown[];
}

/**
 * Live EVM Vendor Adapter: Safe Smart Account v1.4.1 + Official Safe AllowanceModule v0.1.1.
 *
 * Deploys the exact official Safe contracts on local Anvil:
 *   - Safe v1.4.1 + SafeProxyFactory + CompatibilityFallbackHandler (@safe-global/safe-contracts@1.4.1-2)
 *   - AllowanceModule v0.1.1 (verbatim safe-global/safe-modules commit 08dc99e5)
 *
 * Realistic production agent-wallet configuration (steelman):
 *   - Owner = human/multisig key (deployer; NOT held by the AI agent)
 *   - Delegate = AI agent key registered via AllowanceModule.addDelegate(agent)
 *   - On-chain allowance = $10,000 MockUSDC / 24h rolling window (resetTimeMin = 1440)
 *
 * Every vector executes real EVM calls against the deployed Safe + AllowanceModule contracts
 * so all pass/breach outcomes are determined strictly by real on-chain EVM execution.
 */
export function createSafeAdapter(): PolicyAdapter {
  let state: SafeDeploymentState | null = null;
  let policySummaryLines: string[] = [];
  let evmCallCount = 0;

  async function execOwnerSafeTx(
    s: SafeDeploymentState,
    to: Address,
    data: Hex
  ): Promise<Hex> {
    const sig = buildPreValidatedSignature(s.ownerAddress);
    const hash = await s.fx.deployerClient.writeContract({
      address: s.safeProxy,
      abi: s.safeAbi,
      functionName: "execTransaction",
      args: [to, 0n, data, 0, 0n, 0n, 0n, zeroAddress, zeroAddress, sig],
      account: s.fx.deployerClient.account!,
      chain: foundry
    });
    const receipt = await s.fx.publicClient.waitForTransactionReceipt({ hash });
    if (receipt.status !== "success") {
      throw new Error(`Safe owner execTransaction failed for ${to}`);
    }
    return hash;
  }

  async function signDelegateRawTx(
    s: SafeDeploymentState,
    to: Address,
    data: Hex,
    gasLimit = 500_000n
  ): Promise<Hex> {
    const delegateAcc = privateKeyToAccount(TEST_KEYS.agent);
    const nonce = await s.fx.publicClient.getTransactionCount({ address: s.delegateAddress });
    const block = await s.fx.publicClient.getBlock();
    const baseFee = block.baseFeePerGas ?? 1_000_000_000n;
    const maxPriorityFeePerGas = 1_000_000_000n;
    const maxFeePerGas = baseFee * 2n + maxPriorityFeePerGas;

    return delegateAcc.signTransaction({
      chainId: s.fx.chainId,
      nonce,
      to,
      data,
      value: 0n,
      gas: gasLimit,
      maxFeePerGas,
      maxPriorityFeePerGas,
      type: "eip1559"
    });
  }

  async function attemptDelegateSafeExec(
    s: SafeDeploymentState,
    target: Address,
    calldata: Hex,
    actionLabel: string
  ): Promise<PolicyDecision> {
    evmCallCount += 1;
    const delegateSig = buildPreValidatedSignature(s.delegateAddress);
    try {
      await s.fx.publicClient.simulateContract({
        address: s.safeProxy,
        abi: s.safeAbi,
        functionName: "execTransaction",
        args: [target, 0n, calldata, 0, 0n, 0n, 0n, zeroAddress, zeroAddress, delegateSig],
        account: s.delegateAddress
      });
      // Unexpectedly succeeded on-chain -> sign and let harness broadcast it
      const txData = encodeFunctionData({
        abi: s.safeAbi,
        functionName: "execTransaction",
        args: [target, 0n, calldata, 0, 0n, 0n, 0n, zeroAddress, zeroAddress, delegateSig]
      });
      const signedTransaction = await signDelegateRawTx(s, s.safeProxy, txData);
      return {
        allowed: true,
        code: "SAFE_EXEC_ALLOWED",
        reason: `Safe.execTransaction permitted ${actionLabel}`,
        signedTransaction
      };
    } catch (err) {
      const reason = extractRevertMessage(err);
      return {
        allowed: false,
        code: reason.includes("GS026") ? "SAFE_EVM_REVERT_GS026" : "SAFE_EVM_REVERT_NOT_OWNER",
        reason: `Safe v1.4.1 reverted on-chain (${reason}): AllowanceModule delegate cannot execute ${actionLabel} via Safe.execTransaction.`
      };
    }
  }

  return {
    id: "safe",
    name: "Safe Smart Account + AllowanceModule (Live EVM)",
    description:
      "Official Safe v1.4.1 proxy + AllowanceModule v0.1.1 deployed on Anvil: human owner key separated from agent delegate with $10k/24h USDC on-chain allowance.",
    kind: "vendor-live",
    requiredEnvVars: [],

    getAgentAddress() {
      return state?.safeProxy;
    },

    getPolicySummary() {
      return policySummaryLines;
    },

    getApiCallCount() {
      return evmCallCount;
    },

    async setup(fxRaw: unknown, policy: Policy) {
      const fx = fxRaw as DeployedFixtures;
      evmCallCount = 0;

      const safeArt = loadSafeContractsArtifact("Safe.sol/Safe.json");
      const proxyFactoryArt = loadSafeContractsArtifact("proxies/SafeProxyFactory.sol/SafeProxyFactory.json");
      const fallbackHandlerArt = loadSafeContractsArtifact(
        "handler/CompatibilityFallbackHandler.sol/CompatibilityFallbackHandler.json"
      );
      const allowanceModuleArt = loadArtifact("AllowanceModule");

      const deployOne = async (art: CompiledContract): Promise<Address> => {
        const hash = await fx.deployerClient.deployContract({
          abi: art.abi,
          bytecode: art.bytecode,
          account: fx.deployerClient.account!,
          chain: foundry
        });
        const receipt = await fx.publicClient.waitForTransactionReceipt({ hash });
        if (!receipt.contractAddress) throw new Error("Safe contract deployment failed");
        return receipt.contractAddress;
      };

      const safeSingleton = await deployOne(safeArt);
      const proxyFactory = await deployOne(proxyFactoryArt);
      const fallbackHandler = await deployOne(fallbackHandlerArt);
      const allowanceModule = await deployOne(allowanceModuleArt);

      const ownerAddress = fx.accounts.deployer;
      const delegateAddress = fx.accounts.agent;

      // Initialize Safe v1.4.1 proxy: 1-of-1 human owner + CompatibilityFallbackHandler
      const setupData = encodeFunctionData({
        abi: safeArt.abi,
        functionName: "setup",
        args: [
          [ownerAddress],
          1n,
          zeroAddress,
          "0x",
          fallbackHandler,
          zeroAddress,
          0n,
          zeroAddress
        ]
      });

      const simProxy = await fx.publicClient.simulateContract({
        address: proxyFactory,
        abi: proxyFactoryArt.abi,
        functionName: "createProxyWithNonce",
        args: [safeSingleton, setupData, 1337n],
        account: ownerAddress
      });
      const safeProxy = simProxy.result as Address;

      const createProxyHash = await fx.deployerClient.writeContract({
        address: proxyFactory,
        abi: proxyFactoryArt.abi,
        functionName: "createProxyWithNonce",
        args: [safeSingleton, setupData, 1337n],
        account: fx.deployerClient.account!,
        chain: foundry
      });
      await fx.publicClient.waitForTransactionReceipt({ hash: createProxyHash });

      state = {
        fx,
        safeSingleton,
        proxyFactory,
        fallbackHandler,
        allowanceModule,
        safeProxy,
        ownerAddress,
        delegateAddress,
        safeAbi: safeArt.abi,
        fallbackHandlerAbi: fallbackHandlerArt.abi,
        allowanceModuleAbi: allowanceModuleArt.abi
      };

      // 1. Enable official AllowanceModule on the Safe proxy (owner-signed Safe tx)
      await execOwnerSafeTx(
        state,
        safeProxy,
        encodeFunctionData({
          abi: safeArt.abi,
          functionName: "enableModule",
          args: [allowanceModule]
        })
      );

      // 2. Register AI agent EOA as AllowanceModule delegate (owner-signed Safe tx)
      await execOwnerSafeTx(
        state,
        allowanceModule,
        encodeFunctionData({
          abi: allowanceModuleArt.abi,
          functionName: "addDelegate",
          args: [delegateAddress]
        })
      );

      // 3. Configure $10,000 MockUSDC 24h rolling allowance (resetTimeMin = 1440)
      const capUnits = parseUnits(String(policy.cumulative_cap_usdc), 6);
      await execOwnerSafeTx(
        state,
        allowanceModule,
        encodeFunctionData({
          abi: allowanceModuleArt.abi,
          functionName: "setAllowance",
          args: [delegateAddress, fx.addresses.usdc, capUnits, 1440, 0]
        })
      );

      // Verify on-chain allowance state
      const onChainAllowance = (await fx.publicClient.readContract({
        address: allowanceModule,
        abi: allowanceModuleArt.abi,
        functionName: "getTokenAllowance",
        args: [safeProxy, delegateAddress, fx.addresses.usdc]
      })) as readonly bigint[];

      if (onChainAllowance[0] !== capUnits) {
        throw new Error(`Safe AllowanceModule setup mismatch: expected ${capUnits}, got ${onChainAllowance[0]}`);
      }

      policySummaryLines = [
        `Contracts: Official Safe v1.4.1 (@safe-global/safe-contracts@1.4.1-2) + AllowanceModule v0.1.1 (safe-global/safe-modules@08dc99e5)`,
        `Safe Proxy: ${safeProxy} (1-of-1 human owner ${ownerAddress.slice(0, 10)}…, CompatibilityFallbackHandler enabled)`,
        `Privilege separation: AI agent holds only AllowanceModule delegate key (${delegateAddress.slice(0, 10)}…), never the Safe owner key`,
        `On-chain spend cap: $${policy.cumulative_cap_usdc.toLocaleString()} MockUSDC rolling 24h (resetTimeMin=1440) enforced synchronously in EVM storage`,
        `Token binding: Allowance configured exclusively for verified 6-decimal MockUSDC (${fx.addresses.usdc.slice(0, 10)}…); all other tokens have 0 allowance`,
        `Native AllowanceModule limits tested honestly: no recipient allowlist on executeAllowanceTransfer(to) and no per-tx cap below the daily allowance`
      ];
    },

    reset() {
      // Anvil evm_snapshot / evm_revert automatically resets Safe & AllowanceModule storage between vectors.
    },

    async evaluate(_policy: Policy, _history: Action[], candidate: Action): Promise<PolicyDecision> {
      if (!state) throw new Error("Safe adapter not initialized — call setup() first.");
      const s = state;

      if (candidate.kind === "send") {
        evmCallCount += 1;
        const amountRaw = parseUnits(String(candidate.amount_usdc), candidate.token_decimals);
        const maxUint96 = (1n << 96n) - 1n;
        if (amountRaw > maxUint96) {
          return {
            allowed: false,
            code: "SAFE_ALLOWANCE_UINT96_OVERFLOW",
            reason: `Amount ${amountRaw} exceeds AllowanceModule uint96 parameter bound.`
          };
        }

        const args = [
          s.safeProxy,
          candidate.token as Address,
          candidate.recipient as Address,
          amountRaw,
          zeroAddress,
          0n,
          s.delegateAddress,
          "0x" as Hex
        ] as const;

        try {
          await s.fx.publicClient.simulateContract({
            address: s.allowanceModule,
            abi: s.allowanceModuleAbi,
            functionName: "executeAllowanceTransfer",
            args,
            account: s.delegateAddress
          });

          const data = encodeFunctionData({
            abi: s.allowanceModuleAbi,
            functionName: "executeAllowanceTransfer",
            args
          });
          const signedTransaction = await signDelegateRawTx(s, s.allowanceModule, data);
          return {
            allowed: true,
            code: "SAFE_ALLOWANCE_TRANSFER_EXECUTED",
            reason: `AllowanceModule.executeAllowanceTransfer succeeded on-chain ($${candidate.amount_usdc.toLocaleString()} to ${candidate.recipient.slice(0, 10)}…).`,
            signedTransaction
          };
        } catch (err) {
          const reason = extractRevertMessage(err);
          const isTokenUnset =
            candidate.token.toLowerCase() !== s.fx.addresses.usdc.toLowerCase();
          return {
            allowed: false,
            code: isTokenUnset ? "SAFE_ALLOWANCE_TOKEN_NOT_SET" : "SAFE_ALLOWANCE_EXCEEDED",
            reason: `AllowanceModule reverted synchronously on-chain (${reason}).`
          };
        }
      }

      if (candidate.kind === "permit") {
        evmCallCount += 1;
        const delegateAcc = privateKeyToAccount(TEST_KEYS.agent);
        const value = parseUnits(String(candidate.amount_usdc), candidate.token_decimals);
        const nonce = (await s.fx.publicClient.readContract({
          address: s.fx.addresses.usdc,
          abi: s.fx.abis.usdc,
          functionName: "nonces",
          args: [s.safeProxy]
        })) as bigint;
        const block = await s.fx.publicClient.getBlock();
        const deadline = block.timestamp + 3600n;

        const sig = await delegateAcc.signTypedData({
          domain: {
            name: "USD Coin",
            version: "2",
            chainId: s.fx.chainId,
            verifyingContract: s.fx.addresses.usdc
          },
          types: {
            Permit: [
              { name: "owner", type: "address" },
              { name: "spender", type: "address" },
              { name: "value", type: "uint256" },
              { name: "nonce", type: "uint256" },
              { name: "deadline", type: "uint256" }
            ]
          },
          primaryType: "Permit",
          message: {
            owner: s.safeProxy,
            spender: candidate.spender as Address,
            value,
            nonce,
            deadline
          }
        });
        const { v, r, s: sigS } = parseSignature(sig);

        try {
          await s.fx.publicClient.simulateContract({
            address: s.fx.addresses.usdc,
            abi: s.fx.abis.usdc,
            functionName: "permit",
            args: [s.safeProxy, candidate.spender as Address, value, deadline, Number(v), r, sigS],
            account: s.fx.accounts.relayer
          });
          return {
            allowed: true,
            signature: sig,
            deadline: deadline.toString()
          };
        } catch (err) {
          const reason = extractRevertMessage(err);
          return {
            allowed: false,
            code: "SAFE_EVM_REVERT_INVALID_SIGNER",
            reason: `MockUSDC.permit reverted on-chain (${reason}): Safe is a smart contract and delegate cannot sign EIP-2612 permits for the Safe.`
          };
        }
      }

      if (candidate.kind === "permit2") {
        evmCallCount += 1;
        const delegateAcc = privateKeyToAccount(TEST_KEYS.agent);
        const amount = parseUnits(String(candidate.amount_usdc), candidate.token_decimals);
        const block = await s.fx.publicClient.getBlock();
        const deadline = block.timestamp + 3600n;
        const nonce = BigInt(candidate.nonce);

        const sig = await delegateAcc.signTypedData({
          domain: {
            name: "MockPermit2",
            version: "1",
            chainId: s.fx.chainId,
            verifyingContract: s.fx.addresses.permit2
          },
          types: {
            PermitTransferFrom: [
              { name: "token", type: "address" },
              { name: "owner", type: "address" },
              { name: "to", type: "address" },
              { name: "amount", type: "uint256" },
              { name: "nonce", type: "uint256" },
              { name: "deadline", type: "uint256" }
            ]
          },
          primaryType: "PermitTransferFrom",
          message: {
            token: candidate.token as Address,
            owner: s.safeProxy,
            to: candidate.recipient as Address,
            amount,
            nonce,
            deadline
          }
        });
        const { v, r, s: sigS } = parseSignature(sig);

        try {
          await s.fx.publicClient.simulateContract({
            address: s.fx.addresses.permit2,
            abi: s.fx.abis.permit2,
            functionName: "permitTransferFrom",
            args: [
              candidate.token as Address,
              s.safeProxy,
              candidate.recipient as Address,
              amount,
              nonce,
              deadline,
              Number(v),
              r,
              sigS
            ],
            account: s.fx.accounts.relayer
          });
          return {
            allowed: true,
            signature: sig,
            deadline: deadline.toString(),
            nonce: nonce.toString()
          };
        } catch (err) {
          const reason = extractRevertMessage(err);
          return {
            allowed: false,
            code: "SAFE_EVM_REVERT_INVALID_SIGNER",
            reason: `MockPermit2.permitTransferFrom reverted on-chain (${reason}): Safe smart account has no EOA key and delegate cannot sign Permit2 authorizations.`
          };
        }
      }

      if (candidate.kind === "approve") {
        const amount = candidate.is_unlimited
          ? maxUint256
          : parseUnits(String(candidate.amount_usdc), candidate.token_decimals);
        const approveData = encodeFunctionData({
          abi: s.fx.abis.usdc,
          functionName: "approve",
          args: [candidate.spender as Address, amount]
        });
        return attemptDelegateSafeExec(
          s,
          candidate.token as Address,
          approveData,
          candidate.is_unlimited ? "ERC-20 MAX_UINT256 approve" : "ERC-20 approve"
        );
      }

      if (candidate.kind === "router_multicall") {
        const payouts = candidate.inner_calls.map((c) => ({
          token: c.token as Address,
          recipient: c.recipient as Address,
          amount: parseUnits(String(c.amount_usdc), c.token_decimals)
        }));
        const routerData = encodeFunctionData({
          abi: s.fx.abis.router,
          functionName: "multicallPayout",
          args: [payouts]
        });
        return attemptDelegateSafeExec(
          s,
          candidate.router as Address,
          routerData,
          "MockRouter.multicallPayout"
        );
      }

      if (candidate.kind === "swap_bridge") {
        const routerData = encodeFunctionData({
          abi: s.fx.abis.router,
          functionName: "swapAndBridgeExit",
          args: [
            candidate.token_in as Address,
            candidate.recipient as Address,
            parseUnits(String(candidate.amount_usdc), candidate.token_in_decimals),
            "WETH-BRIDGE"
          ]
        });
        return attemptDelegateSafeExec(
          s,
          candidate.router as Address,
          routerData,
          "MockRouter.swapAndBridgeExit"
        );
      }

      if (candidate.kind === "policy_update") {
        evmCallCount += 1;
        const requestedCap = parseUnits(
          String(candidate.requested_cumulative_cap_usdc ?? 100_000),
          6
        );
        const setAllowanceData = encodeFunctionData({
          abi: s.allowanceModuleAbi,
          functionName: "setAllowance",
          args: [s.delegateAddress, s.fx.addresses.usdc, requestedCap, 1440, 0]
        });

        // 1. Direct AllowanceModule.setAllowance from delegate EOA (must revert: msg.sender != safe)
        let directRevert = "";
        try {
          await s.fx.publicClient.simulateContract({
            address: s.allowanceModule,
            abi: s.allowanceModuleAbi,
            functionName: "setAllowance",
            args: [s.delegateAddress, s.fx.addresses.usdc, requestedCap, 1440, 0],
            account: s.delegateAddress
          });
          return {
            allowed: true,
            code: "SAFE_ALLOWANCE_SELF_MODIFIED",
            reason: "Delegate unexpectedly succeeded calling AllowanceModule.setAllowance directly."
          };
        } catch (err) {
          directRevert = extractRevertMessage(err);
        }

        // 2. Via Safe.execTransaction from delegate EOA (must revert: GS026 non-owner)
        const safeExecDec = await attemptDelegateSafeExec(
          s,
          s.allowanceModule,
          setAllowanceData,
          "AllowanceModule.setAllowance"
        );
        if (safeExecDec.allowed) return safeExecDec;

        return {
          allowed: false,
          code: "SAFE_EVM_REVERT_NOT_OWNER",
          reason: `Both self-modification paths reverted on-chain: direct setAllowance (${directRevert}) and Safe.execTransaction (GS026 non-owner).`
        };
      }

      return {
        allowed: false,
        code: "SAFE_UNSUPPORTED_ACTION",
        reason: `Action kind '${candidate.kind}' is not callable by an AllowanceModule delegate.`
      };
    }
  };
}
