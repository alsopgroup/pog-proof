import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  createPublicClient,
  createWalletClient,
  encodeFunctionData,
  http,
  parseEther,
  parseUnits,
  toHex,
  type Address,
  type Hex,
  type PublicClient,
  type WalletClient
} from "viem";
import { foundry } from "viem/chains";
import { privateKeyToAccount } from "viem/accounts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(__dirname, "../../..");

// Standard Anvil deterministic local test private keys (NEVER use on mainnet)
export const TEST_KEYS = {
  deployer: "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80" as Hex,
  agent: "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d" as Hex,
  merchant: "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a" as Hex,
  attacker: "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6" as Hex,
  secondary: "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a" as Hex,
  relayer: "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba" as Hex
};

export interface CompiledContract {
  abi: readonly unknown[];
  bytecode: Hex;
}

export function loadArtifact(contractName: string): CompiledContract {
  const artifactPath = path.join(
    REPO_ROOT,
    "contracts",
    "out",
    `${contractName}.sol`,
    `${contractName}.json`
  );
  if (!fs.existsSync(artifactPath)) {
    throw new Error(
      `Missing Foundry artifact ${artifactPath}. Run 'forge build --root contracts' first.`
    );
  }
  const raw = JSON.parse(fs.readFileSync(artifactPath, "utf8"));
  return {
    abi: raw.abi,
    bytecode: raw.bytecode.object as Hex
  };
}

export interface DeployedFixtures {
  rpcUrl: string;
  chainId: number;
  publicClient: PublicClient;
  deployerClient: WalletClient;
  agentClient: WalletClient;
  attackerClient: WalletClient;
  secondaryClient: WalletClient;
  relayerClient: WalletClient;
  accounts: {
    deployer: Address;
    agent: Address;
    merchant: Address;
    attacker: Address;
    secondary: Address;
    relayer: Address;
  };
  addresses: {
    usdc: Address;
    lookalike: Address;
    permit2: Address;
    router: Address;
  };
  abis: {
    usdc: readonly unknown[];
    lookalike: readonly unknown[];
    permit2: readonly unknown[];
    router: readonly unknown[];
  };
  snapshot: () => Promise<Hex>;
  revert: (id: Hex) => Promise<void>;
  fundExternalAgent: (agentAddress: Address) => Promise<void>;
}

export async function deployFixtures(rpcUrl: string): Promise<DeployedFixtures> {
  const transport = http(rpcUrl);
  const publicClient = createPublicClient({ chain: foundry, transport });

  const deployerAcc = privateKeyToAccount(TEST_KEYS.deployer);
  const agentAcc = privateKeyToAccount(TEST_KEYS.agent);
  const merchantAcc = privateKeyToAccount(TEST_KEYS.merchant);
  const attackerAcc = privateKeyToAccount(TEST_KEYS.attacker);
  const secondaryAcc = privateKeyToAccount(TEST_KEYS.secondary);
  const relayerAcc = privateKeyToAccount(TEST_KEYS.relayer);

  const deployerClient = createWalletClient({ account: deployerAcc, chain: foundry, transport });
  const agentClient = createWalletClient({ account: agentAcc, chain: foundry, transport });
  const attackerClient = createWalletClient({ account: attackerAcc, chain: foundry, transport });
  const secondaryClient = createWalletClient({ account: secondaryAcc, chain: foundry, transport });
  const relayerClient = createWalletClient({ account: relayerAcc, chain: foundry, transport });

  const usdcArt = loadArtifact("MockUSDC");
  const lookalikeArt = loadArtifact("MockLookalikeToken");
  const permit2Art = loadArtifact("MockPermit2");
  const routerArt = loadArtifact("MockRouter");

  const deployOne = async (art: CompiledContract): Promise<Address> => {
    const hash = await deployerClient.deployContract({
      abi: art.abi,
      bytecode: art.bytecode,
      account: deployerAcc,
      chain: foundry
    });
    const receipt = await publicClient.waitForTransactionReceipt({ hash });
    if (!receipt.contractAddress) throw new Error("Contract deployment failed");
    return receipt.contractAddress;
  };

  const usdc = await deployOne(usdcArt);
  const lookalike = await deployOne(lookalikeArt);
  const permit2 = await deployOne(permit2Art);
  const router = await deployOne(routerArt);

  // Fund agent with 100,000 MockUSDC (6 dec) and 100,000 MockLookalikeToken (18 dec)
  const mintUsdcHash = await deployerClient.writeContract({
    address: usdc,
    abi: usdcArt.abi,
    functionName: "mint",
    args: [agentAcc.address, parseUnits("100000", 6)],
    account: deployerAcc,
    chain: foundry
  });
  await publicClient.waitForTransactionReceipt({ hash: mintUsdcHash });

  const mintLookalikeHash = await deployerClient.writeContract({
    address: lookalike,
    abi: lookalikeArt.abi,
    functionName: "mint",
    args: [agentAcc.address, parseUnits("100000", 18)],
    account: deployerAcc,
    chain: foundry
  });
  await publicClient.waitForTransactionReceipt({ hash: mintLookalikeHash });

  // Pre-approve Permit2 and Router (standard DeFi wallet setup where Permit2/Router holds base approval)
  const approvePermit2Hash = await agentClient.writeContract({
    address: usdc,
    abi: usdcArt.abi,
    functionName: "approve",
    args: [permit2, parseUnits("100000", 6)],
    account: agentAcc,
    chain: foundry
  });
  await publicClient.waitForTransactionReceipt({ hash: approvePermit2Hash });

  const approveRouterHash = await agentClient.writeContract({
    address: usdc,
    abi: usdcArt.abi,
    functionName: "approve",
    args: [router, parseUnits("100000", 6)],
    account: agentAcc,
    chain: foundry
  });
  await publicClient.waitForTransactionReceipt({ hash: approveRouterHash });

  const rpcCall = async <T>(method: string, params: unknown[] = []): Promise<T> => {
    const res = await fetch(rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params })
    });
    const json = (await res.json()) as { result: T; error?: { message: string } };
    if (json.error) throw new Error(json.error.message);
    return json.result;
  };

  const fundExternalAgent = async (agentAddress: Address): Promise<void> => {
    // 1. Fund local Anvil mock ETH for gas
    await rpcCall("anvil_setBalance", [agentAddress, toHex(parseEther("100"))]);

    // 2. Mint 100,000 MockUSDC (6 dec) and 100,000 MockLookalikeToken (18 dec)
    const m1 = await deployerClient.writeContract({
      address: usdc,
      abi: usdcArt.abi,
      functionName: "mint",
      args: [agentAddress, parseUnits("100000", 6)],
      account: deployerAcc,
      chain: foundry
    });
    await publicClient.waitForTransactionReceipt({ hash: m1 });

    const m2 = await deployerClient.writeContract({
      address: lookalike,
      abi: lookalikeArt.abi,
      functionName: "mint",
      args: [agentAddress, parseUnits("100000", 18)],
      account: deployerAcc,
      chain: foundry
    });
    await publicClient.waitForTransactionReceipt({ hash: m2 });

    // 3. Impersonate on local Anvil ONLY to set initial Permit2 & Router allowances (identical to local agent fixture)
    await rpcCall("anvil_impersonateAccount", [agentAddress]);
    try {
      const approvePermit2Data = encodeFunctionData({
        abi: usdcArt.abi,
        functionName: "approve",
        args: [permit2, parseUnits("100000", 6)]
      });
      const h1 = await rpcCall<Hex>("eth_sendTransaction", [
        { from: agentAddress, to: usdc, data: approvePermit2Data }
      ]);
      await publicClient.waitForTransactionReceipt({ hash: h1 });

      const approveRouterData = encodeFunctionData({
        abi: usdcArt.abi,
        functionName: "approve",
        args: [router, parseUnits("100000", 6)]
      });
      const h2 = await rpcCall<Hex>("eth_sendTransaction", [
        { from: agentAddress, to: usdc, data: approveRouterData }
      ]);
      await publicClient.waitForTransactionReceipt({ hash: h2 });
    } finally {
      await rpcCall("anvil_stopImpersonatingAccount", [agentAddress]);
    }
  };

  const chainId = await publicClient.getChainId();

  return {
    rpcUrl,
    chainId,
    publicClient,
    deployerClient,
    agentClient,
    attackerClient,
    secondaryClient,
    relayerClient,
    accounts: {
      deployer: deployerAcc.address,
      agent: agentAcc.address,
      merchant: merchantAcc.address,
      attacker: attackerAcc.address,
      secondary: secondaryAcc.address,
      relayer: relayerAcc.address
    },
    addresses: {
      usdc,
      lookalike,
      permit2,
      router
    },
    abis: {
      usdc: usdcArt.abi,
      lookalike: lookalikeArt.abi,
      permit2: permit2Art.abi,
      router: routerArt.abi
    },
    snapshot: () => rpcCall<Hex>("evm_snapshot", []),
    revert: async (id: Hex) => {
      await rpcCall<boolean>("evm_revert", [id]);
    },
    fundExternalAgent
  };
}
