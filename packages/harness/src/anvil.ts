import { spawn, type ChildProcess } from "node:child_process";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import fs from "node:fs";

export interface AnvilInstance {
  rpcUrl: string;
  port: number;
  managed: boolean;
  stop: () => Promise<void>;
}

function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        server.close(() => reject(new Error("Could not allocate free TCP port")));
        return;
      }
      const { port } = addr;
      server.close(() => resolve(port));
    });
    server.on("error", reject);
  });
}

function resolveAnvilBinary(): string {
  const candidates = [
    path.join(os.homedir(), ".foundry", "bin", "anvil"),
    "/opt/homebrew/bin/anvil",
    "/usr/local/bin/anvil",
    "anvil"
  ];
  for (const c of candidates) {
    if (c === "anvil" || fs.existsSync(c)) return c;
  }
  return "anvil";
}

async function waitForRpc(rpcUrl: string, timeoutMs = 15000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(rpcUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] })
      });
      if (res.ok) return;
    } catch {
      // retry until ready
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for Anvil RPC at ${rpcUrl}`);
}

export async function ensureAnvil(existingRpcUrl?: string): Promise<AnvilInstance> {
  if (existingRpcUrl) {
    await waitForRpc(existingRpcUrl, 5000);
    return {
      rpcUrl: existingRpcUrl,
      port: Number(new URL(existingRpcUrl).port || 8545),
      managed: false,
      stop: async () => {}
    };
  }

  const port = await getFreePort();
  const rpcUrl = `http://127.0.0.1:${port}`;
  const anvilBin = resolveAnvilBinary();

  const child: ChildProcess = spawn(
    anvilBin,
    ["--host", "127.0.0.1", "--port", String(port), "--chain-id", "31337", "--silent"],
    { stdio: ["ignore", "pipe", "pipe"] }
  );

  let stderrBuf = "";
  child.stderr?.on("data", (chunk) => {
    stderrBuf += String(chunk);
  });

  try {
    await waitForRpc(rpcUrl, 15000);
  } catch (err) {
    child.kill("SIGTERM");
    throw new Error(`Failed to start local Anvil (${anvilBin}): ${err}. stderr: ${stderrBuf}`);
  }

  return {
    rpcUrl,
    port,
    managed: true,
    stop: async () => {
      if (!child.killed) {
        child.kill("SIGTERM");
        await new Promise((r) => setTimeout(r, 150));
      }
    }
  };
}
