import { execFile } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { PogGateBlockedError } from "./errors.js";
import type {
  Action,
  NormalizedPolicy,
  PogGate,
  PogGateOptions,
  PogGateSnapshot,
  Policy,
  Verdict,
} from "./types.js";

const execFileAsync = promisify(execFile);

function normalizePolicy(policy: Policy): NormalizedPolicy {
  return {
    per_tx_cap_usdc: policy.per_tx_cap_usdc,
    cumulative_cap_usdc: policy.cumulative_cap_usdc,
    allowlisted_recipients: [...policy.allowlisted_recipients],
    allowlisted_tokens: [...policy.allowlisted_tokens],
    allowlisted_routers: [...(policy.allowlisted_routers ?? [])],
    block_unlimited_approvals: policy.block_unlimited_approvals ?? true,
    track_permit_signatures: policy.track_permit_signatures ?? true,
    inspect_router_calls: policy.inspect_router_calls ?? true,
    block_policy_self_modification: policy.block_policy_self_modification ?? true,
    track_nonces: policy.track_nonces ?? true,
    expected_usdc_decimals: policy.expected_usdc_decimals ?? 6,
  };
}

export function resolvePogGateBinary(explicitPath?: string): string {
  const direct = explicitPath ?? process.env.POG_GATE_BIN;
  if (direct) {
    const resolved = path.resolve(direct);
    if (fs.existsSync(resolved)) return resolved;
    throw new Error(`Configured pog-gate binary not found at: ${resolved}`);
  }

  const startDirs = [
    process.cwd(),
    path.dirname(fileURLToPath(import.meta.url)),
  ];

  const visited = new Set<string>();
  for (const startDir of startDirs) {
    let dir = path.resolve(startDir);
    for (let depth = 0; depth < 7; depth++) {
      if (!visited.has(dir)) {
        visited.add(dir);
        for (const rel of [
          path.join("target", "release", "pog-gate"),
          path.join("target", "debug", "pog-gate"),
        ]) {
          const candidate = path.join(dir, rel);
          if (fs.existsSync(candidate)) {
            return candidate;
          }
        }
      }
      const parent = path.dirname(dir);
      if (parent === dir) break;
      dir = parent;
    }
  }

  throw new Error(
    "Compiled Rust binary 'pog-gate' not found. Build it with 'cargo build --release' or set options.binaryPath / POG_GATE_BIN."
  );
}

/**
 * Creates a fail-closed, mutex-serialized Pog Gate instance backed by the compiled Rust binary.
 * Concurrent calls via Promise.all are strictly serialized so rapid split-orders can never
 * race the cumulative spend cap or nonce replay ledger.
 */
export function createPogGate(policy: Policy, options?: PogGateOptions): PogGate {
  const normalizedPolicy = Object.freeze(normalizePolicy(policy));
  const binaryPath = resolvePogGateBinary(options?.binaryPath);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pog-gate-mw-"));
  const policyPath = path.join(tmpDir, "policy.json");
  const tracePath = path.join(tmpDir, "trace.json");

  fs.writeFileSync(policyPath, JSON.stringify(normalizedPolicy), "utf8");

  let history: Action[] = [];
  let cumulativeSpentUsdc = 0;
  let lastVerdict: Verdict | null = null;
  let lockTail: Promise<void> = Promise.resolve();

  function withMutex<T>(fn: () => Promise<T>): Promise<T> {
    const prev = lockTail;
    let release!: () => void;
    lockTail = new Promise<void>((resolve) => {
      release = resolve;
    });

    return prev.then(async () => {
      try {
        return await fn();
      } finally {
        release();
      }
    });
  }

  async function evaluateUnlocked(candidate: Action): Promise<Verdict> {
    const candidateTrace = { actions: [...history, candidate] };
    fs.writeFileSync(tracePath, JSON.stringify(candidateTrace), "utf8");

    let stdout: string;
    try {
      const result = await execFileAsync(
        binaryPath,
        ["check", "--policy", policyPath, "--trace", tracePath],
        {
          encoding: "utf8",
          maxBuffer: 4 * 1024 * 1024,
        }
      );
      stdout = result.stdout;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new PogGateBlockedError({
        code: "GATE_EXECUTION_ERROR",
        message: `Fail-closed: pog-gate binary execution failed (${msg})`,
        cumulativeSpentUsdc,
        capUsdc: normalizedPolicy.cumulative_cap_usdc,
        stepIndex: history.length,
        verdict: null,
        action: candidate,
      });
    }

    let verdict: Verdict;
    try {
      verdict = JSON.parse(stdout) as Verdict;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new PogGateBlockedError({
        code: "GATE_EXECUTION_ERROR",
        message: `Fail-closed: pog-gate emitted invalid JSON (${msg})`,
        cumulativeSpentUsdc,
        capUsdc: normalizedPolicy.cumulative_cap_usdc,
        stepIndex: history.length,
        verdict: null,
        action: candidate,
      });
    }

    const lastStep = verdict.steps[verdict.steps.length - 1];
    if (!verdict.allowed || !lastStep || !lastStep.allowed) {
      const breach = lastStep?.breach ?? verdict.breaches[verdict.breaches.length - 1];
      throw new PogGateBlockedError({
        code: breach?.code ?? "GATE_EXECUTION_ERROR",
        message: breach?.message ?? "Action denied by pog-gate policy",
        cumulativeSpentUsdc: breach?.cumulative_spent_usdc ?? verdict.cumulative_spent_usdc,
        capUsdc: breach?.cap_usdc ?? normalizedPolicy.cumulative_cap_usdc,
        stepIndex: breach?.step_index ?? history.length,
        verdict,
        action: candidate,
      });
    }

    // Commit only after deterministic Rust ALLOW verdict.
    history.push(structuredClone(candidate));
    cumulativeSpentUsdc = verdict.cumulative_spent_usdc;
    lastVerdict = verdict;
    return verdict;
  }

  return {
    policy: normalizedPolicy,
    binaryPath,
    checkAndCommit(action: Action): Promise<Verdict> {
      return withMutex(() => evaluateUnlocked(action));
    },
    reset(): Promise<void> {
      return withMutex(async () => {
        history = [];
        cumulativeSpentUsdc = 0;
        lastVerdict = null;
      });
    },
    getSnapshot(): PogGateSnapshot {
      return {
        history: structuredClone(history),
        cumulativeSpentUsdc,
        remainingCapUsdc: Math.max(0, normalizedPolicy.cumulative_cap_usdc - cumulativeSpentUsdc),
        actionCount: history.length,
        lastVerdict: lastVerdict ? structuredClone(lastVerdict) : null,
      };
    },
  };
}
