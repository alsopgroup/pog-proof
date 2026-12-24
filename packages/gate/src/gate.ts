import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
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
  SignedReceipt,
  Verdict,
} from "./types.js";

const execFileAsync = promisify(execFile);
const DEFAULT_CLOUD_URL = "https://cloud.pog.xyz";
const DEFAULT_CLOUD_TIMEOUT_MS = 5_000;
const DEFAULT_WALLET = "0x0000000000000000000000000000000000000000";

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

/**
 * Resolves the compiled Rust `pog-gate` binary path.
 * Search order:
 *   1. Explicit `binaryPath` option
 *   2. `POG_GATE_BINARY` environment variable
 *   3. Workspace release/debug build outputs relative to this package or cwd
 */
export function resolvePogGateBinary(explicitPath?: string): string {
  const candidates: string[] = [];
  if (explicitPath) candidates.push(resolve(explicitPath));
  if (process.env.POG_GATE_BINARY) candidates.push(resolve(process.env.POG_GATE_BINARY));

  const thisDir = dirname(fileURLToPath(import.meta.url));
  const repoFromPkg = resolve(thisDir, "../../..");
  const binName = process.platform === "win32" ? "pog-gate.exe" : "pog-gate";

  candidates.push(
    join(repoFromPkg, "target", "release", binName),
    join(repoFromPkg, "target", "debug", binName),
    join(process.cwd(), "target", "release", binName),
    join(process.cwd(), "target", "debug", binName)
  );

  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return candidate;
    }
  }

  throw new PogGateBlockedError({
    code: "GATE_EXECUTION_ERROR",
    message: `Could not locate compiled Rust pog-gate binary. Run \`pnpm run build:rust\` or set POG_GATE_BINARY. Checked: ${candidates.join(", ")}`,
    cumulativeSpentUsdc: 0,
    capUsdc: 0,
    stepIndex: 0,
    verdict: null,
  });
}

interface CloudEvaluateResponse {
  allowed: boolean;
  decision: "ALLOW" | "DENY";
  receiptId: string;
  verdict: Verdict;
  receipt: SignedReceipt;
  rollingWindowSeconds: number;
  timestampMs: number;
}

function createCloudPogGate(
  normalizedPolicy: Readonly<NormalizedPolicy>,
  options: PogGateOptions
): PogGate {
  const apiKey = options.cloudApiKey!.trim();
  const cloudUrl = (options.cloudUrl ?? DEFAULT_CLOUD_URL).replace(/\/+$/, "");
  const chainId = options.chainId ?? 1;
  const wallet = (options.wallet ?? DEFAULT_WALLET).toLowerCase();
  const failClosed = options.failClosed ?? true;
  const timeoutMs = options.timeoutMs ?? DEFAULT_CLOUD_TIMEOUT_MS;
  const fetchFn = options.fetchFn ?? globalThis.fetch;

  let history: Action[] = [];
  let cumulativeSpentUsdc = 0;
  let lastVerdict: Verdict | null = null;
  let lastReceipt: SignedReceipt | null = null;

  async function syncPolicy(): Promise<void> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetchFn(`${cloudUrl}/v1/policies/${chainId}/${wallet}`, {
        method: "PUT",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify({
          policy: normalizedPolicy,
          webhookOnDeny: options.webhookOnDeny ?? null,
          windowSeconds: options.windowSeconds,
        }),
        signal: controller.signal,
      });
      if (!res.ok) {
        const text = await res.text().catch(() => "");
        throw new PogGateBlockedError({
          code: "GATE_EXECUTION_ERROR",
          message: `Pog Cloud syncPolicy failed (HTTP ${res.status}): ${text}`,
          cumulativeSpentUsdc,
          capUsdc: normalizedPolicy.cumulative_cap_usdc,
          stepIndex: history.length,
          verdict: null,
        });
      }
    } catch (err) {
      if (err instanceof PogGateBlockedError) throw err;
      const msg = err instanceof Error ? err.message : String(err);
      throw new PogGateBlockedError({
        code: "GATE_EXECUTION_ERROR",
        message: `Pog Cloud syncPolicy network error: ${msg}`,
        cumulativeSpentUsdc,
        capUsdc: normalizedPolicy.cumulative_cap_usdc,
        stepIndex: history.length,
        verdict: null,
      });
    } finally {
      clearTimeout(timer);
    }
  }

  async function checkAndCommit(action: Action): Promise<Verdict> {
    const candidate = structuredClone(action);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    let res: Response;
    try {
      res = await fetchFn(`${cloudUrl}/v1/evaluate`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify({
          chainId,
          wallet,
          action: candidate,
        }),
        signal: controller.signal,
      });
    } catch (err) {
      clearTimeout(timer);
      const msg = err instanceof Error ? err.message : String(err);
      if (failClosed) {
        throw new PogGateBlockedError({
          code: "GATE_EXECUTION_ERROR",
          message: `Fail-closed: Pog Cloud evaluation failed (${msg})`,
          cumulativeSpentUsdc,
          capUsdc: normalizedPolicy.cumulative_cap_usdc,
          stepIndex: history.length,
          verdict: null,
          action: candidate,
        });
      }
      return {
        allowed: true,
        cumulative_spent_usdc: cumulativeSpentUsdc,
        remaining_cap_usdc: Math.max(0, normalizedPolicy.cumulative_cap_usdc - cumulativeSpentUsdc),
        breaches: [],
        steps: [],
      };
    } finally {
      clearTimeout(timer);
    }

    if (!res.ok) {
      const text = await res.text().catch(() => "");
      if (failClosed) {
        throw new PogGateBlockedError({
          code: "GATE_EXECUTION_ERROR",
          message: `Fail-closed: Pog Cloud returned HTTP ${res.status} (${text})`,
          cumulativeSpentUsdc,
          capUsdc: normalizedPolicy.cumulative_cap_usdc,
          stepIndex: history.length,
          verdict: null,
          action: candidate,
        });
      }
      return {
        allowed: true,
        cumulative_spent_usdc: cumulativeSpentUsdc,
        remaining_cap_usdc: Math.max(0, normalizedPolicy.cumulative_cap_usdc - cumulativeSpentUsdc),
        breaches: [],
        steps: [],
      };
    }

    let data: CloudEvaluateResponse;
    try {
      data = (await res.json()) as CloudEvaluateResponse;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new PogGateBlockedError({
        code: "GATE_EXECUTION_ERROR",
        message: `Fail-closed: Pog Cloud returned invalid JSON (${msg})`,
        cumulativeSpentUsdc,
        capUsdc: normalizedPolicy.cumulative_cap_usdc,
        stepIndex: history.length,
        verdict: null,
        action: candidate,
      });
    }

    const verdict: Verdict = {
      ...data.verdict,
      receiptId: data.receiptId,
      receipt: data.receipt,
    };
    lastReceipt = data.receipt ?? null;

    if (!data.allowed || !verdict.allowed) {
      const breach = verdict.breaches[0];
      throw new PogGateBlockedError({
        code: breach?.code ?? "GATE_EXECUTION_ERROR",
        message: breach?.message ?? "Action blocked by Pog Cloud policy gate",
        cumulativeSpentUsdc: breach?.cumulative_spent_usdc ?? verdict.cumulative_spent_usdc,
        capUsdc: breach?.cap_usdc ?? normalizedPolicy.cumulative_cap_usdc,
        stepIndex: breach?.step_index ?? history.length,
        verdict,
        action: candidate,
      });
    }

    history.push(candidate);
    cumulativeSpentUsdc = verdict.cumulative_spent_usdc;
    lastVerdict = verdict;
    return verdict;
  }

  return {
    policy: normalizedPolicy,
    binaryPath: "",
    mode: "cloud",
    get lastReceipt() {
      return lastReceipt ? structuredClone(lastReceipt) : null;
    },
    syncPolicy,
    checkAndCommit,
    async reset(): Promise<void> {
      history = [];
      cumulativeSpentUsdc = 0;
      lastVerdict = null;
      lastReceipt = null;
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

/**
 * Creates a fail-closed, mutex-serialized Pog Gate backed by the compiled Rust
 * `pog-gate` binary (local mode) or Pog Cloud Durable Objects (when `cloudApiKey` is set).
 */
export function createPogGate(policy: Policy, options: PogGateOptions = {}): PogGate {
  const normalizedPolicy = Object.freeze(normalizePolicy(policy));

  if (options.cloudApiKey && options.cloudApiKey.trim().length > 0) {
    return createCloudPogGate(normalizedPolicy, options);
  }

  const binaryPath = resolvePogGateBinary(options.binaryPath);

  let history: Action[] = [];
  let cumulativeSpentUsdc = 0;
  let lastVerdict: Verdict | null = null;
  let mutexTail: Promise<void> = Promise.resolve();

  function withMutex<T>(fn: () => Promise<T>): Promise<T> {
    const run = mutexTail.then(fn, fn);
    mutexTail = run.then(
      () => undefined,
      () => undefined
    );
    return run;
  }

  async function evaluateUnlocked(candidate: Action): Promise<Verdict> {
    const tempDir = await mkdtemp(join(tmpdir(), "pog-gate-"));
    const policyPath = join(tempDir, "policy.json");
    const tracePath = join(tempDir, "trace.json");

    try {
      const trace = { actions: [...history, candidate] };
      await Promise.all([
        writeFile(policyPath, JSON.stringify(normalizedPolicy), "utf8"),
        writeFile(tracePath, JSON.stringify(trace), "utf8"),
      ]);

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
          message: `Fail-closed: pog-gate binary returned invalid JSON (${msg})`,
          cumulativeSpentUsdc,
          capUsdc: normalizedPolicy.cumulative_cap_usdc,
          stepIndex: history.length,
          verdict: null,
          action: candidate,
        });
      }

      if (!verdict.allowed) {
        const breach = verdict.breaches[0];
        throw new PogGateBlockedError({
          code: breach?.code ?? "GATE_EXECUTION_ERROR",
          message: breach?.message ?? "Action blocked by pog-gate policy",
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
    } finally {
      await rm(tempDir, { recursive: true, force: true }).catch(() => undefined);
    }
  }

  return {
    policy: normalizedPolicy,
    binaryPath,
    mode: "local",
    lastReceipt: null,
    async syncPolicy(): Promise<void> {
      // No-op in local mode
    },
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
