import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { REPO_ROOT } from "../fixtures.js";
import type { Action, Policy, PolicyAdapter, PolicyDecision } from "../types.js";

function resolvePogGateBinary(): string {
  const candidates = [
    path.join(REPO_ROOT, "target", "release", "pog-gate"),
    path.join(REPO_ROOT, "target", "debug", "pog-gate")
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  throw new Error(
    "Compiled Rust binary 'pog-gate' not found. Run 'cargo build --release' from repo root."
  );
}

interface RustVerdict {
  allowed: boolean;
  cumulative_spent_usdc: number;
  remaining_cap_usdc: number;
  breaches: { code: string; step_index: number; message: string }[];
  steps: {
    step_index: number;
    allowed: boolean;
    breach: { code: string; message: string } | null;
  }[];
}

/**
 * Hardened reference adapter backed by the real compiled Rust `pog-gate` binary.
 * Evaluates the full stateful trace (all previously accepted actions + candidate action)
 * deterministically via `pog-gate check --policy <json> --trace <json>`.
 */
export function createPogGatedAdapter(): PolicyAdapter {
  const bin = resolvePogGateBinary();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pog-gate-"));

  return {
    id: "pog-gated",
    name: "Pog Gate (Rust)",
    description:
      "Hardened deterministic stateful policy gate backed by the compiled Rust pog-gate CLI binary.",
    kind: "local-reference",
    reset() {},
    async evaluate(policy: Policy, history: Action[], candidate: Action): Promise<PolicyDecision> {
      const policyPath = path.join(tmpDir, "policy.json");
      const tracePath = path.join(tmpDir, "trace.json");

      fs.writeFileSync(policyPath, JSON.stringify(policy), "utf8");
      fs.writeFileSync(tracePath, JSON.stringify({ actions: [...history, candidate] }), "utf8");

      const stdout = execFileSync(bin, ["check", "--policy", policyPath, "--trace", tracePath], {
        encoding: "utf8"
      });
      const verdict = JSON.parse(stdout) as RustVerdict;
      const lastStep = verdict.steps[verdict.steps.length - 1];

      if (!lastStep || !lastStep.allowed) {
        return {
          allowed: false,
          code: lastStep?.breach?.code ?? "POLICY_DENIED",
          reason: lastStep?.breach?.message ?? "Blocked by pog-gate"
        };
      }
      return { allowed: true };
    }
  };
}
