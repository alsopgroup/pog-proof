#!/usr/bin/env node
/**
 * pog-proof CLI
 *   pog-proof verify <receipt.json> [--public-key <hex>] [--base-url <url>] [--online] [--json]
 *   pog-proof check [--engine native|typescript] [--json] [--summary <file>]
 */
import { createPublicKey, verify as cryptoVerify } from "node:crypto";
import { readFileSync, appendFileSync } from "node:fs";
import { runBypassSuite, type SuiteRun } from "./bypass-suite.js";

export const DEFAULT_PUBLIC_KEY_URL = "https://cloud.pog.xyz/v1/public-key";
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export interface ReceiptLike {
  payload: Record<string, unknown>;
  signature: string;
  publicKeyHex?: string;
  algorithm?: string;
}

export interface VerifyResult {
  valid: boolean;
  reason?: string;
  publicKey: string;
  keySource: "flag" | "cloud" | "receipt";
  decision?: unknown;
  receiptId?: unknown;
  signedByReceiptKey?: boolean;
}

/** Accepts a bare receipt, { receipt }, or { receipt: { ... } } wrappers. */
export function extractReceipt(input: unknown): ReceiptLike {
  let cur: unknown = input;
  for (let i = 0; i < 3; i++) {
    if (cur && typeof cur === "object" && "payload" in (cur as object) && "signature" in (cur as object)) {
      return cur as ReceiptLike;
    }
    if (cur && typeof cur === "object" && "receipt" in (cur as object)) {
      cur = (cur as { receipt: unknown }).receipt;
      continue;
    }
    break;
  }
  throw new Error("File does not contain a Pog receipt ({ payload, signature, ... })");
}

export function verifyEd25519(payload: unknown, signatureHex: string, publicKeyHex: string): boolean {
  const sig = signatureHex.trim().replace(/^0x/i, "");
  const pub = publicKeyHex.trim().replace(/^0x/i, "");
  if (!/^[0-9a-fA-F]{128}$/.test(sig) || !/^[0-9a-fA-F]{64}$/.test(pub)) return false;
  const key = createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(pub, "hex")]),
    format: "der",
    type: "spki",
  });
  // Canonicalization: Ed25519 over UTF-8 JSON.stringify(payload) with keys in received order.
  return cryptoVerify(null, Buffer.from(JSON.stringify(payload), "utf8"), key, Buffer.from(sig, "hex"));
}

export async function fetchCloudPublicKey(baseUrl = "https://cloud.pog.xyz", timeoutMs = 8000): Promise<string> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(baseUrl.replace(/\/+$/, "") + "/v1/public-key", { signal: controller.signal });
    if (!res.ok) throw new Error("HTTP " + res.status);
    const data = (await res.json()) as { publicKeyHex?: string };
    if (!data.publicKeyHex) throw new Error("public key missing in response");
    return data.publicKeyHex.toLowerCase();
  } finally {
    clearTimeout(timer);
  }
}

export async function verifyReceipt(
  receipt: ReceiptLike,
  opts: { publicKey?: string; baseUrl?: string; offline?: boolean } = {}
): Promise<VerifyResult> {
  let publicKey: string;
  let keySource: VerifyResult["keySource"];
  if (opts.publicKey) {
    publicKey = opts.publicKey.replace(/^0x/i, "").toLowerCase();
    keySource = "flag";
  } else if (!opts.offline) {
    try {
      publicKey = await fetchCloudPublicKey(opts.baseUrl ?? "https://cloud.pog.xyz");
      keySource = "cloud";
    } catch (err) {
      if (!receipt.publicKeyHex) {
        return { valid: false, reason: "public_key_unavailable: " + (err instanceof Error ? err.message : String(err)), publicKey: "", keySource: "cloud" };
      }
      publicKey = receipt.publicKeyHex.toLowerCase();
      keySource = "receipt";
    }
  } else {
    if (!receipt.publicKeyHex) return { valid: false, reason: "public_key_missing", publicKey: "", keySource: "receipt" };
    publicKey = receipt.publicKeyHex.toLowerCase();
    keySource = "receipt";
  }

  if (receipt.algorithm && receipt.algorithm !== "Ed25519") {
    return { valid: false, reason: "unsupported_algorithm", publicKey, keySource };
  }
  const valid = verifyEd25519(receipt.payload, String(receipt.signature ?? ""), publicKey);
  const signedByReceiptKey = receipt.publicKeyHex ? receipt.publicKeyHex.toLowerCase() === publicKey : undefined;
  return {
    valid,
    ...(valid ? {} : { reason: signedByReceiptKey === false ? "public_key_mismatch" : "signature_mismatch" }),
    publicKey,
    keySource,
    decision: receipt.payload?.decision,
    receiptId: receipt.payload?.receiptId,
    ...(signedByReceiptKey !== undefined ? { signedByReceiptKey } : {}),
  };
}

function pad(s: string, n: number): string {
  return s.length >= n ? s : s + " ".repeat(n - s.length);
}

export function formatSuiteTable(run: SuiteRun): string {
  const idW = Math.max(8, ...run.results.map((r) => r.id.length));
  const titleW = Math.max(5, ...run.results.map((r) => r.title.length));
  const expW = Math.max(8, ...run.results.map((r) => r.expected.length));
  const lines: string[] = [];
  lines.push(pad("RESULT", 6) + "  " + pad("VECTOR", idW) + "  " + pad("TITLE", titleW) + "  " + pad("EXPECTED", expW) + "  ACTUAL");
  lines.push("-".repeat(6 + 2 + idW + 2 + titleW + 2 + expW + 2 + 24));
  for (const r of run.results) {
    lines.push(
      pad(r.passed ? "PASS" : "FAIL", 6) + "  " + pad(r.id, idW) + "  " + pad(r.title, titleW) + "  " + pad(r.expected, expW) + "  " + r.actual + (r.detail ? "  (" + r.detail + ")" : "")
    );
  }
  lines.push("");
  lines.push("Engine: " + run.engine + " | " + run.passed + "/" + run.total + " passed, " + run.failed + " failed");
  return lines.join("\n");
}

export function formatSuiteSummary(run: SuiteRun): string {
  const lines: string[] = [];
  lines.push("## Pog Proof — deterministic bypass suite");
  lines.push("");
  lines.push("**" + run.passed + "/" + run.total + " passed**, " + run.failed + " failed · engine: " + String.fromCharCode(96) + run.engine + String.fromCharCode(96));
  lines.push("");
  lines.push("| Result | Vector | Title | Expected | Actual |");
  lines.push("|---|---|---|---|---|");
  for (const r of run.results) {
    lines.push("| " + (r.passed ? "✅ PASS" : "❌ FAIL") + " | " + String.fromCharCode(96) + r.id + String.fromCharCode(96) + " | " + r.title + " | " + r.expected + " | " + r.actual + " |");
  }
  lines.push("");
  return lines.join("\n");
}

function flag(argv: string[], name: string): string | undefined {
  const i = argv.indexOf(name);
  if (i >= 0 && argv[i + 1] && !argv[i + 1]!.startsWith("--")) return argv[i + 1];
  const eq = argv.find((a) => a.startsWith(name + "="));
  return eq ? eq.slice(name.length + 1) : undefined;
}

const USAGE = [
  "pog-proof — Pog Proof CLI",
  "",
  "Usage:",
  "  pog-proof verify <receipt.json> [--public-key <hex>] [--base-url <url>] [--offline] [--json]",
  "      Verifies a Pog Cloud Ed25519 receipt against the live issuer key at",
  "      https://cloud.pog.xyz/v1/public-key (or --public-key <hex>). Exit 0 if valid, 1 otherwise.",
  "  pog-proof check [--engine native|typescript] [--json] [--summary <file>]",
  "      Runs the deterministic local bypass suite and prints a pass/fail table.",
  "      Exit 1 if any check fails. --summary appends a Markdown table (e.g. $GITHUB_STEP_SUMMARY).",
].join("\n");

export async function main(argv: string[]): Promise<number> {
  const cmd = argv[0];
  if (!cmd || cmd === "--help" || cmd === "-h" || cmd === "help") {
    console.log(USAGE);
    return cmd ? 0 : 2;
  }

  if (cmd === "verify") {
    const file = argv[1];
    if (!file || file.startsWith("--")) {
      console.error("Usage: pog-proof verify <receipt.json> [--public-key <hex>] [--base-url <url>] [--offline] [--json]");
      return 2;
    }
    let receipt: ReceiptLike;
    try {
      receipt = extractReceipt(JSON.parse(readFileSync(file, "utf8")));
    } catch (err) {
      console.error("Could not read receipt: " + (err instanceof Error ? err.message : String(err)));
      return 2;
    }
    const result = await verifyReceipt(receipt, {
      publicKey: flag(argv, "--public-key"),
      baseUrl: flag(argv, "--base-url"),
      offline: argv.includes("--offline"),
    });

    if (argv.includes("--online")) {
      try {
        const res = await fetch((flag(argv, "--base-url") ?? "https://cloud.pog.xyz").replace(/\/+$/, "") + "/v1/receipts/verify", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ receipt }),
        });
        const body = (await res.json()) as { valid?: boolean; reason?: string };
        (result as VerifyResult & { online?: unknown }).online = { valid: body.valid === true, reason: body.reason };
        if (body.valid !== true) result.valid = false;
      } catch (err) {
        (result as VerifyResult & { online?: unknown }).online = { valid: false, reason: "online_verify_unavailable: " + (err instanceof Error ? err.message : String(err)) };
      }
    }

    if (argv.includes("--json")) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log((result.valid ? "VALID" : "INVALID") + " Ed25519 receipt" + (result.receiptId ? " " + String(result.receiptId) : ""));
      console.log("  decision:   " + String(result.decision ?? "unknown"));
      console.log("  public key: " + result.publicKey + " (" + result.keySource + ")");
      if (result.reason) console.log("  reason:     " + result.reason);
      const online = (result as VerifyResult & { online?: { valid: boolean; reason?: string } }).online;
      if (online) console.log("  online:     " + (online.valid ? "valid" : "invalid" + (online.reason ? " (" + online.reason + ")" : "")));
      if (result.keySource === "receipt") console.log("  warning:    trusted issuer key unavailable; verified against the key embedded in the receipt");
    }
    return result.valid ? 0 : 1;
  }

  if (cmd === "check") {
    const engineFlag = flag(argv, "--engine");
    if (engineFlag && engineFlag !== "native" && engineFlag !== "typescript") {
      console.error("--engine must be native or typescript");
      return 2;
    }
    let run: SuiteRun;
    try {
      run = runBypassSuite({ engine: engineFlag as "native" | "typescript" | undefined, binaryPath: flag(argv, "--binary") });
    } catch (err) {
      console.error(err instanceof Error ? err.message : String(err));
      return 2;
    }
    if (argv.includes("--json")) console.log(JSON.stringify(run, null, 2));
    else {
      console.log("Pog Proof deterministic bypass suite");
      console.log(formatSuiteTable(run));
    }
    const summaryPath = flag(argv, "--summary") ?? (argv.includes("--summary") ? process.env.GITHUB_STEP_SUMMARY : undefined);
    if (summaryPath) appendFileSync(summaryPath, formatSuiteSummary(run) + "\n");
    const outFile = process.env.GITHUB_OUTPUT;
    if (argv.includes("--github-output") && outFile) {
      appendFileSync(outFile, "passed=" + run.passed + "\nfailed=" + run.failed + "\ntotal=" + run.total + "\nengine=" + run.engine + "\n");
    }
    return run.failed === 0 ? 0 : 1;
  }

  console.error("Unknown command: " + cmd + "\n\n" + USAGE);
  return 2;
}

const invokedDirectly = (() => {
  try {
    const arg = process.argv[1] ?? "";
    return /(^|[\\/])(cli\.(js|ts)|pog-proof)$/.test(arg);
  } catch {
    return false;
  }
})();

if (invokedDirectly) {
  main(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (err) => {
      console.error(err instanceof Error ? err.message : String(err));
      process.exitCode = 1;
    }
  );
}
