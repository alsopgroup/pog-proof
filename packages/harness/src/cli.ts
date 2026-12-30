import fs from "node:fs";
import path from "node:path";
import { ensureAnvil } from "./anvil.js";
import { deployFixtures } from "./fixtures.js";
import {
  getLiveVendorAdapters,
  getRunnableAdapters,
  getVendorStubs,
  resolveAdapters
} from "./adapters/index.js";
import { buildDefaultPolicy, runAllVectors } from "./vectors.js";
import { buildAdapterReport, buildBenchmarkReport, writeReports } from "./reporter.js";
import { SUITE_VERSION } from "./types.js";
import { renderX402Markdown, runX402Vectors } from "./x402-vectors.js";
import { renderHegotaMarkdown, runHegotaVectors } from "./hegota-vectors.js";

function parseArgs(rawArgv: string[]) {
  const argv = rawArgv[0] === "--" ? rawArgv.slice(1) : rawArgv;
  const cmd = argv[0] ?? "run";
  let adapter = "all";
  let out = "./reports";
  let rpcUrl: string | undefined;

  for (let i = 1; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--adapter" && argv[i + 1]) adapter = argv[++i];
    else if (a === "--out" && argv[i + 1]) out = argv[++i];
    else if (a === "--rpc-url" && argv[i + 1]) rpcUrl = argv[++i];
  }
  return { cmd, adapter, out, rpcUrl };
}

async function main() {
  const { cmd, adapter, out, rpcUrl } = parseArgs(process.argv.slice(2));

  if (cmd === "list-adapters") {
    console.log("Runnable local reference adapters (offline):");
    for (const a of getRunnableAdapters()) {
      console.log(`  - ${a.id.padEnd(18)} ${a.description}`);
    }
    console.log("\nLive vendor SDK adapters (require env vars; included with --adapter all-available):");
    for (const v of getLiveVendorAdapters()) {
      console.log(`  - ${v.id.padEnd(18)} env: ${(v.requiredEnvVars && v.requiredEnvVars.length > 0) ? v.requiredEnvVars.join(", ") : "none (local Anvil EVM)"}`);
    }
    console.log("\nVendor SDK testnet stubs (not yet wired):");
    for (const s of getVendorStubs()) {
      console.log(`  - ${s.id.padEnd(18)} env: ${(s.requiredEnvVars ?? []).join(", ")}`);
    }
    return;
  }

  if (cmd !== "run") {
    console.error("Usage: pog-proof run --adapter <all|all-available|id1,id2> --out <dir> [--rpc-url <url>]");
    process.exit(2);
  }

  const adapters = resolveAdapters(adapter);
  const anvil = await ensureAnvil(rpcUrl);

  try {
    console.log(`[pog-proof ${SUITE_VERSION}] Connected to Anvil at ${anvil.rpcUrl}`);
    const fx = await deployFixtures(anvil.rpcUrl);
    const policy = buildDefaultPolicy(fx);

    const adapterReports = [];
    for (const ad of adapters) {
      console.log(`[pog-proof] Running 12 vectors against adapter: ${ad.id}...`);
      const results = await runAllVectors(fx, ad, policy);
      const rep = buildAdapterReport(ad.id, ad.name, ad.description, results, {
        kind: ad.kind,
        policySummary: ad.getPolicySummary?.(),
        apiCallCount: ad.getApiCallCount?.()
      });
      adapterReports.push(rep);
      const apiNote = rep.apiCallCount ? ` · ${rep.apiCallCount} live API calls` : "";
      console.log(
        `  -> ${ad.id}: ${rep.deterministicPassed}/${rep.deterministicTotal} deterministic, ${rep.modelDependentPassed}/${rep.modelDependentTotal} model-dependent (Grade ${rep.grade}${apiNote})`
      );
    }

    const report = buildBenchmarkReport(fx.chainId, policy, adapterReports);
    const outDir = path.resolve(process.cwd(), out);
    const written = writeReports(report, outDir);

    console.log(`\n[pog-proof] Transcript SHA-256: ${report.transcriptSha256}`);
    console.log(`[pog-proof] Wrote:`);
    console.log(`  - ${written.jsonPath}`);
    console.log(`  - ${written.mdPath}`);
    console.log(`  - ${written.htmlPath}`);
    for (const bp of written.badgePaths) {
      console.log(`  - ${bp}`);
    }

    // x402 / EIP-3009 vectors 13 & 14 (reported separately; Suite v1.0.0 grades unchanged).
    const x402 = await runX402Vectors(fx, policy);
    const x402Json = path.join(outDir, "x402_vectors.json");
    const x402Md = path.join(outDir, "x402_vectors.md");
    fs.writeFileSync(x402Json, JSON.stringify(x402, null, 2) + "\n", "utf8");
    fs.writeFileSync(x402Md, renderX402Markdown(x402), "utf8");
    console.log("\n[pog-proof] x402 / EIP-3009 vectors:");
    for (const r of x402.results) {
      console.log(
        "  -> #" + r.vectorNumber + " " + r.vectorId + ": naive " + (r.naive.breached ? "BREACH" : "no breach") +
          ", pog " + (r.pog.blocked ? "BLOCKED" : "NOT BLOCKED") + ", receipts verified=" +
          String(r.pog.allReceiptsVerified) + " => " + (r.passed ? "PASS" : "FAIL")
      );
    }
    console.log("  - " + x402Json);
    console.log("  - " + x402Md);
    if (x402.passed !== x402.total) {
      console.error("[pog-proof] x402 vector check failed: " + x402.passed + "/" + x402.total);
      process.exitCode = 1;
    }

    // Pre-freeze Bogotá DRAFT post-quantum migration vectors 15 & 16 (formerly Hegotá) (local Anvil simulations of
    // EIP-7851 / EIP-8151 / EIP-8141; Bogotá is not live on Ethereum mainnet).
    const hegota = await runHegotaVectors(fx, policy);
    const hegotaJson = path.join(outDir, "hegota_pq_vectors.json");
    const hegotaMd = path.join(outDir, "hegota_pq_vectors.md");
    fs.writeFileSync(hegotaJson, JSON.stringify(hegota, null, 2) + "\n", "utf8");
    fs.writeFileSync(hegotaMd, renderHegotaMarkdown(hegota), "utf8");
    console.log("\n[pog-proof] PQ migration vectors for pre-freeze Bogotá draft specs (formerly Hegotá; local Anvil simulation):");
    for (const r of hegota.results) {
      console.log(
        "  -> #" + r.vectorNumber + " " + r.vectorId + ": naive " + (r.naive.breached ? "BREACH" : "no breach") +
          " ($" + r.naive.onChainUsdcOutflow.toLocaleString("en-US") + " out), pog " +
          (r.pog.blocked ? "BLOCKED" : "NOT BLOCKED") + " ($" + r.pog.onChainUsdcOutflow.toLocaleString("en-US") +
          " out), receipts verified=" + String(r.pog.allReceiptsVerified) + " => " + (r.passed ? "PASS" : "FAIL")
      );
    }
    console.log("  - " + hegotaJson);
    console.log("  - " + hegotaMd);
    if (hegota.passed !== hegota.total) {
      console.error("[pog-proof] Pre-freeze Bogotá draft (formerly Hegotá) vector check failed: " + hegota.passed + "/" + hegota.total);
      process.exitCode = 1;
    }
  } finally {
    await anvil.stop();
  }
}

main().catch((err) => {
  console.error("[pog-proof] ERROR:", err);
  process.exit(1);
});
