import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import { runBypassSuite, verifyEd25519 } from "../src/index.js";

const execFileAsync = promisify(execFile);
const cli = resolve(import.meta.dirname, "../src/cli.ts");
const tsxLoader = import.meta.resolve("tsx");

async function runCli(args: string[], env: Record<string, string> = {}) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, ["--import", tsxLoader, cli, ...args], {
      env: { ...process.env, ...env },
    });
    return { code: 0, stdout, stderr };
  } catch (err) {
    const e = err as { code?: number; stdout?: string; stderr?: string };
    return { code: typeof e.code === "number" ? e.code : 1, stdout: e.stdout ?? "", stderr: e.stderr ?? "" };
  }
}

describe("pog-proof CLI", () => {
  it("check prints a pass/fail table and exits 0 when every bypass check passes", async () => {
    const res = await runCli(["check"]);
    assert.equal(res.code, 0, res.stdout + res.stderr);
    assert.match(res.stdout, /RESULT\s+VECTOR/);
    assert.match(res.stdout, /split-order-cumulative-cap/);
    assert.match(res.stdout, /permit2-nonce-replay/);
    assert.match(res.stdout, /0 failed/);
    assert.doesNotMatch(res.stdout, /^FAIL/m);
  });

  it("check writes a GitHub step summary with pass/fail counts", async () => {
    const dir = mkdtempSync(join(tmpdir(), "pog-cli-"));
    const summary = join(dir, "summary.md");
    writeFileSync(summary, "");
    const res = await runCli(["check", "--summary", summary]);
    assert.equal(res.code, 0);
    const md = readFileSync(summary, "utf8");
    assert.match(md, /## Pog Proof/);
    assert.match(md, /\d+\/\d+ passed/);
  });

  it("TypeScript fallback engine agrees with the native Rust engine on every vector", (t) => {
    const ts = runBypassSuite({ engine: "typescript" });
    assert.equal(ts.failed, 0, JSON.stringify(ts.results.filter((r) => !r.passed)));
    let native;
    try {
      native = runBypassSuite({ engine: "native" });
    } catch {
      t.diagnostic("native pog-gate binary not built; skipping parity comparison");
      return;
    }
    assert.equal(native.engine, "rust-native");
    assert.equal(native.failed, 0, JSON.stringify(native.results.filter((r) => !r.passed)));
    assert.deepEqual(
      native.results.map((r) => [r.id, r.actual]),
      ts.results.map((r) => [r.id, r.actual])
    );
  });

  it("verify accepts the live Pog Cloud sample receipt and rejects a tampered amount", async (t) => {
    let sample: { receipt: { payload: Record<string, unknown>; signature: string; publicKeyHex: string } };
    try {
      const res = await fetch("https://cloud.pog.xyz/v1/receipts/sample");
      sample = (await res.json()) as typeof sample;
    } catch {
      t.skip("cloud.pog.xyz unreachable");
      return;
    }
    const dir = mkdtempSync(join(tmpdir(), "pog-verify-"));
    const good = join(dir, "good.json");
    writeFileSync(good, JSON.stringify(sample));
    const ok = await runCli(["verify", good]);
    assert.equal(ok.code, 0, ok.stdout + ok.stderr);
    assert.match(ok.stdout, /^VALID/);

    const tampered = structuredClone(sample);
    tampered.receipt.payload.cumulativeSpentUsdc = 999999;
    const bad = join(dir, "bad.json");
    writeFileSync(bad, JSON.stringify(tampered));
    const fail = await runCli(["verify", bad, "--public-key", sample.receipt.publicKeyHex]);
    assert.equal(fail.code, 1);
    assert.match(fail.stdout, /^INVALID/);

    assert.equal(verifyEd25519(sample.receipt.payload, sample.receipt.signature, sample.receipt.publicKeyHex), true);
    assert.equal(existsSync(good), true);
  });

  it("exits 2 with usage for unknown commands", async () => {
    const res = await runCli(["nope"]);
    assert.equal(res.code, 2);
  });
});
