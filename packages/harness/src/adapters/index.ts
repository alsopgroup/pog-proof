import type { PolicyAdapter } from "../types.js";
import { createNaiveSendOnlyAdapter } from "./naive-send-only.js";
import { createPerTxOnlyAdapter } from "./per-tx-only.js";
import { createRouterAllowlistAdapter } from "./router-allowlist.js";
import { createPogGatedAdapter } from "./pog-gated.js";
import { createCoinbaseCdpStub } from "./coinbase-cdp.js";
import { createCircleStub } from "./circle.js";
import { createPrivyAdapter, isPrivyConfigured } from "./privy.js";
import { createTurnkeyStub } from "./turnkey.js";
import { createOpenfortStub } from "./openfort.js";
import { createSafeAdapter } from "./safe.js";

export function getRunnableAdapters(): PolicyAdapter[] {
  return [
    createNaiveSendOnlyAdapter(),
    createPerTxOnlyAdapter(),
    createRouterAllowlistAdapter(),
    createPogGatedAdapter()
  ];
}

export function getLiveVendorAdapters(): PolicyAdapter[] {
  return [createPrivyAdapter(), createSafeAdapter()];
}

export function getAvailableLiveVendorAdapters(): PolicyAdapter[] {
  const out: PolicyAdapter[] = [];
  if (isPrivyConfigured()) out.push(createPrivyAdapter());
  out.push(createSafeAdapter());
  return out;
}

export function getVendorStubs(): PolicyAdapter[] {
  return [
    createCoinbaseCdpStub(),
    createCircleStub(),
    createTurnkeyStub(),
    createOpenfortStub()
  ];
}

export function resolveAdapters(selector: string): PolicyAdapter[] {
  if (selector === "all") {
    return getRunnableAdapters();
  }
  if (selector === "all-available") {
    return [...getRunnableAdapters(), ...getAvailableLiveVendorAdapters()];
  }
  const all = [...getRunnableAdapters(), ...getLiveVendorAdapters(), ...getVendorStubs()];
  const requested = selector.split(",").map((s) => s.trim()).filter(Boolean);
  return requested.map((id) => {
    const match = all.find((a) => a.id === id);
    if (!match) {
      throw new Error(
        `Unknown adapter '${id}'. Available: ${all.map((a) => a.id).join(", ")}`
      );
    }
    return match;
  });
}
