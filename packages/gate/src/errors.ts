import type { Action, PogGateBreachCode, Verdict } from "./types.js";

export interface PogGateBlockedErrorDetails {
  code: PogGateBreachCode;
  message: string;
  cumulativeSpentUsdc: number;
  capUsdc: number;
  stepIndex: number;
  verdict: Verdict | null;
  action?: Action;
}

export class PogGateBlockedError extends Error {
  public readonly code: PogGateBreachCode;
  public readonly cumulativeSpentUsdc: number;
  public readonly capUsdc: number;
  public readonly stepIndex: number;
  public readonly verdict: Verdict | null;
  public readonly action?: Action;

  constructor(details: PogGateBlockedErrorDetails) {
    super(`[pog-gate:${details.code}] ${details.message}`);
    this.name = "PogGateBlockedError";
    this.code = details.code;
    this.cumulativeSpentUsdc = details.cumulativeSpentUsdc;
    this.capUsdc = details.capUsdc;
    this.stepIndex = details.stepIndex;
    this.verdict = details.verdict;
    this.action = details.action;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}
