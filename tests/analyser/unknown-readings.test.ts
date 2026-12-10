import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { scoreIeee80211 } from "../../src/analyser/standards/ieee-802.11.js";
import { analyseAsNetEngineer } from "../../src/analyser/personas/net-engineer.js";
import { cleanScan } from "./fixtures.js";

/** A Linux/Android-style reading: signal known, no noise floor reported. */
function noNoiseScan() {
  const scan = cleanScan();
  scan.wifi = { ...scan.wifi, noise: 0, snr: 0 };
  return scan;
}

function status(scan: ReturnType<typeof cleanScan>, id: string) {
  return scoreIeee80211(scan).findings.find((f) => f.id === id)?.status;
}

describe("unknown Wi-Fi readings (#304)", () => {
  it("scores SNR as n/a when no noise floor is reported", () => {
    assert.equal(status(noNoiseScan(), "IEEE-3.1"), "not-applicable");
  });

  it("still scores SNR when both readings exist", () => {
    assert.notEqual(status(cleanScan(), "IEEE-3.1"), "not-applicable");
  });

  it("does not raise an SNR insight without a noise reading", () => {
    const ids = analyseAsNetEngineer(noNoiseScan()).insights.map((i) => i.id);
    assert.ok(!ids.includes("ne-poor-snr"));
    assert.ok(!ids.includes("ne-fair-snr"));
  });

  it("treats zero signal, tx rate and channel as unknown rather than pass/fail", () => {
    const scan = cleanScan();
    scan.wifi = { ...scan.wifi, signal: 0, noise: 0, snr: 0, txRate: 0, channel: 0, band: "unknown" };
    for (const id of ["IEEE-3.1", "IEEE-3.2", "IEEE-3.3", "IEEE-2.1", "IEEE-2.3", "IEEE-5.1"]) {
      assert.equal(status(scan, id), "not-applicable", id);
    }
  });
});
