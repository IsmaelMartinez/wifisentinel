import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { analyseAllPersonas } from "../../src/analyser/personas/index.js";
import { analyseAsBlueTeam } from "../../src/analyser/personas/blue-team.js";
import { analyseAsPrivacy } from "../../src/analyser/personas/privacy.js";
import { analyseAsRedTeam } from "../../src/analyser/personas/red-team.js";
import { scoreCisWireless } from "../../src/analyser/standards/cis-wireless.js";
import { scoreNist800153 } from "../../src/analyser/standards/nist-800-153.js";
import { computeSecurityScore } from "../../src/analyser/score.js";
import { cleanScan, noisyScan } from "./fixtures.js";

function unknownFirewallScan() {
  const scan = cleanScan();
  scan.meta.platform = "linux";
  scan.security.firewall = { ...scan.security.firewall, enabled: null, stealthMode: false };
  return scan;
}

function allInsightIds(scan: ReturnType<typeof cleanScan>): string[] {
  return analyseAllPersonas(scan).analyses.flatMap((p) => p.insights.map((i) => i.id));
}

describe("unknown firewall state (#305)", () => {
  it("raises no firewall-disabled or stealth finding", () => {
    const ids = allInsightIds(unknownFirewallScan());
    for (const id of ["rt-firewall-disabled", "bt-firewall-disabled", "co-firewall-control-failure", "rt-stealth-mode-off"]) {
      assert.ok(!ids.includes(id), id);
    }
  });

  it("adds a low 'could not verify' note from the blue team", () => {
    const insight = analyseAsBlueTeam(unknownFirewallScan()).insights.find((i) => i.id === "bt-firewall-unverified");
    assert.equal(insight?.severity, "low");
  });

  it("scores the firewall controls as n/a and costs no points", () => {
    const scan = unknownFirewallScan();
    const cis = scoreCisWireless(scan).findings;
    assert.equal(cis.find((f) => f.id === "CIS-W-2.1")?.status, "not-applicable");
    assert.equal(cis.find((f) => f.id === "CIS-W-2.2")?.status, "not-applicable");
    assert.equal(scoreNist800153(scan).findings.find((f) => f.id === "NIST-W-4.2")?.status, "not-applicable");
    assert.equal(computeSecurityScore(scan), computeSecurityScore(cleanScan()));
  });
});

describe("platform-aware wording (#309)", () => {
  it("does not mention macOS on a Linux scan", () => {
    const scan = noisyScan();
    scan.meta.platform = "linux";
    scan.security.firewall = { ...scan.security.firewall, backend: "ufw" };
    const text = JSON.stringify([analyseAllPersonas(scan), scoreCisWireless(scan)]);
    assert.ok(!text.includes("macOS"), "Linux report mentions macOS");
    assert.match(text, /Host firewall \(ufw\)/);
    assert.match(text, /sudo ufw enable/);
  });

  it("gives Linux stealth advice instead of a macOS settings toggle", () => {
    const scan = cleanScan();
    scan.meta.platform = "linux";
    scan.security.firewall = { ...scan.security.firewall, enabled: true, stealthMode: false, backend: "ufw" };
    const rt = analyseAsRedTeam(scan).insights.find((i) => i.id === "rt-stealth-mode-off");
    assert.match(rt?.recommendation ?? "", /before\.rules/);
    assert.match(scoreCisWireless(scan).findings.find((f) => f.id === "CIS-W-2.2")?.recommendation ?? "", /before\.rules/);
  });

  it("keeps the macOS wording on macOS", () => {
    const scan = noisyScan();
    scan.meta.platform = "darwin";
    const detail = analyseAsRedTeam(scan).insights.find((i) => i.id === "rt-firewall-disabled")?.technicalDetail;
    assert.match(detail ?? "", /macOS Application Firewall/);
  });
});

describe("mesh VPN (#306)", () => {
  it("still warns about ISP visibility when the tunnel is mesh-only", () => {
    const scan = cleanScan();
    scan.security.vpn = { installed: true, active: true, provider: "Tailscale", fullTunnel: false };
    const insight = analyseAsPrivacy(scan).insights.find((i) => i.id === "pr-vpn-inactive");
    assert.ok(insight);
    assert.match(insight.title, /Tailscale is a mesh\/split tunnel/);
    assert.equal(scoreCisWireless(scan).findings.find((f) => f.id === "CIS-W-3.1")?.status, "partial");
  });

  it("treats a full tunnel (or unknown routing) as protecting traffic", () => {
    for (const fullTunnel of [true, undefined]) {
      const scan = cleanScan();
      scan.security.vpn = { installed: true, active: true, ...(fullTunnel === undefined ? {} : { fullTunnel }) };
      assert.ok(!analyseAsPrivacy(scan).insights.some((i) => i.id === "pr-vpn-inactive"));
    }
  });
});
