import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  decideLinuxFirewall,
  decideLinuxVpn,
  parseIpLinkNames,
  parseRouteGetDev,
  parseUfwConf,
  type LinuxFirewallProbe,
  type LinuxVpnProbe,
} from "../../src/collector/scanners/security-posture.scanner.js";

const NON_ROOT: LinuxFirewallProbe = {
  isRoot: false,
  ufwServiceActive: false,
  firewalldRunning: false,
  nftablesServiceActive: false,
};

describe("parseUfwConf", () => {
  it("reads ENABLED, quoted or not", () => {
    assert.equal(parseUfwConf("# comment\nENABLED=yes\nLOGLEVEL=low\n"), true);
    assert.equal(parseUfwConf('ENABLED="no"'), false);
    assert.equal(parseUfwConf("LOGLEVEL=low"), undefined);
  });
});

describe("decideLinuxFirewall (#305)", () => {
  it("trusts ufw.conf + an active unit without root", () => {
    const r = decideLinuxFirewall({ ...NON_ROOT, ufwConfEnabled: true, ufwServiceActive: true });
    assert.deepEqual(r, { enabled: true, stealthMode: false, backend: "ufw" });
  });

  it("detects firewalld", () => {
    assert.equal(decideLinuxFirewall({ ...NON_ROOT, firewalldRunning: true }).backend, "firewalld");
  });

  it("reports unknown, not disabled, when an nftables ruleset cannot be read", () => {
    assert.equal(decideLinuxFirewall({ ...NON_ROOT, nftablesServiceActive: true }).enabled, null);
  });

  it("reports disabled when ufw is configured off and nothing else runs", () => {
    assert.equal(decideLinuxFirewall({ ...NON_ROOT, ufwConfEnabled: false }).enabled, false);
  });

  it("lets root's ufw status override the config file", () => {
    const r = decideLinuxFirewall({
      ...NON_ROOT,
      isRoot: true,
      ufwStatus: "Status: inactive\n",
      ufwConfEnabled: true,
      ufwServiceActive: true,
      iptablesInput: "-P INPUT ACCEPT\n",
    });
    assert.equal(r.enabled, false);
  });

  it("ignores Docker/Tailscale chains under an ACCEPT policy but honours DROP", () => {
    const base = { ...NON_ROOT, isRoot: true, ufwStatus: "Status: inactive\n" };
    assert.equal(
      decideLinuxFirewall({ ...base, iptablesInput: "-P INPUT ACCEPT\n-A INPUT -j ts-input\n" }).enabled,
      false,
    );
    assert.equal(decideLinuxFirewall({ ...base, iptablesInput: "-P INPUT DROP\n" }).enabled, true);
  });
});

const NO_VPN: LinuxVpnProbe = { upInterfaces: ["lo", "wlp2s0"], nmcliActive: "802-11-wireless:wlp2s0\n", defaultRouteDev: "wlp2s0", processes: "" };

describe("decideLinuxVpn (#306)", () => {
  it("reports no VPN on a plain Wi-Fi host", () => {
    assert.deepEqual(decideLinuxVpn(NO_VPN), { installed: false, active: false });
  });

  it("detects Tailscale as an active mesh tunnel without an exit node", () => {
    const r = decideLinuxVpn({
      ...NO_VPN,
      upInterfaces: ["lo", "wlp2s0", "tailscale0"],
      tailscale: { backendState: "Running", exitNode: false },
    });
    assert.deepEqual(r, { installed: true, active: true, provider: "Tailscale", fullTunnel: false });
  });

  it("marks Tailscale with an exit node as a full tunnel", () => {
    const r = decideLinuxVpn({
      ...NO_VPN,
      upInterfaces: ["lo", "wlp2s0", "tailscale0"],
      defaultRouteDev: "tailscale0",
      tailscale: { backendState: "Running", exitNode: true },
    });
    assert.equal(r.fullTunnel, true);
  });

  it("treats a stopped Tailscale backend as installed but inactive", () => {
    const r = decideLinuxVpn({
      ...NO_VPN,
      upInterfaces: ["lo", "wlp2s0", "tailscale0"],
      tailscale: { backendState: "Stopped", exitNode: false },
    });
    assert.deepEqual(r, { installed: true, active: false, provider: "Tailscale" });
  });

  it("detects NetworkManager WireGuard connections with custom names", () => {
    const r = decideLinuxVpn({
      ...NO_VPN,
      upInterfaces: ["lo", "wlp2s0", "office"],
      nmcliActive: "802-11-wireless:wlp2s0\nwireguard:office\n",
      defaultRouteDev: "office",
    });
    assert.equal(r.active, true);
    assert.equal(r.fullTunnel, true);
  });
});

describe("review follow-ups", () => {
  it("reports unknown when a non-ufw ruleset unit is active (non-root)", () => {
    assert.equal(decideLinuxFirewall({ ...NON_ROOT, otherRulesetServiceActive: true }).enabled, null);
  });

  it("reports disabled when no firewall unit is active (non-root)", () => {
    assert.equal(decideLinuxFirewall(NON_ROOT).enabled, false);
  });

  it("counts a final unconditional DROP/REJECT rule under an ACCEPT policy (root)", () => {
    const base = { ...NON_ROOT, isRoot: true, ufwStatus: "Status: inactive\n" };
    const rules = "-P INPUT ACCEPT\n-A INPUT -i lo -j ACCEPT\n-A INPUT -m state --state ESTABLISHED -j ACCEPT\n";
    assert.equal(decideLinuxFirewall({ ...base, iptablesInput: rules + "-A INPUT -j DROP\n" }).enabled, true);
    assert.equal(
      decideLinuxFirewall({ ...base, iptablesInput: rules + "-A INPUT -j REJECT --reject-with icmp-host-prohibited\n" }).enabled,
      true,
    );
    assert.equal(decideLinuxFirewall({ ...base, iptablesInput: rules + "-A INPUT -p tcp --dport 22 -j DROP\n" }).enabled, false);
  });

  it("does not treat an NM plugin VPN's parent device as the tunnel", () => {
    const r = decideLinuxVpn({
      ...NO_VPN,
      upInterfaces: ["lo", "wlp2s0", "tun0"],
      nmcliActive: "802-11-wireless:wlp2s0\nvpn:wlp2s0\n",
      defaultRouteDev: "wlp2s0",
    });
    assert.equal(r.active, true);
    assert.equal(r.fullTunnel, false);
  });

  it("does not report PPPoE or VM taps as a VPN", () => {
    const r = decideLinuxVpn({ ...NO_VPN, upInterfaces: ["lo", "ppp0", "tap0"], defaultRouteDev: "ppp0" });
    assert.equal(r.active, false);
  });
});

describe("iproute2 helpers", () => {
  it("parses interface names and the default-route device", () => {
    assert.deepEqual(
      parseIpLinkNames("1: lo: <LOOPBACK,UP> mtu 65536\n4: tailscale0: <POINTOPOINT,UP> mtu 1280\n5: veth1@if4: <UP>\n"),
      ["lo", "tailscale0", "veth1"],
    );
    assert.equal(parseRouteGetDev("1.1.1.1 via 192.168.1.1 dev wlp2s0 src 192.168.1.5 uid 1000"), "wlp2s0");
  });
});
