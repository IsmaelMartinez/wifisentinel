import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { parseIpNeigh } from "../../src/collector/platform/arp.js";
import { parseSs, splitSsAddr } from "../../src/collector/platform/netstat.js";
import { countNetstat } from "../../src/collector/scanners/connection.scanner.js";
import { detectScanPatterns } from "../../src/collector/scanners/intrusion-detection.scanner.js";
import { deduplicateLsof, isExposedToNetwork, parseSsListeners } from "../../src/collector/scanners/port.scanner.js";
import { toolChains } from "../../src/collector/tool-resolver.js";

// Anonymised iproute2 output from an Ubuntu host without net-tools.
const IP_NEIGH = [
  "192.168.1.1 dev wlp2s0 lladdr 02:00:00:00:00:01 REACHABLE",
  "192.168.1.49 dev wlp2s0 lladdr 02:00:00:00:00:02 STALE",
  "192.168.1.77 dev wlp2s0  FAILED",
  "192.168.1.88 dev wlp2s0 INCOMPLETE",
].join("\n");

const SS_TAN = [
  "LISTEN     0 4096   127.0.0.53%lo:53         0.0.0.0:*",
  "LISTEN     0 10                 *:3389              *:*",
  "ESTAB      0 0       192.168.1.5:54321  93.184.216.34:443",
  "ESTAB      0 0       [2001:db8::5]:40000 [2001:db8::1]:443",
  "TIME-WAIT  0 0       192.168.1.5:54322  93.184.216.34:443",
  "SYN-RECV   0 0       192.168.1.5:22     192.168.1.66:50000",
].join("\n");

const SS_LISTEN = [
  "LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*",
  "LISTEN 0 10 *:3389 *:*",
  'LISTEN 0 10 *:3390 *:* users:(("gnome-remote-de",pid=5600,fd=15))',
  "LISTEN 0 4096 100.64.1.2%tailscale0:51291 0.0.0.0:*",
  "LISTEN 0 4096 [::1]:631 [::]:*",
  "LISTEN 0 511 0.0.0.0:8080 0.0.0.0:*",
].join("\n");

describe("parseIpNeigh (#307)", () => {
  it("keeps entries with a link-layer address and drops FAILED/INCOMPLETE", () => {
    const entries = parseIpNeigh(IP_NEIGH);
    assert.deepEqual(
      entries.map((e) => [e.ip, e.mac, e.iface]),
      [
        ["192.168.1.1", "02:00:00:00:00:01", "wlp2s0"],
        ["192.168.1.49", "02:00:00:00:00:02", "wlp2s0"],
      ],
    );
  });
});

describe("parseSs (#307)", () => {
  const entries = parseSs(SS_TAN);

  it("splits IPv4, bracketed IPv6 and interface-scoped endpoints", () => {
    assert.deepEqual(splitSsAddr("[2001:db8::5]:40000"), { addr: "2001:db8::5", port: "40000" });
    assert.deepEqual(splitSsAddr("127.0.0.53%lo:53"), { addr: "127.0.0.53", port: "53", iface: "lo" });
    assert.deepEqual(splitSsAddr("*:*"), { addr: "*", port: "*" });
  });

  it("maps ss states onto netstat names so the counters work unchanged", () => {
    const counts = countNetstat(entries);
    assert.equal(counts.established, 2);
    assert.equal(counts.listening, 2);
    assert.equal(counts.timeWait, 1);
    assert.deepEqual(counts.establishedDestinations, ["93.184.216.34"]);
    assert.ok(entries.some((e) => e.state === "SYN_RECV"));
  });

  it("feeds the intrusion detector's SYN_RECV counting", () => {
    const many = Array.from({ length: 12 }, (_, i) => `SYN-RECV 0 0 192.168.1.5:${1000 + i} 192.168.1.66:50000`).join("\n");
    assert.ok(detectScanPatterns(parseSs(many)).length > 0);
  });
});

describe("parseSsListeners (#308)", () => {
  const listeners = parseSsListeners(SS_LISTEN);

  it("lists sockets of other users that lsof cannot see", () => {
    const rdp = listeners.find((l) => l.port === 3389);
    assert.deepEqual(rdp, { port: 3389, process: "unknown", bindAddress: "*" });
    assert.equal(listeners.find((l) => l.port === 3390)?.process, "gnome-remote-de");
  });

  it("marks wildcard binds exposed and loopback/tunnel-scoped binds not", () => {
    const exposed = listeners.filter((l) => isExposedToNetwork(l.bindAddress, l.iface)).map((l) => l.port);
    assert.deepEqual(exposed, [3389, 3390, 8080]);
  });
});

describe("review follow-ups", () => {
  it("strips brackets from scoped IPv6 in both ss forms", () => {
    assert.deepEqual(splitSsAddr("[fe80::1]%wlp2s0:22"), { addr: "fe80::1", port: "22", iface: "wlp2s0" });
    assert.deepEqual(splitSsAddr("[fe80::1%wlp2s0]:22"), { addr: "fe80::1", port: "22", iface: "wlp2s0" });
    assert.deepEqual(splitSsAddr("[::]%eth0:80"), { addr: "::", port: "80", iface: "eth0" });
  });

  it("treats a wildcard scoped to the LAN interface as exposed, overlays as not", () => {
    assert.equal(isExposedToNetwork("::", "eth0"), true);
    assert.equal(isExposedToNetwork("::", "zt0"), false);
    assert.equal(isExposedToNetwork("0.0.0.0", "podman0"), false);
  });

  it("counts a dual-stack listener (0.0.0.0 and [::]) once", () => {
    const rows = parseSsListeners('LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))\nLISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=1,fd=4))');
    assert.equal(deduplicateLsof(rows).length, 1);
  });

  it("treats a bind to this host's LAN address as exposed", () => {
    assert.equal(isExposedToNetwork("192.168.1.5", undefined, "192.168.1.5"), true);
    assert.equal(isExposedToNetwork("127.0.0.1", undefined, "192.168.1.5"), false);
  });
});

describe("tool chain", () => {
  it("resolves Linux host discovery through iproute2 first", () => {
    const chain = toolChains("linux").find((c) => c.capability === "hostDiscovery");
    assert.equal(chain?.candidates[0].name, "ip");
    assert.equal(toolChains("darwin").find((c) => c.capability === "hostDiscovery")?.candidates[0].name, "arp");
  });
});
