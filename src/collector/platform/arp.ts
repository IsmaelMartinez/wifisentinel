import { runAsync } from "../exec.js";
import { isMulticastMac, isValidMac, normaliseMac } from "../mac.js";
import { bin, currentPlatform, type Platform } from "./commands.js";

export interface ArpEntry {
  ip: string;
  mac: string;
  iface: string;
}

// macOS: ? (192.168.1.1) at 48:22:54:b:d0:90 on en0 ifscope [ethernet]
// Linux: ? (192.168.1.1) at 48:22:54:0b:d0:90 [ether] on wlp2s0
//        ? (192.168.1.2) at 48:22:54:0b:d0:91 [ether] PERM on wlp2s0   (static; net-tools may also print PUB)
const ARP_LINE =
  /\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]+)(?:\s+\[\w+\])?(?:\s+PERM)?(?:\s+PUB)?\s+on\s+(\S+)/;

/**
 * Parse `arp -a` output (macOS or Linux) into unicast entries with
 * normalised MACs, one per IP. Incomplete, broadcast and multicast entries
 * (e.g. 224.0.0.251 at 1:0:5e:0:0:fb) are dropped — they are not hosts.
 */
export function parseArp(output: string): ArpEntry[] {
  const byIp = new Map<string, ArpEntry>();
  for (const line of output.split("\n")) {
    const match = ARP_LINE.exec(line);
    if (!match) continue;
    const mac = normaliseMac(match[2]);
    if (!isValidMac(mac) || isMulticastMac(mac)) continue;
    byIp.set(match[1], { ip: match[1], mac, iface: match[3] });
  }
  return [...byIp.values()];
}

/**
 * Parse `ip -4 neigh show` (iproute2):
 *   192.168.1.1 dev wlp2s0 lladdr 48:22:54:0b:d0:90 REACHABLE
 * Entries without a link-layer address (FAILED, INCOMPLETE) are dropped.
 */
export function parseIpNeigh(output: string): ArpEntry[] {
  const byIp = new Map<string, ArpEntry>();
  for (const line of output.split("\n")) {
    const m = line.match(/^(\d+\.\d+\.\d+\.\d+)\s+dev\s+(\S+)\s+lladdr\s+([0-9a-fA-F:]+)/);
    if (!m) continue;
    const mac = normaliseMac(m[3]);
    if (!isValidMac(mac) || isMulticastMac(mac)) continue;
    byIp.set(m[1], { ip: m[1], mac, iface: m[2] });
  }
  return [...byIp.values()];
}

/**
 * Read the ARP table once. Linux reads the neighbour table with iproute2,
 * which is always installed (net-tools' `arp` often is not), falling back
 * to `arp -a`.
 */
export async function readArpTable(platform: Platform = currentPlatform()): Promise<ArpEntry[]> {
  if (platform === "linux") {
    const neigh = await runAsync("ip", ["-4", "neigh", "show"]);
    if (neigh.exitCode === 0) return parseIpNeigh(neigh.stdout);
  }
  return parseArp((await runAsync(bin("arp", platform), ["-a"])).stdout);
}

/** ip -> mac map, the shape the intrusion detector compares. */
export function arpMap(entries: ArpEntry[]): Map<string, string> {
  return new Map(entries.map((e) => [e.ip, e.mac]));
}
