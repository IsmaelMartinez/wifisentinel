import { runAsync } from "../exec.js";
import { bin, currentPlatform, type Platform } from "./commands.js";

export interface NetstatEntry {
  proto: string;
  localAddr: string;
  localPort: string;
  remoteAddr: string;
  remotePort: string;
  state: string;
  /** Interface scope from an `addr%iface` bind (Linux `ss` only). */
  localIface?: string;
}

/**
 * Split a netstat endpoint into address and port.
 * macOS separates the port with a dot (`1.2.3.4.443`, `fe80::1.5353`, `*.*`);
 * Linux uses a colon (`1.2.3.4:443`, `:::22`, `0.0.0.0:*`). A macOS token's
 * text after its last colon always contains the dot-port, so a purely numeric
 * (or `*`) suffix after the last colon identifies the Linux form.
 */
export function splitNetstatAddr(token: string): { addr: string; port: string } | null {
  const colon = token.lastIndexOf(":");
  if (colon >= 0) {
    const port = token.slice(colon + 1);
    if (port === "*" || /^\d+$/.test(port)) {
      return { addr: token.slice(0, colon), port };
    }
  }
  const dot = token.lastIndexOf(".");
  if (dot <= 0) return null;
  return { addr: token.slice(0, dot), port: token.slice(dot + 1) };
}

/**
 * Parse `netstat -an` TCP/UDP rows from macOS or Linux.
 * macOS: tcp4  0  0  192.168.1.93.64127  20.26.156.210.443  ESTABLISHED
 * Linux: tcp   0  0  192.168.1.5:54321   93.184.216.34:443  ESTABLISHED
 * States are upper-cased and macOS's SYN_RCVD is reported as SYN_RECV.
 */
export function parseNetstat(output: string): NetstatEntry[] {
  const entries: NetstatEntry[] = [];
  for (const line of output.split("\n")) {
    const cols = line.trim().split(/\s+/);
    if (cols.length < 5 || !/^(?:tcp|udp)[46]?$/i.test(cols[0])) continue;
    const local = splitNetstatAddr(cols[3]);
    const remote = splitNetstatAddr(cols[4]);
    if (!local || !remote) continue;
    const state = (cols[5] ?? "").toUpperCase();
    entries.push({
      proto: cols[0].toLowerCase(),
      localAddr: local.addr,
      localPort: local.port,
      remoteAddr: remote.addr,
      remotePort: remote.port,
      state: state === "SYN_RCVD" ? "SYN_RECV" : state,
    });
  }
  return entries;
}

/** Split an `ss` endpoint: `1.2.3.4:443`, `[::1]:631`, `*:22`, `127.0.0.53%lo:53`. */
export function splitSsAddr(token: string): { addr: string; port: string; iface?: string } | null {
  const colon = token.lastIndexOf(":");
  if (colon <= 0) return null;
  const port = token.slice(colon + 1);
  let host = token.slice(0, colon);
  let iface: string | undefined;
  // ss prints scoped IPv6 as `[addr]%iface`; also accept `[addr%iface]`.
  if (host.startsWith("[")) {
    const close = host.indexOf("]");
    if (close < 0) return null;
    const after = host.slice(close + 1);
    if (after.startsWith("%")) iface = after.slice(1);
    host = host.slice(1, close);
  }
  const pct = host.indexOf("%");
  if (pct >= 0) {
    iface ??= host.slice(pct + 1);
    host = host.slice(0, pct);
  }
  return { addr: host, port, ...(iface ? { iface } : {}) };
}

/**
 * Parse `ss -Htan` (iproute2) into the netstat entry shape. ss lists every
 * socket without root, unlike lsof, and ships where net-tools does not.
 * States are mapped to netstat's names (ESTAB -> ESTABLISHED, TIME-WAIT ->
 * TIME_WAIT, SYN-RECV -> SYN_RECV).
 */
export function parseSs(output: string, proto = "tcp"): NetstatEntry[] {
  const entries: NetstatEntry[] = [];
  for (const line of output.split("\n")) {
    const cols = line.trim().split(/\s+/);
    if (cols.length < 5) continue;
    const local = splitSsAddr(cols[3]);
    const remote = splitSsAddr(cols[4]);
    if (!local || !remote) continue;
    const raw = cols[0].toUpperCase();
    const state = raw === "ESTAB" ? "ESTABLISHED" : raw.replace(/-/g, "_");
    entries.push({
      proto,
      localAddr: local.addr,
      localPort: local.port,
      remoteAddr: remote.addr,
      remotePort: remote.port,
      state,
      ...(local.iface ? { localIface: local.iface } : {}),
    });
  }
  return entries;
}

/**
 * Read the TCP socket table once. Linux prefers `ss` (iproute2, always
 * installed) and falls back to `netstat`; macOS uses netstat.
 */
export async function readSocketTable(platform: Platform = currentPlatform()): Promise<NetstatEntry[]> {
  if (platform === "linux") {
    const ss = await runAsync("ss", ["-Htan"]);
    if (ss.exitCode === 0) return parseSs(ss.stdout);
  }
  return parseNetstat((await runAsync(bin("netstat", platform), ["-an"])).stdout);
}
