import { readFile } from "node:fs/promises";
import { runAsync } from "../exec.js";
import type { NetworkScanResult } from "../schema/scan-result.js";
import type { ArpEntry } from "../platform/arp.js";
import { bin, singlePingArgs } from "../platform/commands.js";

export interface SecurityPostureOptions {
  gatewayIp?: string;
  localIp?: string;
  /** The scan-wide ARP table, used to pick a client-isolation test peer. */
  arpEntries?: ArpEntry[];
  /** macOS network service name for networksetup (e.g. "Wi-Fi"). */
  service?: string;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

export function parseEnabled(output: string): boolean {
  return /enabled/i.test(output);
}

export function parseSysctlBool(output: string): boolean {
  // e.g. "net.inet.ip.forwarding: 0"  or  "net.inet.ip.forwarding: 1"
  const match = output.match(/:\s*(\d+)/);
  return match ? match[1] !== "0" : false;
}

// ---------------------------------------------------------------------------
// Firewall
// ---------------------------------------------------------------------------

async function scanFirewall(): Promise<NetworkScanResult["security"]["firewall"]> {
  const base = "/usr/libexec/ApplicationFirewall/socketfilterfw";

  const globalState = (await runAsync(base, ["--getglobalstate"])).stdout;
  const stealthOut = (await runAsync(base, ["--getstealthmode"])).stdout;
  const allowSigned = (await runAsync(base, ["--getallowsigned"])).stdout;
  const allowDownloaded = (await runAsync(base, ["--getallowsignedapp"])).stdout;

  return {
    enabled: parseEnabled(globalState),
    stealthMode: parseEnabled(stealthOut),
    autoAllowSigned: parseEnabled(allowSigned),
    autoAllowDownloaded: parseEnabled(allowDownloaded),
  };
}

// ---------------------------------------------------------------------------
// VPN
// ---------------------------------------------------------------------------

/**
 * Parse `scutil --nc list`. A connected entry looks like:
 *   * (Connected)    <UUID> PPP --> L2TP  "My VPN"   [PPP:L2TP]
 * Returns null when no VPN service is configured.
 */
export function parseNcList(ncList: string): NetworkScanResult["security"]["vpn"] | null {
  const connectedMatch = ncList.match(/\(Connected\)[^\n]*"([^"]+)"/i);
  if (connectedMatch) {
    return { installed: true, active: true, provider: connectedMatch[1] };
  }
  // Any entry (connected or not) means VPN is installed
  if (/\(Connected\)|\(Disconnected\)|\(Connecting\)/i.test(ncList)) {
    return { installed: true, active: false };
  }
  return null;
}

async function scanVpn(): Promise<NetworkScanResult["security"]["vpn"]> {
  // scutil --nc list shows configured VPN connections and their state
  const ncList = (await runAsync(bin("scutil"), ["--nc", "list"])).stdout;
  const fromNc = parseNcList(ncList);
  if (fromNc) return fromNc;

  // Also check networksetup for VPN-named services as a fallback
  const services = (await runAsync(bin("networksetup"), [
    "-listallnetworkservices",
  ])).stdout;
  const vpnService = services
    .split("\n")
    .find((line) => /vpn|wireguard|tunnel/i.test(line));

  if (vpnService) {
    return { installed: true, active: false, provider: vpnService.trim() };
  }

  return { installed: false, active: false };
}

// ---------------------------------------------------------------------------
// Proxy
// ---------------------------------------------------------------------------

/**
 * Parse `networksetup -getwebproxy <service>`:
 *   Enabled: Yes
 *   Server: proxy.example.com
 *   Port: 8080
 * A disabled proxy prints an empty "Server:" and "Port: 0"; match within the
 * line only so the empty value does not swallow the next line.
 */
export function parseWebProxy(out: string): NetworkScanResult["security"]["proxy"] {
  const enabledMatch = out.match(/^Enabled:[ \t]*(\S+)/im);
  const serverMatch = out.match(/^Server:[ \t]*(\S+)/im);
  const portMatch = out.match(/^Port:[ \t]*(\d+)/im);

  const enabled = enabledMatch ? /yes/i.test(enabledMatch[1]) : false;
  const server = serverMatch ? serverMatch[1] : undefined;
  const port = portMatch ? parseInt(portMatch[1], 10) : undefined;

  return {
    enabled,
    ...(server ? { server } : {}),
    ...(port ? { port } : {}),
  };
}

async function scanProxy(service: string): Promise<NetworkScanResult["security"]["proxy"]> {
  return parseWebProxy((await runAsync(bin("networksetup"), ["-getwebproxy", service])).stdout);
}

// ---------------------------------------------------------------------------
// Kernel params
// ---------------------------------------------------------------------------

async function scanKernelParams(): Promise<NetworkScanResult["security"]["kernelParams"]> {
  const forwarding = (await runAsync(bin("sysctl"), ["net.inet.ip.forwarding"])).stdout;
  const redirect = (await runAsync(bin("sysctl"), ["net.inet.ip.redirect"])).stdout;

  return {
    ipForwarding: parseSysctlBool(forwarding),
    icmpRedirects: parseSysctlBool(redirect),
  };
}

// ---------------------------------------------------------------------------
// Client isolation
// ---------------------------------------------------------------------------

/**
 * Pick a peer to test client isolation against: the first unicast ARP entry
 * that is neither the gateway nor this machine. The gateway always answers
 * even with isolation on, so pinging it would report isolation as off.
 * Without a known gateway and local IP (bootstrap reports "unknown") neither
 * can be safely excluded — macOS lists this host as a permanent ARP entry —
 * so no target is returned.
 */
export function pickIsolationTarget(
  arpEntries: ArpEntry[],
  gatewayIp?: string,
  localIp?: string,
): string | undefined {
  const ipv4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;
  if (!gatewayIp || !ipv4.test(gatewayIp) || !localIp || !ipv4.test(localIp)) return undefined;
  return arpEntries.find((e) => e.ip !== gatewayIp && e.ip !== localIp)?.ip;
}

async function scanClientIsolation(options: SecurityPostureOptions): Promise<boolean | null> {
  const targetIp = pickIsolationTarget(options.arpEntries ?? [], options.gatewayIp, options.localIp);

  if (!targetIp) {
    // Cannot determine isolation without a peer to ping
    return null;
  }

  // One packet, 2 s wait
  const pingResult = await runAsync(bin("ping"), singlePingArgs(targetIp));

  // If ping succeeds (exit 0) the host is reachable → no client isolation
  // If ping fails the host is unreachable → client isolation may be active
  return pingResult.exitCode !== 0;
}

// ---------------------------------------------------------------------------
// Linux helpers
// ---------------------------------------------------------------------------

/** Facts about the Linux firewall that can be gathered with or without root. */
export interface LinuxFirewallProbe {
  isRoot: boolean;
  /** `ufw status` stdout when it ran (root only). */
  ufwStatus?: string;
  /** ENABLED= from /etc/ufw/ufw.conf; undefined when ufw is not installed. */
  ufwConfEnabled?: boolean;
  ufwServiceActive: boolean;
  firewalldRunning: boolean;
  nftablesServiceActive: boolean;
  /**
   * Other units that load a ruleset a normal user cannot read:
   * iptables/ip6tables (Arch, RHEL), netfilter-persistent (Debian).
   */
  otherRulesetServiceActive?: boolean;
  /** `iptables -S INPUT` stdout when it ran (root only). */
  iptablesInput?: string;
}

/** Parse ENABLED= from /etc/ufw/ufw.conf. */
export function parseUfwConf(conf: string): boolean | undefined {
  const m = conf.match(/^\s*ENABLED\s*=\s*"?(\w+)"?/m);
  return m ? /^yes$/i.test(m[1]) : undefined;
}

/**
 * Decide the firewall state from a probe. `ufw status`/`nft`/`iptables` need
 * root; as a normal user ufw's own config plus systemd unit state is the
 * best evidence. When nothing conclusive is readable the state is null
 * (unknown) rather than false, so a non-root scan never claims "disabled"
 * for a firewall it simply could not see.
 */
export function decideLinuxFirewall(
  p: LinuxFirewallProbe,
): Pick<NetworkScanResult["security"]["firewall"], "enabled" | "stealthMode" | "backend"> {
  if (p.ufwStatus !== undefined && /Status:\s*active/i.test(p.ufwStatus)) {
    return { enabled: true, stealthMode: /DENY.*icmp/i.test(p.ufwStatus), backend: "ufw" };
  }
  // As root `ufw status` is authoritative; the config file only stands in for it.
  if (p.ufwStatus === undefined && p.ufwConfEnabled === true && p.ufwServiceActive) {
    return { enabled: true, stealthMode: false, backend: "ufw" };
  }
  if (p.firewalldRunning) {
    return { enabled: true, stealthMode: false, backend: "firewalld" };
  }
  if (p.iptablesInput !== undefined) {
    // Only a restrictive INPUT policy counts: Docker and Tailscale add
    // rules of their own that do not filter inbound traffic.
    const policy = p.iptablesInput.match(/^-P INPUT (\w+)/m)?.[1];
    if (policy === "DROP" || policy === "REJECT") {
      return { enabled: true, stealthMode: policy === "DROP", backend: "iptables" };
    }
    // ACCEPT policy closed by an unconditional final rule, e.g. `-A INPUT -j DROP`.
    const lastRule = p.iptablesInput.trim().split("\n").filter((l) => l.startsWith("-A INPUT ")).pop();
    const terminal = lastRule?.match(/^-A INPUT -j (DROP|REJECT)\b/)?.[1];
    if (terminal) {
      return { enabled: true, stealthMode: terminal === "DROP", backend: "iptables" };
    }
  }
  if (p.isRoot) {
    // Root saw everything ufw/firewalld/iptables report and none filters.
    return { enabled: p.nftablesServiceActive ? null : false, stealthMode: false, ...(p.nftablesServiceActive ? { backend: "nftables" } : {}) };
  }
  // Non-root: rulesets loaded by nftables/iptables/netfilter-persistent
  // units are unreadable, so their presence means "unknown". With no
  // firewall unit active at all, "disabled" is the confident answer (a
  // ruleset loaded by hand outside any unit is the remaining blind spot).
  if (p.nftablesServiceActive) return { enabled: null, stealthMode: false, backend: "nftables" };
  if (p.otherRulesetServiceActive) return { enabled: null, stealthMode: false, backend: "iptables" };
  if (p.ufwConfEnabled === undefined || p.ufwConfEnabled === false) {
    return { enabled: false, stealthMode: false, ...(p.ufwConfEnabled === false ? { backend: "ufw" } : {}) };
  }
  // ufw configured on but its service is not active: unclear.
  return { enabled: null, stealthMode: false, backend: "ufw" };
}

async function systemdActive(unit: string): Promise<boolean> {
  const r = await runAsync("systemctl", ["is-active", unit]);
  return r.stdout.trim() === "active";
}

async function scanFirewallLinux(): Promise<NetworkScanResult["security"]["firewall"]> {
  const isRoot = typeof process.getuid === "function" && process.getuid() === 0;
  let ufwConf: string | undefined;
  try {
    ufwConf = await readFile("/etc/ufw/ufw.conf", "utf8");
  } catch {
    ufwConf = undefined;
  }
  const [ufwServiceActive, firewalldRunning, nftablesServiceActive, otherRulesetServiceActive, ufwStatus, iptablesInput] = await Promise.all([
    systemdActive("ufw"),
    systemdActive("firewalld"),
    systemdActive("nftables"),
    Promise.all(["iptables", "ip6tables", "netfilter-persistent"].map(systemdActive)).then((a) => a.some(Boolean)),
    isRoot ? runAsync("ufw", ["status"]).then((r) => (r.exitCode === 0 ? r.stdout : undefined)) : undefined,
    isRoot ? runAsync("iptables", ["-S", "INPUT"]).then((r) => (r.exitCode === 0 ? r.stdout : undefined)) : undefined,
  ]);

  const decided = decideLinuxFirewall({
    isRoot,
    ufwStatus,
    ufwConfEnabled: ufwConf === undefined ? undefined : parseUfwConf(ufwConf),
    ufwServiceActive,
    firewalldRunning,
    nftablesServiceActive,
    otherRulesetServiceActive,
    iptablesInput,
  });
  return { ...decided, autoAllowSigned: false, autoAllowDownloaded: false };
}

/** Interfaces created by common VPN clients. */
// ppp/tap are deliberately excluded: PPPoE, mobile broadband and VM taps use them.
const VPN_IFACE = /^(tun\d+|wg\d+|tailscale\d*|nordlynx|proton\d*|mullvad\S*)$/;

export interface LinuxVpnProbe {
  /** Interface names that are up, from `ip -o link show up`. */
  upInterfaces: string[];
  /** `nmcli -t -f TYPE,DEVICE connection show --active` stdout. */
  nmcliActive: string;
  /** Device the default route uses, from `ip route get 1.1.1.1`. */
  defaultRouteDev?: string;
  /** `tailscale status --json` parsed, when tailscale0 exists. */
  tailscale?: { backendState?: string; exitNode: boolean };
  /** openvpn/wireguard processes found by pgrep. */
  processes: string;
}

export function parseIpLinkNames(out: string): string[] {
  const names: string[] = [];
  for (const line of out.split("\n")) {
    const m = line.match(/^\d+:\s+([^:@\s]+)/);
    if (m) names.push(m[1]);
  }
  return names;
}

export function parseRouteGetDev(out: string): string | undefined {
  return out.match(/\bdev\s+(\S+)/)?.[1];
}

export function decideLinuxVpn(p: LinuxVpnProbe): NetworkScanResult["security"]["vpn"] {
  // NM `wireguard` connections name their own interface; NM `vpn` plugin
  // connections (OpenVPN, openconnect...) report the parent device (e.g. the
  // Wi-Fi card), so they only prove a VPN is up and never match the route.
  const nmWireguardDevs: string[] = [];
  let nmPluginVpn = false;
  for (const line of p.nmcliActive.split("\n")) {
    const [type, dev] = line.split(":");
    if (type === "wireguard" && dev) nmWireguardDevs.push(dev);
    if (type === "vpn") nmPluginVpn = true;
  }
  const tunnels = p.upInterfaces.filter((i) => VPN_IFACE.test(i));
  const allTunnels = [...new Set([...tunnels, ...nmWireguardDevs])];

  let provider: string | undefined;
  if (allTunnels.some((t) => t.startsWith("tailscale"))) provider = "Tailscale";
  else if (allTunnels.some((t) => t === "nordlynx")) provider = "NordVPN";
  else if (allTunnels.some((t) => t.startsWith("mullvad"))) provider = "Mullvad";
  else if (allTunnels.some((t) => t.startsWith("proton"))) provider = "Proton VPN";
  else if (allTunnels.some((t) => t.startsWith("wg")) || /wireguard/i.test(p.processes)) provider = "WireGuard";
  else if (/openvpn/i.test(p.processes) || allTunnels.some((t) => /^(tun|tap)/.test(t))) provider = "OpenVPN";

  if (!provider && nmPluginVpn) provider = "NetworkManager VPN";

  const tailscaleOnly = !nmPluginVpn && allTunnels.length > 0 && allTunnels.every((t) => t.startsWith("tailscale"));
  const tailscaleDown = tailscaleOnly && p.tailscale !== undefined && p.tailscale.backendState !== "Running";
  const active = (allTunnels.length > 0 || nmPluginVpn) && !tailscaleDown;

  if (!active) {
    const installed = allTunnels.length > 0 || nmPluginVpn || p.processes.trim().length > 0;
    return { installed, active: false, ...(provider ? { provider } : {}) };
  }

  const fullTunnel =
    allTunnels.length === 0
      ? undefined // NM plugin VPN with no recognisable tunnel interface
      : p.defaultRouteDev !== undefined
      ? allTunnels.includes(p.defaultRouteDev)
      : tailscaleOnly && p.tailscale
        ? p.tailscale.exitNode
        : undefined;
  return { installed: true, active: true, ...(provider ? { provider } : {}), ...(fullTunnel === undefined ? {} : { fullTunnel }) };
}

async function scanVpnLinux(): Promise<NetworkScanResult["security"]["vpn"]> {
  const [links, nmcli, route, pgrep] = await Promise.all([
    runAsync("ip", ["-o", "link", "show", "up"]),
    runAsync("nmcli", ["-t", "-f", "TYPE,DEVICE", "connection", "show", "--active"]),
    runAsync("ip", ["route", "get", "1.1.1.1"]),
    runAsync("pgrep", ["-l", "openvpn|wireguard"]),
  ]);
  const upInterfaces = parseIpLinkNames(links.stdout);

  let tailscale: LinuxVpnProbe["tailscale"];
  if (upInterfaces.some((i) => i.startsWith("tailscale"))) {
    const ts = await runAsync("tailscale", ["status", "--json"]);
    if (ts.exitCode === 0) {
      try {
        const json = JSON.parse(ts.stdout) as { BackendState?: string; ExitNodeStatus?: unknown };
        tailscale = { backendState: json.BackendState, exitNode: json.ExitNodeStatus != null };
      } catch {
        tailscale = undefined;
      }
    }
  }

  return decideLinuxVpn({
    upInterfaces,
    nmcliActive: nmcli.exitCode === 0 ? nmcli.stdout : "",
    defaultRouteDev: route.exitCode === 0 ? parseRouteGetDev(route.stdout) : undefined,
    tailscale,
    processes: pgrep.exitCode === 0 ? pgrep.stdout : "",
  });
}

function scanProxyLinux(): NetworkScanResult["security"]["proxy"] {
  const httpProxy = process.env["HTTP_PROXY"] || process.env["http_proxy"];
  const httpsProxy = process.env["HTTPS_PROXY"] || process.env["https_proxy"];
  const proxyUrl = httpsProxy || httpProxy;

  if (proxyUrl) {
    try {
      const url = new URL(proxyUrl);
      const port = url.port ? parseInt(url.port, 10) : undefined;
      return {
        enabled: true,
        server: url.hostname,
        ...(port !== undefined && !isNaN(port) ? { port } : {}),
      };
    } catch {
      return { enabled: true };
    }
  }

  return { enabled: false };
}

async function scanKernelParamsLinux(): Promise<NetworkScanResult["security"]["kernelParams"]> {
  const forwarding = (await runAsync("sysctl", ["net.ipv4.ip_forward"])).stdout;
  const redirect = (await runAsync("sysctl", ["net.ipv4.conf.all.accept_redirects"])).stdout;

  return {
    ipForwarding: parseSysctlBool(forwarding),
    icmpRedirects: parseSysctlBool(redirect),
  };
}

async function scanSecurityPostureLinux(options: SecurityPostureOptions): Promise<NetworkScanResult["security"]> {
  const [firewall, vpn, kernelParams, clientIsolation] = await Promise.all([
    scanFirewallLinux(),
    scanVpnLinux(),
    scanKernelParamsLinux(),
    scanClientIsolation(options),
  ]);
  const proxy = scanProxyLinux();

  return { firewall, vpn, proxy, kernelParams, clientIsolation };
}

// ---------------------------------------------------------------------------
// Main export
// ---------------------------------------------------------------------------

export async function scanSecurityPosture(
  options: SecurityPostureOptions = {}
): Promise<NetworkScanResult["security"]> {
  if (process.platform === "linux") {
    return scanSecurityPostureLinux(options);
  }

  const [firewall, vpn, proxy, kernelParams, clientIsolation] = await Promise.all([
    scanFirewall(),
    scanVpn(),
    scanProxy(options.service ?? "Wi-Fi"),
    scanKernelParams(),
    scanClientIsolation(options),
  ]);

  return { firewall, vpn, proxy, kernelParams, clientIsolation };
}
