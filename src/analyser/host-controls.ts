import type { NetworkScanResult } from "../collector/schema/scan-result.js";

type Firewall = NetworkScanResult["security"]["firewall"];
type Vpn = NetworkScanResult["security"]["vpn"];

/** Name of the host firewall in this scan's platform vocabulary. */
export function firewallLabel(result: NetworkScanResult): string {
  const fw = result.security.firewall;
  if (result.meta.platform === "darwin") return "macOS Application Firewall";
  return fw.backend ? `Host firewall (${fw.backend})` : "Host firewall";
}

/** Platform-specific instruction to turn the host firewall on. */
export function enableFirewallHint(result: NetworkScanResult): string {
  switch (result.meta.platform) {
    case "darwin":
      return "Enable the host firewall (macOS: System Settings > Network > Firewall).";
    case "linux":
      return result.security.firewall.backend === "firewalld"
        ? "Enable the host firewall (Linux: sudo systemctl enable --now firewalld)."
        : "Enable the host firewall (Linux: sudo ufw enable, or firewalld/nftables).";
    default:
      return "Enable the host firewall.";
  }
}

/**
 * Platform-specific instruction for "stealth mode". Linux has no single
 * switch: ufw already drops unsolicited inbound packets by default but
 * answers ICMP echo unless before.rules is changed.
 */
export function stealthHint(result: NetworkScanResult): string {
  if (result.meta.platform === "linux") {
    return "Keep the default inbound policy at DROP and stop answering ICMP echo (ufw: change the echo-request rule in /etc/ufw/before.rules to DROP).";
  }
  return "Enable stealth mode in firewall settings.";
}

/** One-line evidence string for the firewall state, including unknown. */
export function firewallState(fw: Firewall): string {
  return fw.enabled === null ? "unknown (could not be read; re-run with sudo)" : fw.enabled ? "enabled" : "disabled";
}

/**
 * Whether the VPN carries internet traffic. A mesh or split tunnel (e.g.
 * Tailscale without an exit node) is active but leaves traffic to the
 * internet visible to the local network and ISP.
 */
export function vpnProtectsTraffic(vpn: Vpn): boolean {
  return vpn.active && vpn.fullTunnel !== false;
}

/** Technical detail line shared by the VPN insights. */
export function vpnDetail(vpn: Vpn): string {
  const tunnel =
    vpn.fullTunnel === undefined ? "" : `, full tunnel: ${vpn.fullTunnel ? "yes" : "no (mesh/split tunnel)"}`;
  return `VPN installed: ${vpn.installed}, active: ${vpn.active}${tunnel}${vpn.provider ? `, provider: ${vpn.provider}` : ""}.`;
}

/** Title fragment for "traffic is not tunnelled" insights. */
export function vpnGapTitle(vpn: Vpn): string {
  return vpn.active ? `${vpn.provider ?? "VPN"} is a mesh/split tunnel — internet traffic is not tunnelled` : "No active VPN";
}
