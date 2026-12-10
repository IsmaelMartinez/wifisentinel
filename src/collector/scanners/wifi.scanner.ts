import { runAsync } from "../exec.js";
import type { NetworkScanResult, NearbyNetwork } from "../schema/scan-result.js";
import { normaliseSecurity } from "../schema/security.js";
import { bin } from "../platform/commands.js";
import { detectWifiInterface } from "../platform/bootstrap.js";

type WifiResult = NetworkScanResult["wifi"];

function emptyWifiResult(): WifiResult {
  return {
    ssid: null,
    bssid: "",
    protocol: "Unknown",
    channel: 0,
    band: "unknown",
    width: "20MHz",
    security: "Unknown",
    signal: 0,
    noise: 0,
    snr: 0,
    txRate: 0,
    macRandomised: false,
    countryCode: "",
    nearbyNetworks: [],
  };
}

function parseChannel(raw: string): { channel: number; band: string; width: string } {
  // e.g. "6 (2GHz)", "36,+1 (5GHz)", "6 (2.4 GHz, 20 MHz)"
  const chanMatch = raw.match(/^(\d+)/);
  const channel = chanMatch ? parseInt(chanMatch[1], 10) : 0;

  let band = "unknown";
  if (/5\s*GHz/i.test(raw) || /5GHz/i.test(raw)) {
    band = "5GHz";
  } else if (/6\s*GHz/i.test(raw) || /6GHz/i.test(raw)) {
    band = "6GHz";
  } else if (/2\.4\s*GHz/i.test(raw) || /2GHz/i.test(raw) || channel <= 14) {
    band = "2.4GHz";
  }

  let width = "20MHz";
  const widthMatch = raw.match(/(\d+)\s*MHz/i);
  if (widthMatch) {
    width = `${widthMatch[1]}MHz`;
  } else if (raw.includes("+1") || raw.includes("-1")) {
    width = "40MHz";
  }

  return { channel, band, width };
}

function parseTxRate(raw: string): number {
  const match = raw.match(/([\d.]+)/);
  return match ? parseFloat(match[1]) : 0;
}

function parseMacRandomised(raw: string): boolean {
  const lower = raw.toLowerCase();
  return lower === "enabled" || lower === "yes" || lower === "true";
}

/**
 * Parse system_profiler SPAirPortDataType output.
 */
export function parseSystemProfiler(output: string): WifiResult {
  const defaults = emptyWifiResult();

  const get = (key: string): string => {
    const re = new RegExp(`^\\s*${key}:\\s*(.+)$`, "im");
    const m = output.match(re);
    return m ? m[1].trim() : "";
  };

  // system_profiler uses a heading like: "      MySSID:"
  // Current connection info is under "Current Network Information:" block
  const currentMatch = output.match(/Current Network Information:\s*\n([\s\S]*?)(?:\n\s{4,}\S|\n\s*Other Local Wi-Fi Networks:|$)/i);
  const currentBlock = currentMatch ? currentMatch[1] : output;

  // Extract SSID from "Current Network Information:" heading line that follows
  const ssidMatch = output.match(/Current Network Information:\s*\n\s+(.+?):\s*\n/i);
  const currentSsid = ssidMatch ? ssidMatch[1].trim() : null;

  const getFromBlock = (block: string, key: string): string => {
    const re = new RegExp(`^\\s*${key}:\\s*(.+)$`, "im");
    const m = block.match(re);
    return m ? m[1].trim() : "";
  };

  const bssid = getFromBlock(currentBlock, "BSSID") || get("BSSID") || "";
  const protocol = getFromBlock(currentBlock, "PHY Mode") || get("PHY Mode") || "Unknown";
  const channelRaw = getFromBlock(currentBlock, "Channel") || get("Channel") || "0";
  const { channel, band, width } = parseChannel(channelRaw);
  const security = normaliseSecurity(
    getFromBlock(currentBlock, "Security") || get("Security") || "Unknown"
  );
  const countryCode = getFromBlock(currentBlock, "Country Code") || get("Country Code") || "";
  const txRate = parseTxRate(getFromBlock(currentBlock, "Transmit Rate") || get("Transmit Rate") || "0");
  const macRandRaw = getFromBlock(currentBlock, "MAC Address Randomization") || get("MAC Address Randomization") || "";
  const macRandomised = parseMacRandomised(macRandRaw);

  const signalNoiseRaw = getFromBlock(currentBlock, "Signal / Noise") || get("Signal / Noise") || "";
  let signal: number;
  let noise: number;
  if (signalNoiseRaw.includes("/")) {
    const parts = signalNoiseRaw.split("/");
    signal = parseInt(parts[0].trim(), 10) || 0;
    noise = parseInt(parts[1]?.trim() ?? "0", 10) || 0;
  } else {
    signal = parseInt(signalNoiseRaw, 10) || 0;
    noise = 0;
  }
  const snr = noise !== 0 ? signal - noise : 0;

  // Parse nearby networks from "Other Local Wi-Fi Networks:" section
  // Format: 12-space indented SSID heading, 14-space indented properties
  const nearbyNetworks: NearbyNetwork[] = [];
  const nearbyMatch = output.match(/Other Local Wi-Fi Networks:\s*\n([\s\S]*?)(?:\n {0,7}\S|$)/);
  if (nearbyMatch) {
    const nearbySection = nearbyMatch[1];
    // Split on lines that look like SSID headings (12 spaces + name + colon)
    const blocks = nearbySection.split(/\n(?= {12}\S)/);
    for (const block of blocks) {
      if (!block.trim()) continue;
      // First line is the SSID: "            <redacted>:" or "            MyNetwork:"
      const headingMatch = block.match(/^\s{8,}(.+?):\s*$/m);
      const ssid = headingMatch ? headingMatch[1].trim() : null;
      // Parse properties from the block
      const getVal = (key: string): string => {
        const re = new RegExp(`^\\s+${key}:\\s*(.+)$`, "im");
        const m = block.match(re);
        return m ? m[1].trim() : "";
      };
      const phyMode = getVal("PHY Mode");
      const channelRaw = getVal("Channel");
      const securityVal = getVal("Security");
      const signalNoise = getVal("Signal / Noise");
      if (!channelRaw && !phyMode && !signalNoise) continue; // not a real block
      const { channel } = parseChannel(channelRaw);
      let sig = 0, noi = 0;
      if (signalNoise.includes("/")) {
        const parts = signalNoise.split("/");
        sig = parseInt(parts[0].replace(/dBm/i, "").trim(), 10) || 0;
        noi = parseInt(parts[1]?.replace(/dBm/i, "").trim() ?? "0", 10) || 0;
      }
      nearbyNetworks.push({
        ssid: ssid === "<redacted>" ? "(hidden)" : ssid,
        security: normaliseSecurity(securityVal || "Unknown"),
        protocol: phyMode || "Unknown",
        channel,
        signal: sig,
        noise: noi,
      });
    }
  }

  return {
    ...defaults,
    ssid: currentSsid,
    bssid,
    protocol,
    channel,
    band,
    width,
    security,
    signal,
    noise,
    snr,
    txRate,
    macRandomised,
    countryCode,
    nearbyNetworks,
  };
}

/**
 * Fallback: parse networksetup -getairportnetwork output.
 * Only gives SSID; other fields will be defaults.
 */
export function parseNetworksetup(output: string): Partial<WifiResult> {
  // "Current Wi-Fi Network: MySSID"
  const match = output.match(/Current Wi-Fi Network:\s*(.+)/i);
  return { ssid: match ? match[1].trim() : null };
}

// ---------------------------------------------------------------------------
// Linux WiFi helpers
// ---------------------------------------------------------------------------

export function bandFromFrequency(freqMhz: number): string {
  if (freqMhz < 3000) return "2.4GHz";
  if (freqMhz < 5925) return "5GHz";
  return "6GHz";
}

export function channelFromFrequency(freqMhz: number): number {
  if (freqMhz >= 2412 && freqMhz <= 2484) {
    if (freqMhz === 2484) return 14;
    return (freqMhz - 2407) / 5;
  }
  if (freqMhz >= 5170 && freqMhz <= 5895) {
    return (freqMhz - 5000) / 5;
  }
  if (freqMhz >= 5955 && freqMhz <= 7115) {
    return (freqMhz - 5950) / 5;
  }
  return 0;
}

/**
 * NetworkManager reports signal as a 0-100 percentage, from two different
 * linear maps. The connected AP is refreshed from nl80211
 * (`nl80211_xbm_to_percent`: dBm clamped to [-90, -20], pct = dBm + 120);
 * scan-list entries come from wpa_supplicant (`nm_wifi_utils_level_to_quality`:
 * dBm clamped to [-100, -40], pct = 100 - (-40 - dBm) / 0.6). Invert the
 * right one so stored signal fields are dBm. NaN (no reading) stays 0.
 */
export function nmcliPercentToDbm(percent: number, source: "link" | "scan" = "scan"): number {
  if (!Number.isFinite(percent)) return 0;
  const pct = Math.max(0, Math.min(100, Math.round(percent)));
  if (source === "link") return Math.max(-90, pct - 120);
  return Math.round(-40 - 0.6 * (100 - pct));
}

/**
 * Negotiated tx bitrate in Mbit/s from NetworkManager's
 * Device.Wireless.Bitrate (kbit/s) over D-Bus, readable without root. nmcli's
 * RATE column is the AP's maximum advertised rate, not the link rate.
 */
export function parseBusctlBitrate(output: string): number {
  const m = output.match(/^u\s+(\d+)/m);
  return m ? Math.round(parseInt(m[1], 10) / 100) / 10 : 0;
}

async function nmLinkBitrate(iface: string): Promise<number> {
  const dev = await runAsync("busctl", [
    "call", "org.freedesktop.NetworkManager", "/org/freedesktop/NetworkManager",
    "org.freedesktop.NetworkManager", "GetDeviceByIpIface", "s", iface,
  ]);
  const path = dev.stdout.match(/^o\s+"([^"]+)"/m)?.[1];
  if (dev.exitCode !== 0 || !path) return 0;
  const rate = await runAsync("busctl", [
    "get-property", "org.freedesktop.NetworkManager", path,
    "org.freedesktop.NetworkManager.Device.Wireless", "Bitrate",
  ]);
  return rate.exitCode === 0 ? parseBusctlBitrate(rate.stdout) : 0;
}

/** Split one `nmcli -t` line, honouring `\:` and `\\` escapes. */
export function splitNmcliTerse(line: string): string[] {
  const fields: string[] = [];
  let cur = "";
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === "\\" && i + 1 < line.length) {
      cur += line[++i];
    } else if (ch === ":") {
      fields.push(cur);
      cur = "";
    } else {
      cur += ch;
    }
  }
  fields.push(cur);
  return fields;
}

export const NMCLI_WIFI_FIELDS = "IN-USE,DEVICE,SSID,BSSID,CHAN,FREQ,RATE,SIGNAL,SECURITY";
/** BANDWIDTH needs NetworkManager >= 1.44; older nmcli rejects the field list. */
export const NMCLI_WIFI_FIELDS_WITH_WIDTH = `${NMCLI_WIFI_FIELDS},BANDWIDTH`;

export interface NmcliWifiRow {
  inUse: boolean;
  /** The Wi-Fi device that saw this AP. */
  device: string;
  ssid: string | null;
  bssid: string;
  channel: number;
  freqMhz: number;
  /** The AP's maximum advertised rate, not the negotiated link rate. */
  maxRateMbps: number;
  signalDbm: number;
  security: string;
  /** e.g. "80MHz"; undefined when nmcli did not report it. */
  width?: string;
}

/** Parse `nmcli -t -f ${NMCLI_WIFI_FIELDS} device wifi list` output. */
export function parseNmcliWifiList(output: string): NmcliWifiRow[] {
  const rows: NmcliWifiRow[] = [];
  for (const line of output.split("\n")) {
    if (!line.trim()) continue;
    const f = splitNmcliTerse(line);
    if (f.length < 9) continue;
    const [inUse, device, ssid, bssid, chan, freq, rate, signal, sec, bandwidth] = f;
    const widthMhz = bandwidth ? parseInt(bandwidth, 10) : NaN;
    const isInUse = inUse.trim() === "*";
    rows.push({
      inUse: isInUse,
      device,
      ssid: ssid || null,
      bssid: bssid.trim(),
      channel: parseInt(chan, 10) || 0,
      freqMhz: parseInt(freq, 10) || 0,
      maxRateMbps: parseFloat(rate) || 0,
      signalDbm: nmcliPercentToDbm(parseInt(signal, 10), isInUse ? "link" : "scan"),
      // nmcli prints an empty SECURITY field for open networks.
      security: normaliseSecurity(sec === "" ? "Open" : sec),
      ...(widthMhz > 0 ? { width: `${widthMhz}MHz` } : {}),
    });
  }
  return rows;
}

function isLocallyAdministeredMac(mac: string): boolean {
  const firstOctet = parseInt(mac.split(":")[0], 16);
  return (firstOctet & 0x02) !== 0;
}

async function scanWifiLinux(iface: string): Promise<WifiResult> {
  const defaults = emptyWifiResult();

  // Current connection info via iw dev <iface> link
  let ssid: string | null = null;
  let bssid = "";
  let signal = 0;
  let frequency = 0;
  let txRate = 0;

  const linkResult = await runAsync("iw", ["dev", iface, "link"]);
  if (linkResult.exitCode === 0 && !linkResult.stdout.includes("Not connected")) {
    const bssidMatch = linkResult.stdout.match(/Connected to ([0-9a-f:]+)/i);
    if (bssidMatch) bssid = bssidMatch[1];

    const ssidMatch = linkResult.stdout.match(/SSID:\s*(.+)/);
    if (ssidMatch) ssid = ssidMatch[1].trim();

    const freqMatch = linkResult.stdout.match(/freq:\s*(\d+)/);
    if (freqMatch) frequency = parseInt(freqMatch[1], 10);

    const signalMatch = linkResult.stdout.match(/signal:\s*(-?\d+)/);
    if (signalMatch) signal = parseInt(signalMatch[1], 10);

    const txMatch = linkResult.stdout.match(/tx bitrate:\s*([\d.]+)/);
    if (txMatch) txRate = parseFloat(txMatch[1]);
  }

  // MAC randomisation check
  const linkShowResult = await runAsync("ip", ["link", "show", iface]);
  let macRandomised = false;
  const macShowMatch = linkShowResult.stdout.match(
    /link\/ether\s+([0-9a-f:]+)/i
  );
  if (macShowMatch) {
    macRandomised = isLocallyAdministeredMac(macShowMatch[1]);
  }

  // Nearby networks and security via nmcli (unprivileged). nmcli also
  // reports the in-use network, which stands in for `iw` when it is absent.
  let security = "Unknown";
  const nearbyNetworks: NearbyNetwork[] = [];

  // `iface` is the default-route interface, which is not the Wi-Fi card
  // behind a VPN, dock or Ethernet (nmcli then exits 10), so fall back to
  // all Wi-Fi devices; and to the pre-1.44 field list without BANDWIDTH.
  const attempts: string[][] = [
    [NMCLI_WIFI_FIELDS_WITH_WIDTH, "ifname", iface],
    [NMCLI_WIFI_FIELDS_WITH_WIDTH],
    [NMCLI_WIFI_FIELDS, "ifname", iface],
    [NMCLI_WIFI_FIELDS],
  ];
  let nmcliResult = { exitCode: 1, stdout: "", stderr: "" } as Awaited<ReturnType<typeof runAsync>>;
  for (const [fields, ...scope] of attempts) {
    nmcliResult = await runAsync("nmcli", ["-t", "-f", fields, "device", "wifi", "list", ...scope]);
    if (nmcliResult.exitCode === 0) break;
  }
  let width: string | undefined;

  if (nmcliResult.exitCode === 0 && nmcliResult.stdout.length > 0) {
    const rows = parseNmcliWifiList(nmcliResult.stdout);
    const current =
      rows.find((r) => r.inUse) ??
      rows.find((r) => r.ssid === ssid && r.bssid.toLowerCase() === bssid.toLowerCase());
    if (current) {
      security = current.security;
      width = current.width;
      if (!bssid) {
        ssid = current.ssid;
        bssid = current.bssid;
        frequency = current.freqMhz;
        signal = current.signalDbm;
        txRate = await nmLinkBitrate(current.device || iface);
      }
    }
    for (const row of rows) {
      if (row === current || !row.ssid) continue;
      nearbyNetworks.push({
        ssid: row.ssid,
        bssid: row.bssid || undefined,
        security: row.security,
        protocol: "Unknown",
        channel: row.channel,
        signal: row.signalDbm,
        noise: 0,
      });
    }
  } else {
    // Fallback: try iw scan (may need sudo, fail gracefully)
    const scanResult = await runAsync("iw", ["dev", iface, "scan"]);
    if (scanResult.exitCode === 0) {
      const blocks = scanResult.stdout.split(/^BSS /m);
      for (const block of blocks) {
        if (!block.trim()) continue;
        const bssidScan = block.match(/^([0-9a-f:]+)/i)?.[1] || undefined;
        const ssidScan = block.match(/SSID:\s*(.+)/)?.[1]?.trim() || null;
        const freqScan = block.match(/freq:\s*(\d+)/);
        const signalScan = block.match(/signal:\s*(-?[\d.]+)/);
        const chanScan = freqScan
          ? channelFromFrequency(parseInt(freqScan[1], 10))
          : 0;

        if (bssidScan?.toLowerCase() === bssid.toLowerCase()) {
          // Current network — extract security
          if (block.includes("RSN:")) security = "WPA2";
          if (block.includes("WPA:")) security = security === "WPA2" ? "WPA/WPA2" : "WPA";
          if (!block.includes("RSN:") && !block.includes("WPA:")) security = "Open";
        } else if (ssidScan) {
          let netSec = "Open";
          if (block.includes("RSN:")) netSec = "WPA2";
          if (block.includes("WPA:")) netSec = netSec === "WPA2" ? "WPA/WPA2" : "WPA";

          nearbyNetworks.push({
            ssid: ssidScan,
            bssid: bssidScan,
            security: netSec,
            protocol: "Unknown",
            channel: chanScan,
            signal: signalScan ? parseFloat(signalScan[1]) : 0,
            noise: 0,
          });
        }
      }
    }
  }

  const channel = frequency ? channelFromFrequency(frequency) : 0;
  const band = frequency ? bandFromFrequency(frequency) : "unknown";

  return {
    ...defaults,
    ssid,
    bssid,
    protocol: "Unknown",
    channel,
    band,
    ...(width ? { width } : {}),
    security,
    signal,
    noise: 0,
    snr: 0,
    txRate,
    macRandomised,
    nearbyNetworks,
  };
}

// ---------------------------------------------------------------------------
// Main export
// ---------------------------------------------------------------------------

/**
 * Scan the current Wi-Fi connection. `iface` comes from the scan bootstrap;
 * standalone callers (e.g. the rf command) let it be detected.
 */
export async function scanWifi(iface?: string): Promise<WifiResult> {
  iface ??= (await detectWifiInterface()).iface;
  if (process.platform === "linux") {
    return scanWifiLinux(iface);
  }

  const defaults = emptyWifiResult();

  const profilerResult = await runAsync(bin("system_profiler"), ["SPAirPortDataType"]);
  if (profilerResult.exitCode === 0 && profilerResult.stdout.length > 0) {
    try {
      return parseSystemProfiler(profilerResult.stdout);
    } catch {
      // fall through to networksetup fallback
    }
  }

  // Fallback: networksetup
  const nsResult = await runAsync(bin("networksetup"), ["-getairportnetwork", iface]);
  if (nsResult.exitCode === 0 && nsResult.stdout.length > 0) {
    const partial = parseNetworksetup(nsResult.stdout);
    return { ...defaults, ...partial };
  }

  return defaults;
}
