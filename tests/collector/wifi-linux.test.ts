import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  bandFromFrequency,
  channelFromFrequency,
  nmcliPercentToDbm,
  parseBusctlBitrate,
  parseNmcliWifiList,
  splitNmcliTerse,
} from "../../src/collector/scanners/wifi.scanner.js";

// Anonymised `nmcli -t -f IN-USE,SSID,BSSID,CHAN,FREQ,RATE,SIGNAL,SECURITY,BANDWIDTH
// device wifi list` output (NetworkManager 1.46).
const NMCLI = [
  " :wlp2s0:HomeNet:02\\:00\\:00\\:00\\:00\\:01:12:2467 MHz:270 Mbit/s:100:WPA2 WPA3:20 MHz",
  "*:wlp2s0:HomeNet:02\\:00\\:00\\:00\\:00\\:02:36:5180 MHz:540 Mbit/s:82:WPA2 WPA3:160 MHz",
  " :wlp2s0:Cafe\\:Guest:02\\:00\\:00\\:00\\:00\\:03:6:2437 MHz:195 Mbit/s:57::20 MHz",
  " :wlp2s0::02\\:00\\:00\\:00\\:00\\:04:36:5180 MHz:540 Mbit/s:22:WPA2:80 MHz",
].join("\n");

describe("splitNmcliTerse", () => {
  it("unescapes colons and backslashes", () => {
    assert.deepEqual(splitNmcliTerse("a\\:b:c\\\\d:"), ["a:b", "c\\d", ""]);
  });
});

describe("nmcliPercentToDbm", () => {
  it("inverts the nl80211 map for the connected AP", () => {
    assert.equal(nmcliPercentToDbm(100, "link"), -20);
    assert.equal(nmcliPercentToDbm(82, "link"), -38);
    assert.equal(nmcliPercentToDbm(30, "link"), -90);
    assert.equal(nmcliPercentToDbm(10, "link"), -90);
  });
  it("inverts the wpa_supplicant map for scan-list entries", () => {
    assert.equal(nmcliPercentToDbm(100, "scan"), -40);
    assert.equal(nmcliPercentToDbm(50, "scan"), -70);
    assert.equal(nmcliPercentToDbm(22, "scan"), -87);
    assert.equal(nmcliPercentToDbm(0, "scan"), -100);
  });
  it("returns the 0 no-reading sentinel only for a missing value", () => {
    assert.equal(nmcliPercentToDbm(NaN), 0);
  });
});

describe("parseBusctlBitrate", () => {
  it("converts NetworkManager's kbit/s Bitrate property to Mbit/s", () => {
    assert.equal(parseBusctlBitrate("u 137600\n"), 137.6);
    assert.equal(parseBusctlBitrate(""), 0);
  });
});

describe("parseNmcliWifiList", () => {
  const rows = parseNmcliWifiList(NMCLI);

  it("finds the in-use network with dBm signal, rate and width", () => {
    const current = rows.find((r) => r.inUse);
    assert.ok(current);
    assert.equal(current.ssid, "HomeNet");
    assert.equal(current.bssid, "02:00:00:00:00:02");
    assert.equal(current.freqMhz, 5180);
    assert.equal(current.device, "wlp2s0");
    assert.equal(current.maxRateMbps, 540);
    assert.equal(current.signalDbm, -38);
    assert.equal(current.width, "160MHz");
    assert.match(current.security, /WPA3/);
  });

  it("treats an empty SECURITY field as open and keeps escaped SSIDs", () => {
    const cafe = rows.find((r) => r.ssid === "Cafe:Guest");
    assert.ok(cafe);
    assert.equal(cafe.security, "Open");
    assert.equal(cafe.inUse, false);
  });

  it("maps hidden SSIDs to null and converts low scan-list percentages", () => {
    assert.equal(rows[3].ssid, null);
    assert.equal(rows[3].signalDbm, -87);
    assert.equal(rows[0].signalDbm, -40);
  });

  it("parses output without the BANDWIDTH column (NetworkManager < 1.44)", () => {
    const old = parseNmcliWifiList("*:wlp2s0:HomeNet:02\\:00\\:00\\:00\\:00\\:02:36:5180 MHz:540 Mbit/s:82:WPA2");
    assert.equal(old.length, 1);
    assert.equal(old[0].width, undefined);
  });
});

describe("frequency helpers", () => {
  it("covers 2.4, 5 (incl. upper UNII) and 6 GHz", () => {
    assert.equal(channelFromFrequency(2437), 6);
    assert.equal(channelFromFrequency(5180), 36);
    assert.equal(channelFromFrequency(5885), 177);
    assert.equal(channelFromFrequency(5955), 1);
    assert.equal(bandFromFrequency(5885), "5GHz");
    assert.equal(bandFromFrequency(5955), "6GHz");
  });
});
