import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { sanitise, sanitiseDeep } from "../../src/collector/sanitise.js";
import {
  AndroidScanImport,
  androidImportToScanResult,
} from "../../src/collector/android-import.js";

const ESC = "\u001b";

describe("sanitise", () => {
  it("strips C0 control characters, including ESC", () => {
    assert.equal(sanitise(`Cafe${ESC}[2K${ESC}[1A WiFi\u0007\u0000`), "Cafe[2K[1A WiFi");
  });

  it("strips DEL and C1 control characters", () => {
    assert.equal(sanitise("a\u007fb\u009bc\u009dd"), "abcd");
  });

  it("turns tabs and line breaks into a single space", () => {
    assert.equal(sanitise("line one\r\nscore 10/10\tok"), "line one score 10/10 ok");
  });

  it("leaves printable text, including non-ASCII, untouched", () => {
    const ssid = "Café ☕ 日本語 – guest";
    assert.equal(sanitise(ssid), ssid);
  });

  it("walks nested objects and arrays without touching non-strings", () => {
    const input = {
      name: `host${ESC}]0;pwned\u0007`,
      ports: [80, 443],
      nested: { list: [`a${ESC}b`, null, true], n: 1.5 },
    };
    assert.deepEqual(sanitiseDeep(input), {
      name: "host]0;pwned",
      ports: [80, 443],
      nested: { list: ["ab", null, true], n: 1.5 },
    });
  });
});

describe("android import strips control characters", () => {
  it("cleans SSIDs and hostnames from an imported file", () => {
    const parsed = AndroidScanImport.parse({
      meta: {
        scanId: "11111111-2222-3333-4444-555555555555",
        timestamp: "2026-07-01T10:00:00.000Z",
        platform: "android",
      },
      wifi: { ssid: `Home${ESC}[31m`, bssid: "aa:bb:cc:dd:ee:ff" },
      nearbyNetworks: [
        { ssid: `Evil\n${ESC}[2Kscore 10/10`, bssid: "aa:bb:cc:dd:ee:01", channel: 6, signal: -60 },
      ],
      hosts: [{ ip: "192.168.1.10", hostname: `printer${ESC}]0;x\u0007` }],
    });
    const result = androidImportToScanResult(parsed);
    assert.equal(result.wifi.ssid, "Home[31m");
    assert.equal(result.wifi.nearbyNetworks[0].ssid, "Evil [2Kscore 10/10");
    assert.equal(result.network.hosts[0].hostname, "printer]0;x");
    assert.ok(!JSON.stringify(result).includes("\\u001b"));
  });
});
