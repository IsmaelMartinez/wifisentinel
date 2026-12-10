import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { cleanServer, decideLinuxDnsEncryption, parseResolvectlStatus } from "../../src/collector/scanners/dns.scanner.js";
import { analyseAsPrivacy } from "../../src/analyser/personas/privacy.js";
import { scoreCisWireless } from "../../src/analyser/standards/cis-wireless.js";
import { noisyScan } from "../analyser/fixtures.js";

// Anonymised `resolvectl status` (systemd 255): global upstreams set in
// resolved.conf, a Wi-Fi link, and a Tailscale-style split-DNS link.
const GLOBAL_PLAIN = `Global
         Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
  resolv.conf mode: stub
Current DNS Server: 192.0.2.53
       DNS Servers: 192.0.2.53 198.51.100.53 2001:db8::53
        DNS Domain: ~.

Link 2 (wlp2s0)
    Current Scopes: none
         Protocols: -DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported

Link 4 (tailscale0)
    Current Scopes: DNS
         Protocols: -DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
Current DNS Server: 100.100.100.100
       DNS Servers: 100.100.100.100
        DNS Domain: example.ts.net ~0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa
`;

const GLOBAL_STRICT = GLOBAL_PLAIN.replace(
  "-LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported\n  resolv.conf",
  "-LLMNR -mDNS +DNSOverTLS DNSSEC=no/unsupported\n  resolv.conf",
).replace("DNS Servers: 192.0.2.53 198.51.100.53", "DNS Servers: 192.0.2.53#dns.example 198.51.100.53#dns.example");

const DHCP_LINK_OPPORTUNISTIC = `Global
         Protocols: -LLMNR -mDNS +DNSOverTLS=opportunistic DNSSEC=no/unsupported
  resolv.conf mode: stub

Link 3 (wlp2s0)
    Current Scopes: DNS
         Protocols: +DefaultRoute -LLMNR -mDNS +DNSOverTLS=opportunistic DNSSEC=no/unsupported
Current DNS Server: 192.168.1.1
       DNS Servers: 192.168.1.1
`;

const LEGACY = `Global
       LLMNR setting: no
DNSOverTLS setting: yes
  DNS Servers: 192.0.2.53
`;

describe("parseResolvectlStatus (#310)", () => {
  it("reports global upstreams and ignores split-DNS links without DefaultRoute", () => {
    assert.deepEqual(parseResolvectlStatus(GLOBAL_PLAIN), {
      servers: ["192.0.2.53", "198.51.100.53", "2001:db8::53"],
      mode: "off",
    });
  });

  it("detects strict DNS over TLS and strips the #SNI suffix", () => {
    const r = parseResolvectlStatus(GLOBAL_STRICT);
    assert.equal(r?.mode, "enforced");
    assert.deepEqual(r?.servers.slice(0, 2), ["192.0.2.53", "198.51.100.53"]);
  });

  it("reads opportunistic mode from a DHCP-provided default-route link", () => {
    assert.deepEqual(parseResolvectlStatus(DHCP_LINK_OPPORTUNISTIC), { servers: ["192.168.1.1"], mode: "opportunistic" });
  });

  it("supports the pre-247 'DNSOverTLS setting:' format", () => {
    assert.equal(parseResolvectlStatus(LEGACY)?.mode, "enforced");
  });

  it("returns null when resolved carries no servers", () => {
    assert.equal(parseResolvectlStatus("Global\n  Protocols: -LLMNR -mDNS -DNSOverTLS\n"), null);
  });
});

// systemd 245 (Ubuntu 20.04): DHCP servers on the link, legacy setting lines.
const SYSTEMD_245 = `Global
       LLMNR setting: no
MulticastDNS setting: no
  DNSOverTLS setting: no
      DNSSEC setting: no

Link 2 (wlp2s0)
      Current Scopes: DNS
DefaultRoute setting: yes
       LLMNR setting: yes
  DNSOverTLS setting: opportunistic
  Current DNS Server: 192.168.1.1
         DNS Servers: 192.168.1.1
`;

const WRAPPED = `Global
         Protocols: -LLMNR -mDNS +DNSOverTLS DNSSEC=no/unsupported
       DNS Servers: [2001:db8::1]:853#dns.example [2001:db8::2]:853#dns.example
                    192.0.2.1:853#dns.example
        DNS Domain: ~.
`;

const FALLBACK_ONLY = `Global
           Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
    resolv.conf mode: stub
Fallback DNS Servers: 192.0.2.1#dns.example 2001:db8::1#dns.example

Link 2 (wlp2s0)
           Protocols: +DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
`;

describe("resolvectl review follow-ups", () => {
  it("reads systemd 245 link sections with 'DefaultRoute setting: yes'", () => {
    assert.deepEqual(parseResolvectlStatus(SYSTEMD_245), { servers: ["192.168.1.1"], mode: "opportunistic" });
  });

  it("collects wrapped server lists and strips ports", () => {
    assert.deepEqual(parseResolvectlStatus(WRAPPED)?.servers, ["2001:db8::1", "2001:db8::2", "192.0.2.1"]);
    assert.equal(cleanServer("[fe80::1%eth0]:53"), "fe80::1");
    assert.equal(cleanServer("fe80::1%eth0"), "fe80::1");
  });

  it("uses fallback servers when none are configured", () => {
    assert.deepEqual(parseResolvectlStatus(FALLBACK_ONLY), { servers: ["192.0.2.1", "2001:db8::1"], mode: "off" });
  });

  it("ignores resolved when resolv.conf bypasses its stub", () => {
    const strict = { servers: ["192.0.2.53"], mode: "enforced" as const };
    assert.equal(decideLinuxDnsEncryption(["127.0.0.53"], strict).encryption?.mode, "enforced");
    const bypass = decideLinuxDnsEncryption(["192.168.1.1"], strict);
    assert.equal(bypass.encryption?.mode, "off");
    assert.equal(bypass.upstreams, undefined);
    assert.deepEqual(decideLinuxDnsEncryption(["127.0.0.1"], strict), {});
  });
});

describe("DNS encryption findings (#310)", () => {
  function scanWith(mode: "enforced" | "opportunistic" | "off") {
    const scan = noisyScan();
    scan.meta.platform = "linux";
    scan.network.dns = { ...scan.network.dns, dohDotEnabled: mode === "enforced", encryption: { mode, source: "systemd-resolved" } };
    return scan;
  }
  const cis = (scan: ReturnType<typeof noisyScan>) => scoreCisWireless(scan).findings.find((f) => f.id === "CIS-W-4.3");
  const ids = (scan: ReturnType<typeof noisyScan>) => analyseAsPrivacy(scan).insights.map((i) => i.id);

  it("passes when DoT is enforced", () => {
    assert.equal(cis(scanWith("enforced"))?.status, "pass");
    assert.ok(!ids(scanWith("enforced")).some((id) => id.startsWith("pr-dns-not") || id === "pr-dns-opportunistic"));
  });

  it("is partial with a downgrade warning when opportunistic", () => {
    assert.equal(cis(scanWith("opportunistic"))?.status, "partial");
    assert.ok(ids(scanWith("opportunistic")).includes("pr-dns-opportunistic"));
    assert.ok(!ids(scanWith("opportunistic")).includes("pr-dns-not-encrypted"));
  });

  it("fails with resolved evidence and Linux instructions when off", () => {
    const finding = cis(scanWith("off"));
    assert.equal(finding?.status, "fail");
    assert.match(finding?.evidence ?? "", /DNS over TLS: off \(systemd-resolved\)/);
    assert.match(finding?.recommendation ?? "", /DNSOverTLS=yes/);
  });
});
