import { z } from "zod";

export const ToolTier = z.enum(["preferred", "fallback", "minimal"]);
export type ToolTier = z.infer<typeof ToolTier>;

export const ResolvedTool = z.object({
  name: z.string(),
  path: z.string(),
  tier: ToolTier,
});
export type ResolvedTool = z.infer<typeof ResolvedTool>;

/**
 * How the latency figures were measured. An ICMP echo (the CLI's ping path)
 * and an HTTPS HEAD round-trip (the Android companion's probe) have very
 * different healthy baselines (~15 ms vs ~100–400 ms), so consumers must
 * threshold and colour by method. Absent means "icmp-ping" — every record
 * predating this field came from the CLI's ping path.
 */
export const LatencyMethod = z.enum(["icmp-ping", "https-rtt"]);
export type LatencyMethod = z.infer<typeof LatencyMethod>;

const NearbyNetwork = z.object({
  ssid: z.string().nullable(),
  bssid: z.string().optional(),
  security: z.string(),
  protocol: z.string(),
  channel: z.number(),
  signal: z.number(),
  noise: z.number(),
});

const Host = z.object({
  ip: z.string(),
  mac: z.string(),
  vendor: z.string().optional(),
  hostname: z.string().optional(),
  ports: z
    .array(
      z.object({
        port: z.number(),
        service: z.string(),
        state: z.string(),
      })
    )
    .optional(),
  deviceType: z.string().optional(),
  isCamera: z.boolean().optional(),
  cameraIndicators: z.array(z.string()).optional(),
});

const LocalService = z.object({
  port: z.number(),
  process: z.string(),
  bindAddress: z.string(),
  exposedToNetwork: z.boolean(),
});

const TopDestination = z.object({
  ip: z.string(),
  count: z.number(),
  reverseDns: z.string().optional(),
});

export const NetworkScanResult = z.object({
  meta: z.object({
    scanId: z.string(),
    timestamp: z.string(),
    duration: z.number(),
    hostname: z.string(),
    // "android" and "sensor" are imported companion sources (see
    // android-import.ts); the rest are hosts the CLI itself scanned from.
    platform: z.enum(["darwin", "linux", "win32", "android", "sensor"]),
    // Set when the scan does not carry the full CLI shape — e.g. imported
    // from the Android companion or the headless sensor, which can only
    // observe a subset of fields.
    partial: z.boolean().optional(),
    toolchain: z.record(z.string(), z.string().nullable()),
  }),

  wifi: z.object({
    ssid: z.string().nullable(),
    bssid: z.string(),
    protocol: z.string(),
    channel: z.number(),
    band: z.string(),
    width: z.string(),
    security: z.string(),
    signal: z.number(),
    noise: z.number(),
    snr: z.number(),
    txRate: z.number(),
    macRandomised: z.boolean(),
    countryCode: z.string(),
    nearbyNetworks: z.array(NearbyNetwork),
  }),

  network: z.object({
    interface: z.string(),
    ip: z.string(),
    subnet: z.string(),
    gateway: z.object({
      ip: z.string(),
      mac: z.string(),
      vendor: z.string().optional(),
    }),
    topology: z.object({
      doubleNat: z.boolean(),
      hops: z.array(
        z.object({
          ip: z.string(),
          hostname: z.string().optional(),
          latencyMs: z.number(),
        })
      ),
    }),
    dns: z.object({
      servers: z.array(z.string()),
      anomalies: z.array(z.string()),
      dnssecSupported: z.boolean(),
      dohDotEnabled: z.boolean(),
      /**
       * How the system resolver encrypts upstream queries, when it can be
       * read (systemd-resolved). Absent: only the macOS IP heuristic ran.
       * "enforced" = strict DoT/DoH; "opportunistic" = tries TLS but falls
       * back to plaintext without authenticating the server.
       */
      encryption: z
        .object({
          mode: z.enum(["enforced", "opportunistic", "off"]),
          source: z.string(),
        })
        .optional(),
      hijackTestResult: z.enum(["clean", "intercepted", "unknown"]),
    }),
    hosts: z.array(Host),
  }),

  localServices: z.array(LocalService),

  security: z.object({
    firewall: z.object({
      /** null when the state could not be read (e.g. Linux without root). */
      enabled: z.boolean().nullable(),
      stealthMode: z.boolean(),
      autoAllowSigned: z.boolean(),
      autoAllowDownloaded: z.boolean(),
      /** Which firewall answered, e.g. "ufw", "firewalld", "nftables". */
      backend: z.string().optional(),
    }),
    vpn: z.object({
      installed: z.boolean(),
      active: z.boolean(),
      provider: z.string().optional(),
      /** false for a mesh/split tunnel that does not carry the default route. */
      fullTunnel: z.boolean().optional(),
    }),
    proxy: z.object({
      enabled: z.boolean(),
      server: z.string().optional(),
      port: z.number().optional(),
    }),
    kernelParams: z.object({
      ipForwarding: z.boolean(),
      icmpRedirects: z.boolean(),
    }),
    clientIsolation: z.boolean().nullable(),
  }),

  traffic: z
    .object({
      capturedPackets: z.number(),
      durationSeconds: z.number(),
      protocols: z.record(z.string(), z.number()),
      unencrypted: z.array(
        z.object({ dest: z.string(), port: z.number(), protocol: z.string() })
      ),
      dnsQueries: z.array(
        z.object({
          domain: z.string(),
          server: z.string(),
          dnssec: z.boolean(),
        })
      ),
      mdnsLeaks: z.array(
        z.object({ service: z.string(), host: z.string() })
      ),
    })
    .optional(),

  connections: z.object({
    established: z.number(),
    listening: z.number(),
    timeWait: z.number(),
    topDestinations: z.array(TopDestination),
  }),

  hiddenDevices: z
    .object({
      suspectedCameras: z.array(Host),
      unknownDevices: z.array(Host),
      indicators: z.array(z.string()),
    })
    .optional(),

  intrusionIndicators: z
    .object({
      arpAnomalies: z.array(
        z.object({
          type: z.string(),
          detail: z.string(),
          severity: z.enum(["high", "medium", "low"]),
        })
      ),
      suspiciousHosts: z.array(
        z.object({
          ip: z.string(),
          mac: z.string(),
          reason: z.string(),
          severity: z.enum(["high", "medium", "low"]),
        })
      ),
      scanDetection: z.array(
        z.object({
          source: z.string(),
          type: z.string(),
          detail: z.string(),
        })
      ),
    })
    .optional(),

  deauthDetection: z
    .object({
      detected: z.boolean(),
      frameCount: z.number(),
      sources: z.array(
        z.object({
          mac: z.string(),
          count: z.number(),
        })
      ),
      method: z.enum(["system-logs", "monitor-mode"]),
      duration: z.number(),
    })
    .optional(),

  // Every sub-section of `speed` is optional so partial sources (the Android
  // companion's always-on latency probe and its opt-in download-only speed
  // test) can degrade to absent rather than zero-fill — the same convention
  // as the optional top-level sections above. The latency sub-fields are
  // individually optional for the same reason: the phone only measures
  // `internetMs`. The CLI's own speed scanner still populates everything.
  speed: z
    .object({
      latency: z
        .object({
          gatewayMs: z.number().optional(),
          internetMs: z.number().optional(),
          dnsResolutionMs: z.number().optional(),
          method: LatencyMethod.optional(),
        })
        // An empty latency object would defeat the degrade-to-absent
        // convention (sections are omitted, never left as empty husks).
        // `method` is an annotation, not a measurement — it doesn't count,
        // but any measurement field added later does, without touching this.
        .refine(
          (l) =>
            Object.entries(l).some(
              ([key, value]) => key !== "method" && value !== undefined
            ),
          {
            message: "latency must carry at least one measurement",
          }
        )
        .optional(),
      jitter: z
        .object({
          gatewayMs: z.number(),
          internetMs: z.number(),
        })
        .optional(),
      download: z
        .object({
          speedMbps: z.number(),
          bytesTransferred: z.number(),
          durationMs: z.number(),
          testUrl: z.string(),
        })
        .optional(),
      upload: z
        .object({
          speedMbps: z.number(),
          bytesTransferred: z.number(),
          durationMs: z.number(),
          testUrl: z.string(),
        })
        .optional(),
      packetLoss: z
        .object({
          gatewayPercent: z.number(),
          internetPercent: z.number(),
        })
        .optional(),
      wifiLinkRate: z.number().optional(),
      effectiveUtilisation: z.number().optional(),
      rating: z.enum(["excellent", "good", "fair", "poor", "unusable"]).optional(),
    })
    // Same convention one level up: a `speed` section with no measurements at
    // all should have been omitted by its producer, not left as `{}`.
    .refine((sp) => Object.values(sp).some((v) => v !== undefined), {
      message: "speed must carry at least one measurement",
    })
    .optional(),
});

export type NetworkScanResult = z.infer<typeof NetworkScanResult>;
export type Host = z.infer<typeof Host>;
export type NearbyNetwork = z.infer<typeof NearbyNetwork>;
