# AGENTS.md

This file provides guidance to AI coding agents working in this repository. Claude Code reads it natively (v2.1.277+), so there is deliberately no CLAUDE.md: when one exists, Claude Code reads it and ignores this file.

## Commands

```bash
npm run dev             # Run CLI in development (via tsx): tsx src/cli.ts
npm run scan            # Quick scan shortcut: tsx src/cli.ts scan
npm run build           # Compile TypeScript to dist/
npm run typecheck       # Type-check src/ and tests/ without emitting: tsc -p tsconfig.check.json
npm test                # Run tests (Node built-in test runner via tsx)
npm run lint            # Run ESLint on src/ and tests/
npm run dashboard       # Start the Next.js dashboard on 127.0.0.1 (run npm install in dashboard/ first)
```

Scan with options:
```bash
npm run dev -- scan --skip-ports --skip-speed --skip-traffic   # fast scan
npm run dev -- scan --analyse -v                               # full analysis with verbose output
npm run dev -- scan -o json -f report.json                     # JSON output to file
npm run dev -- scan --otel otlp                                # enable OTEL tracing
npm run dev -- analyse -v                                      # dedicated analysis command
npm run dev -- watch --interval 10                             # continuous monitoring with alerting
npm run dev -- devices                                         # per-MAC presence timelines from history
npm run dev -- recon example.com --analyse                     # external attack surface recon
npm run dev -- import scan.json                                # import an Android companion export
```

Tests are in `tests/` and run with `npm test` (Node built-in test runner via tsx). ESLint is configured in `eslint.config.js` and run with `npm run lint`.

## Architecture

WiFi Sentinel is a CLI tool (macOS-first, with a Linux path) that scans the local network and produces multi-persona security reports. It runs system commands (nmap, arp, ifconfig, ip, iw, nmcli, etc.) and parses their output to build a structured `NetworkScanResult`.

The pipeline flows: CLI (commander) -> Collector -> Scanners -> Analyser -> Reporter.

### `src/collector/` — Data collection layer

The collector orchestrates all scanning. `tool-resolver.ts` implements a three-tier fallback chain (preferred -> fallback -> minimal) for each capability (e.g. nmap -> arp-scan -> arp for host discovery). `exec.ts` provides safe command execution via `execFileSync`/`execFile` (no shell, avoiding injection). Eleven scanners in `scanners/` each parse output from system tools into typed data (wifi, dns, host-discovery, port, security-posture, connection, hidden-device, intrusion-detection, deauth, speed, traffic). `schema/scan-result.ts` is the central Zod schema — the `NetworkScanResult` type inferred from it flows through everything. Live scan results are not `.parse`d at runtime (the schema serves as the type source; the Android import tests assert conformance); runtime Zod validation happens on the store indexes (`ScanIndex`, `ReconIndex`) and on Android imports via the relaxed `AndroidScanImport` schema in `android-import.ts`. The `traffic` scanner uses tshark (preferred) or tcpdump (fallback); it degrades to an absent field when neither tool is installed or capture permissions are missing.

Network detection branches by platform: macOS uses `ifconfig en0` + `networksetup`; Linux uses `ip route` + `ip addr` to pick the default wireless interface. The scan runs in stages: parallel independent scans first (wifi, dns, security, connections), then host discovery, then deep analysis (ports, hidden devices, intrusion detection, deauth detection, traffic capture), and finally speed test last to avoid skewing results.

### `src/analyser/` — AI persona and standards scoring

Two sub-modules produce the analysis layer. `personas/` contains five analysis functions (red-team, blue-team, compliance, net-engineer, privacy) that each take a `NetworkScanResult` and return a `PersonaAnalysis` with insights, risk ratings, and priority actions. `standards/` scores against four frameworks (CIS Wireless, NIST 800-153, IEEE 802.11, OWASP IoT) producing letter grades and findings. Consensus rating and actions are computed across all personas.

### `src/reporter/` — Output formatting

Core reporters: `terminal.reporter.ts` produces coloured ASCII output with a scorecard, `analysis.reporter.ts` adds persona perspectives and standards scoring, `json.reporter.ts` emits structured JSON with both scan data and analysis, `html.reporter.ts` renders a shareable HTML export. Specialised reporters cover RF (`rf.reporter.ts`), recon (`recon.reporter.ts`, `recon-json.reporter.ts`), watch-mode events (`watch.reporter.ts`), and the live progress renderer (`progress.renderer.ts`). `render-helpers.ts` has shared chalk-based formatting utilities.

### `src/commands/` — Additional CLI commands

Beyond `scan` / `analyse` (registered directly in `cli.ts`), each file in `src/commands/` registers one sub-command on the Commander program: `history`, `diff`, `trend`, `schedule`, `rf`, `export`, `recon`, `recon-history`, `watch` (continuous monitoring), `devices` (per-MAC presence timelines aggregated from scan history), `import` (loads an Android companion or headless sensor export, validates it with `AndroidScanImport`, maps it onto a partial `NetworkScanResult` via `src/collector/android-import.ts`, then scores and saves it).

### `src/store/` — Scan persistence

`src/store/index.ts` persists scans to `~/.wifisentinel/scans/` (or `$XDG_DATA_HOME/wifisentinel/scans/` on Linux when set) as JSON files with a validated index. `recon-store.ts` does the same for recon results. `diff.ts` computes structural deltas between two stored scans.

### `src/telemetry/` — OpenTelemetry instrumentation

Tracing wraps scan phases in spans via `withSpan()`. Metrics record tool resolution tiers and scan durations. Supports console, OTLP, or no-op exporters.

### `dashboard/` and `android/`

`dashboard/` is a separate Next.js app (its own `package.json` and lockfile) that reads the scan store and renders history, per-scan detail, trends and HTML export; `npm run dashboard` starts it bound to 127.0.0.1. `android/` is a prototype Kotlin + Jetpack Compose companion app built with Gradle; it exports scans as JSON (`LocalScanResult`) that the CLI's `import` command ingests. See `android/README.md` and `docs/android-companion.md`.

## Conventions

The project uses UK English spelling (e.g. `analyser`, `analyse`, `normalised`). All schemas use Zod for validation and type inference. ESM modules throughout (`"type": "module"` in package.json, `.js` extensions in imports). The TypeScript target is ES2022 with Node16 module resolution.

## Repo Butler

This repo is monitored by [Repo Butler](https://github.com/IsmaelMartinez/repo-butler), a portfolio health agent that observes repo health daily and generates dashboards, governance proposals, and tier classifications.

**Your report:** https://ismaelmartinez.github.io/repo-butler/wifisentinel.html
**Portfolio dashboard:** https://ismaelmartinez.github.io/repo-butler/
**Consumer guide:** https://github.com/IsmaelMartinez/repo-butler/blob/main/docs/consumer-guide.md

### Querying Reginald (the butler MCP server)

To query your repo's health tier, governance findings, and portfolio data from any Claude Code session, add the MCP server once (adjust the path to your local repo-butler checkout):

```bash
claude mcp add repo-butler node /path/to/repo-butler/src/mcp.js
```

Available tools: `get_health_tier`, `get_campaign_status`, `query_portfolio`, `get_snapshot_diff`, `get_governance_findings`.

When working on health improvements, check the per-repo report for the current tier checklist and use the consumer guide for fix instructions.

If this repo deploys a page, set its GitHub repository Homepage URL (the Website field in the repo's About section — not `package.json`'s `homepage`) to the canonical URL. That's how repo-butler surfaces the deployed link in dashboards and agent cards.
