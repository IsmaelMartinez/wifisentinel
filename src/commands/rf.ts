// src/commands/rf.ts
import chalk from "chalk";
import type { Command } from "commander";
import { parsePositiveInt } from "./options.js";
import { scanWifi } from "../collector/scanners/wifi.scanner.js";
import { sanitiseDeep } from "../collector/sanitise.js";
import { analyseRF } from "../analyser/rf/index.js";
import { renderRFReport } from "../reporter/rf.reporter.js";
import { loadScan, loadScans, listScans, type IndexEntry } from "../store/index.js";
import { largestSource, partialTrendNote, sourceCell, splitBySource } from "../store/source.js";
import { pad } from "../reporter/render-helpers.js";

interface TrendScan {
  meta: { platform: string; partial?: boolean };
  wifi: { signal: number; snr: number; txRate: number; channel: number; nearbyNetworks: { length: number } };
}

function renderSignalTrend(entries: IndexEntry[], scans: TrendScan[]): string {
  const lines: string[] = [];

  lines.push(chalk.bold("  WiFi Signal Trends"));
  lines.push("");

  const header =
    pad(chalk.bold("DATE"), 16) +
    pad(chalk.bold("SIGNAL"), 9) +
    pad(chalk.bold("SNR"), 6) +
    pad(chalk.bold("TX RATE"), 10) +
    pad(chalk.bold("CH"), 5) +
    pad(chalk.bold("NEARBY"), 9) +
    chalk.bold("SOURCE");
  lines.push("  " + header);
  lines.push("  " + chalk.dim("─".repeat(66)));

  // Render oldest first
  for (let i = entries.length - 1; i >= 0; i--) {
    const e = entries[i];
    const s = scans[i];
    const w = s.wifi;
    const date = new Date(e.timestamp).toLocaleDateString("en-GB", {
      month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
    });
    const source = sourceCell(s.meta);
    lines.push("  " +
      pad(chalk.dim(date), 16) +
      pad(String(w.signal), 9) +
      pad(String(w.snr), 6) +
      pad(w.txRate + " Mbps", 10) +
      pad(String(w.channel), 5) +
      pad(String(w.nearbyNetworks.length), 9) +
      chalk.dim(source),
    );
  }

  // Summary — compare only scans from the same kind of source. A partial
  // import (Android companion) sees the RF environment through a weaker
  // radio and caps its nearby-AP list at 25, so first/last deltas across a
  // mixed history would measure the source swap, not the network.
  const { full, partial } = splitBySource(scans, (s) => s.meta);
  const comparable = full.length > 0 ? full : largestSource(partial, (s) => s.meta);
  if (comparable.length >= 2) {
    // Both `entries` and `scans` are newest-first here.
    const first = comparable[comparable.length - 1].wifi;
    const last = comparable[0].wifi;
    const signalDir = last.signal > first.signal ? chalk.green("improving") : last.signal < first.signal ? chalk.red("declining") : chalk.yellow("stable");
    const snrDir = last.snr > first.snr ? chalk.green("improving") : last.snr < first.snr ? chalk.red("declining") : chalk.yellow("stable");
    const nearbyDir = last.nearbyNetworks.length > first.nearbyNetworks.length
      ? chalk.yellow("growing")
      : last.nearbyNetworks.length < first.nearbyNetworks.length
        ? chalk.green("shrinking")
        : chalk.dim("stable");

    lines.push("  " + chalk.dim("─".repeat(66)));
    lines.push(`  Signal: ${signalDir}  SNR: ${snrDir}  Nearby APs: ${nearbyDir}`);
    const note = partialTrendNote(full.length, partial.length, comparable.map((s) => s.meta));
    if (note) lines.push(chalk.dim("  " + note));
  } else if (scans.length >= 2 && partial.length > 0) {
    lines.push("  " + chalk.dim("─".repeat(66)));
    lines.push(chalk.dim("  * partial scan (imported) — too few comparable scans for a summary"));
  }

  return lines.join("\n");
}

export function registerRFCommand(program: Command): void {
  program
    .command("rf")
    .description("Analyse WiFi RF environment (channel map, rogue APs)")
    .option("--json", "Output as JSON")
    .option("--compare <scanId>", "Compare against a stored scan")
    .option("--trend", "Show WiFi signal trends over time")
    .option("-n, --limit <count>", "Number of scans for --trend", parsePositiveInt, 10)
    .action(async (opts) => {
      try {
        // Trend mode: read from store, no live scan
        if (opts.trend) {
          const entries = listScans({ limit: opts.limit });
          if (entries.length === 0) {
            console.log(chalk.dim("No scans in history. Run 'wifisentinel scan' first."));
            return;
          }
          const scans = loadScans(entries).map(stored => stored.scan);

          if (opts.json) {
            const data = entries.map((e, i) => ({
              scanId: e.scanId,
              timestamp: e.timestamp,
              platform: scans[i].meta.platform,
              partial: scans[i].meta.partial ?? false,
              signal: scans[i].wifi.signal,
              snr: scans[i].wifi.snr,
              txRate: scans[i].wifi.txRate,
              channel: scans[i].wifi.channel,
              nearbyNetworks: scans[i].wifi.nearbyNetworks.length,
            }));
            console.log(JSON.stringify(data, null, 2));
            return;
          }

          console.log(renderSignalTrend(entries, scans));
          return;
        }

        // Live RF scan. SSIDs come from whoever is broadcasting nearby, so
        // strip terminal control characters before analysis and printing.
        const wifi = sanitiseDeep(await scanWifi());

        let baseline: { wifi: typeof wifi; meta: { scanId: string; timestamp: string } } | undefined;
        if (opts.compare) {
          const stored = loadScan(opts.compare);
          baseline = {
            wifi: stored.scan.wifi,
            meta: { scanId: stored.scan.meta.scanId, timestamp: stored.scan.meta.timestamp },
          };
        }

        const analysis = analyseRF({ wifi }, baseline);

        if (opts.json) {
          console.log(JSON.stringify(analysis, null, 2));
          return;
        }

        console.log("");
        console.log(chalk.bold.cyan("  RF INTELLIGENCE"));
        console.log("");
        console.log(renderRFReport(analysis));
        console.log("");
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : String(err);
        console.error(chalk.red(message));
        process.exit(1);
      }
    });
}
