import { readFileSync } from "node:fs";
import chalk from "chalk";
import type { Command } from "commander";
import {
  AndroidScanImport,
  COMPANION_PLATFORMS,
  androidImportToScanResult,
} from "../collector/android-import.js";
import { saveScan } from "../store/index.js";
import { scoreAllStandards } from "../analyser/standards/index.js";
import { analyseAllPersonas } from "../analyser/personas/index.js";

export function registerImportCommand(program: Command): void {
  program
    .command("import")
    .description(
      "Import a scan exported by the Android companion app or a headless sensor"
    )
    .argument("<path>", "Path to the exported JSON file")
    .option(
      "--source <name>",
      "Expected source of the export ('android' or 'sensor'); read from the file when omitted"
    )
    .action((path: string, opts: { source?: string }) => {
      const supported: readonly string[] = COMPANION_PLATFORMS;
      if (opts.source !== undefined && !supported.includes(opts.source)) {
        console.error(
          chalk.red(
            `Unsupported import source "${opts.source}". Supported sources: ${supported.join(", ")}.`
          )
        );
        process.exit(1);
      }

      let raw: unknown;
      try {
        raw = JSON.parse(readFileSync(path, "utf-8"));
      } catch (err) {
        console.error(
          chalk.red(`Could not read or parse "${path}": ${(err as Error).message}`)
        );
        process.exit(1);
      }

      const parsed = AndroidScanImport.safeParse(raw);
      if (!parsed.success) {
        console.error(
          chalk.red(
            `Import file is not a valid ${opts.source ?? "companion"} scan export:`
          )
        );
        for (const issue of parsed.error.issues) {
          const where = issue.path.join(".") || "(root)";
          console.error(chalk.dim(`  • ${where}: ${issue.message}`));
        }
        process.exit(1);
      }

      const source = parsed.data.meta.platform;
      if (opts.source !== undefined && opts.source !== source) {
        console.error(
          chalk.red(
            `Import file is a "${source}" export, but --source ${opts.source} was given.`
          )
        );
        process.exit(1);
      }

      const result = androidImportToScanResult(parsed.data);
      const compliance = scoreAllStandards(result);
      const analysis = analyseAllPersonas(result);
      saveScan(result, compliance, analysis);

      // A nearby-only survey (scanned while disconnected, or with the connected
      // AP redacted) has no SSID — surface the nearby count instead so the
      // import still reports something meaningful.
      const nearbyCount = result.wifi.nearbyNetworks.length;
      const label = result.wifi.ssid
        ? ` (${result.wifi.ssid})`
        : nearbyCount > 0
          ? ` (${nearbyCount} nearby network${nearbyCount === 1 ? "" : "s"})`
          : "";
      console.log(
        chalk.green("✓") +
          ` Imported ${source === "android" ? "Android" : source} scan ${chalk.bold(result.meta.scanId.slice(0, 8))}` +
          label +
          "."
      );
      console.log(
        chalk.dim(
          "  Flagged as a partial scan. View it with 'wifisentinel history'."
        )
      );
    });
}
