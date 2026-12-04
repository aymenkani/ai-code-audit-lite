#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { RULES } from "../src/rules.mjs";
import { SEVERITY_ORDER, scanRepository } from "../src/scanner.mjs";
import { formatJson, formatSarif, formatTerminal } from "../src/formatters.mjs";
import { installLiteSkills } from "../src/installer.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(fs.readFileSync(path.resolve(__dirname, "../package.json"), "utf8"));

function printHelp() {
  console.log(`ai-code-audit-lite v${pkg.version}
Zero-dependency static security scanner & Open-Core Agent Skills for AI-assisted repos.

Usage:
  ai-code-audit scan [path] [options]    Scan a repo or file (default command)
  ai-code-audit init [options]           Install the 2 FREE Agent Skills (Claude/Cursor/Codex/Gemini)
  ai-code-audit list-rules               List all built-in security rules

Scan Options:
  --diff                     Scan only git modified/untracked files
  --json                     Output machine-readable JSON
  --sarif                    Output SARIF 2.1.0 (for GitHub Code Scanning)
  --fail-on <level>          Exit with code 1 if findings >= critical|high|medium|low
  --no-color                 Disable ANSI colors
  --quiet                    Omit upgrade footer in terminal output

Init Options:
  --target <name>            claude | cursor | codex | gemini | agents | all (default: agents)
  --global                   Install into your home directory instead of current repo

General:
  -h, --help                 Show this help message
  -v, --version              Show version

Examples:
  npx ai-code-audit-lite scan .
  npx ai-code-audit-lite scan . --diff --fail-on high
  npx ai-code-audit-lite scan . --sarif > results.sarif
  npx ai-code-audit-lite init --target claude`);
}

function parseArgs(argv) {
  const args = [...argv];
  let cmd = "scan";
  if (args[0] && !args[0].startsWith("-") && ["scan", "init", "list-rules", "help"].includes(args[0])) {
    cmd = args.shift();
  }

  const opts = {
    path: ".",
    diff: false,
    json: false,
    sarif: false,
    failOn: null,
    color: process.stdout.isTTY,
    quiet: false,
    target: "agents",
    globalInstall: false,
    help: false,
    version: false,
  };

  let positionalSet = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "-h" || a === "--help") opts.help = true;
    else if (a === "-v" || a === "--version") opts.version = true;
    else if (a === "--diff") opts.diff = true;
    else if (a === "--json") opts.json = true;
    else if (a === "--sarif") opts.sarif = true;
    else if (a === "--no-color") opts.color = false;
    else if (a === "--quiet") opts.quiet = true;
    else if (a === "--global") opts.globalInstall = true;
    else if (a === "--fail-on") {
      opts.failOn = (args[++i] || "").toUpperCase();
    } else if (a === "--target") {
      opts.target = (args[++i] || "agents").toLowerCase();
    } else if (!a.startsWith("-") && !positionalSet) {
      opts.path = a;
      positionalSet = true;
    } else {
      throw new Error(`Unknown option: ${a}`);
    }
  }
  return { cmd, opts };
}

try {
  const { cmd, opts } = parseArgs(process.argv.slice(2));
  if (opts.version) {
    console.log(pkg.version);
    process.exit(0);
  }
  if (opts.help || cmd === "help") {
    printHelp();
    process.exit(0);
  }

  if (cmd === "list-rules") {
    for (const r of RULES) {
      console.log(`${r.id}  [${r.severity.padEnd(8)}]  ${r.cwe.padEnd(8)}  ${r.title}`);
    }
    process.exit(0);
  }

  if (cmd === "init") {
    const { skillNames, installedPaths } = installLiteSkills({
      target: opts.target,
      globalInstall: opts.globalInstall,
    });
    console.log(`Installed ${skillNames.length} free Open-Core Agent Skills (${skillNames.join(", ")}):`);
    for (const p of installedPaths) {
      console.log(`  -> ${p}`);
    }
    console.log("\nTry asking your coding agent:");
    console.log('  "Use security-audit-orchestrator and ai-generated-code-audit to audit the current git diff."');
    console.log("\nWant all 13 Security Skills (39 playbooks) or the 28-Skill 3-in-1 Suite?");
    console.log("  https://aymenkani.gumroad.com/l/ai-security-auditing-agent-skills");
    process.exit(0);
  }

  const result = scanRepository(opts.path, { diff: opts.diff });
  if (opts.sarif) {
    console.log(formatSarif(result, pkg.version));
  } else if (opts.json) {
    console.log(formatJson(result));
  } else {
    console.log(formatTerminal(result, { color: opts.color, showCta: !opts.quiet }));
  }

  if (opts.failOn) {
    const threshold = SEVERITY_ORDER[opts.failOn];
    if (!threshold) {
      throw new Error(`Invalid --fail-on level "${opts.failOn}". Use critical, high, medium, or low.`);
    }
    const shouldFail = result.findings.some((f) => (SEVERITY_ORDER[f.severity] || 0) >= threshold);
    process.exit(shouldFail ? 1 : 0);
  }
} catch (err) {
  console.error(`Error: ${err.message}`);
  process.exit(2);
}
