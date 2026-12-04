import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { RULES } from "./rules.mjs";

const IGNORED_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  ".next",
  ".nuxt",
  ".svelte-kit",
  ".turbo",
  "coverage",
  "vendor",
  ".venv",
  "venv",
  "__pycache__",
  ".cache",
  ".claude",
  ".cursor",
  ".agents",
]);

const IGNORED_FILES = new Set([
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "bun.lockb",
  "uv.lock",
  "poetry.lock",
]);

const MAX_FILE_BYTES = 512 * 1024; // 512 KB cap to skip minified bundles/binaries

export const SEVERITY_ORDER = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

function isLikelyBinary(buf) {
  const sample = buf.subarray(0, Math.min(buf.length, 2048));
  for (let i = 0; i < sample.length; i++) {
    if (sample[i] === 0) return true;
  }
  return false;
}

function walkFiles(rootDir, currentDir = rootDir, out = []) {
  let entries;
  try {
    entries = fs.readdirSync(currentDir, { withFileTypes: true });
  } catch {
    return out;
  }

  for (const entry of entries) {
    const fullPath = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      walkFiles(rootDir, fullPath, out);
    } else if (entry.isFile()) {
      if (IGNORED_FILES.has(entry.name)) continue;
      out.push(fullPath);
    }
  }
  return out;
}

function getGitChangedFiles(targetDir) {
  try {
    const stdout = execFileSync(
      "git",
      ["diff", "--name-only", "--diff-filter=ACMR", "HEAD"],
      { cwd: targetDir, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }
    );
    const untracked = execFileSync(
      "git",
      ["ls-files", "--others", "--exclude-standard"],
      { cwd: targetDir, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }
    );
    const rels = new Set(
      `${stdout}\n${untracked}`
        .split("\n")
        .map((s) => s.trim())
        .filter(Boolean)
    );
    return [...rels]
      .map((r) => path.resolve(targetDir, r))
      .filter((p) => fs.existsSync(p) && fs.statSync(p).isFile());
  } catch {
    return null;
  }
}

export function scanRepository(targetDir, options = {}) {
  const absRoot = path.resolve(targetDir);
  if (!fs.existsSync(absRoot)) {
    throw new Error(`Target path does not exist: ${absRoot}`);
  }

  const stat = fs.statSync(absRoot);
  let files = [];
  if (stat.isFile()) {
    files = [absRoot];
  } else if (options.diff) {
    const changed = getGitChangedFiles(absRoot);
    if (changed === null) {
      throw new Error("`--diff` requires a git repository with at least one commit.");
    }
    files = changed;
  } else {
    files = walkFiles(absRoot);
  }

  const findings = [];
  let scannedFiles = 0;

  for (const filePath of files) {
    let fstat;
    try {
      fstat = fs.statSync(filePath);
    } catch {
      continue;
    }
    if (fstat.size === 0 || fstat.size > MAX_FILE_BYTES) continue;

    let buf;
    try {
      buf = fs.readFileSync(filePath);
    } catch {
      continue;
    }
    if (isLikelyBinary(buf)) continue;

    scannedFiles++;
    const content = buf.toString("utf8");
    const lines = content.split(/\r?\n/);
    const relPath = stat.isFile()
      ? path.basename(filePath)
      : path.relative(absRoot, filePath).split(path.sep).join("/");
    const ext = path.extname(filePath).toLowerCase();

    for (const rule of RULES) {
      const hits = rule.match({ content, lines, ext, relPath, filePath });
      for (const hit of hits) {
        findings.push({
          ruleId: rule.id,
          title: rule.title,
          severity: rule.severity,
          category: rule.category,
          cwe: rule.cwe,
          file: relPath,
          line: hit.line,
          snippet: hit.snippet,
          why: rule.why,
          fix: rule.fix,
          proSkill: rule.proSkill,
        });
      }
    }
  }

  findings.sort((a, b) => {
    const sevDiff = (SEVERITY_ORDER[b.severity] || 0) - (SEVERITY_ORDER[a.severity] || 0);
    if (sevDiff !== 0) return sevDiff;
    if (a.file !== b.file) return a.file.localeCompare(b.file);
    return a.line - b.line;
  });

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
  }

  return {
    target: absRoot,
    scannedFiles,
    rulesChecked: RULES.length,
    counts,
    findings,
  };
}
