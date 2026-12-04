import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(__dirname, "..");
const SRC_SKILLS = path.join(PKG_ROOT, "skills");

const TARGET_DIRS = {
  claude: ".claude/skills",
  cursor: ".cursor/skills",
  codex: ".codex/skills",
  gemini: ".gemini/skills",
  agents: ".agents/skills",
};

function copyRecursive(src, dest) {
  fs.mkdirSync(dest, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    const srcPath = path.join(src, entry.name);
    const destPath = path.join(dest, entry.name);
    if (entry.isDirectory()) {
      copyRecursive(srcPath, destPath);
    } else if (entry.isFile()) {
      fs.copyFileSync(srcPath, destPath);
    }
  }
}

export function installLiteSkills({ target = "agents", globalInstall = false, cwd = process.cwd() } = {}) {
  if (!fs.existsSync(SRC_SKILLS)) {
    throw new Error(`Bundled skills directory not found at ${SRC_SKILLS}`);
  }

  const keys = target === "all" ? Object.keys(TARGET_DIRS) : [target];
  for (const k of keys) {
    if (!TARGET_DIRS[k]) {
      throw new Error(`Unsupported target "${k}". Use: claude, cursor, codex, gemini, agents, or all.`);
    }
  }

  const skillNames = fs
    .readdirSync(SRC_SKILLS, { withFileTypes: true })
    .filter((d) => d.isDirectory() && fs.existsSync(path.join(SRC_SKILLS, d.name, "SKILL.md")))
    .map((d) => d.name)
    .sort();

  const baseRoot = globalInstall ? os.homedir() : path.resolve(cwd);
  const installedPaths = [];

  for (const k of keys) {
    const destRoot = path.join(baseRoot, TARGET_DIRS[k]);
    fs.mkdirSync(destRoot, { recursive: true });
    for (const name of skillNames) {
      const destSkill = path.join(destRoot, name);
      fs.rmSync(destSkill, { recursive: true, force: true });
      copyRecursive(path.join(SRC_SKILLS, name), destSkill);
    }
    installedPaths.push(destRoot);
  }

  return { skillNames, installedPaths };
}
