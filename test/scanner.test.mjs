import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { scanRepository } from "../src/scanner.mjs";
import { formatJson, formatSarif, formatTerminal } from "../src/formatters.mjs";
import { installLiteSkills } from "../src/installer.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const DEMO = path.join(ROOT, "examples/vulnerable-demo");

test("scans vulnerable-demo and detects expected rule IDs", () => {
  const result = scanRepository(DEMO);
  assert.ok(result.scannedFiles >= 4, `Expected >=4 scanned files, got ${result.scannedFiles}`);

  const ruleIds = new Set(result.findings.map((f) => f.ruleId));
  for (const expected of [
    "ACA-001", // fallback secret
    "ACA-003", // NEXT_PUBLIC_ secret
    "ACA-005", // CORS * + credentials
    "ACA-006", // jwt.decode
    "ACA-007", // Math.random in reset token
    "ACA-008", // empty catch {}
    "ACA-009", // $queryRawUnsafe
    "ACA-010", // exec template literal
    "ACA-012", // dangerouslySetInnerHTML
    "ACA-013", // signature !== expected
    "ACA-014", // Dockerfile ARG DATABASE_URL / COPY .env
    "ACA-017", // pull_request_target checkout
    "ACA-018", // untrusted PR title in run:
  ]) {
    assert.ok(ruleIds.has(expected), `Missing expected rule ${expected}; found: ${[...ruleIds].join(", ")}`);
  }
});

test("respects inline ai-audit-ignore suppression and clean secure code", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "aca-clean-"));
  try {
    fs.writeFileSync(
      path.join(tmp, "safe.ts"),
      `
import crypto from "node:crypto";
import jwt from "jsonwebtoken";

const secret = process.env.JWT_SECRET;
if (!secret) throw new Error("JWT_SECRET required");

export function verify(token: string) {
  return jwt.verify(token, secret, { algorithms: ["HS256"] });
}

export function randomCode() {
  return crypto.randomBytes(32).toString("hex");
}

// ai-audit-ignore
const demoOnly = process.env.API_KEY || "intentionally-suppressed";
`
    );
    const res = scanRepository(tmp);
    assert.equal(res.findings.length, 0, `Expected 0 findings on clean code, got: ${JSON.stringify(res.findings)}`);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("produces valid JSON, SARIF 2.1.0, and terminal formats", () => {
  const res = scanRepository(DEMO);
  const parsedJson = JSON.parse(formatJson(res));
  assert.equal(parsedJson.findings.length, res.findings.length);

  const sarif = JSON.parse(formatSarif(res, "1.0.0"));
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].tool.driver.name, "ai-code-audit-lite");
  assert.equal(sarif.runs[0].results.length, res.findings.length);

  const term = formatTerminal(res, { color: false, showCta: true });
  assert.match(term, /Summary:/);
  assert.match(term, /ai-security-auditing-agent-skills/);
});

test("installLiteSkills installs both open-core skills into target directory", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "aca-init-"));
  try {
    const { skillNames, installedPaths } = installLiteSkills({ target: "claude", cwd: tmp });
    assert.deepEqual(skillNames, ["ai-generated-code-audit", "security-audit-orchestrator"]);
    assert.equal(installedPaths.length, 1);
    assert.ok(fs.existsSync(path.join(tmp, ".claude/skills/security-audit-orchestrator/SKILL.md")));
    assert.ok(fs.existsSync(path.join(tmp, ".claude/skills/ai-generated-code-audit/SKILL.md")));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
