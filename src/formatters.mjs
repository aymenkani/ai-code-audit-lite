import { RULES } from "./rules.mjs";

const COLORS = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  red: "\x1b[31m",
  yellow: "\x1b[33m",
  cyan: "\x1b[36m",
  green: "\x1b[32m",
  magenta: "\x1b[35m",
};

function paint(text, code, useColor) {
  return useColor ? `${code}${text}${COLORS.reset}` : text;
}

function sevColor(sev) {
  if (sev === "CRITICAL") return COLORS.red + COLORS.bold;
  if (sev === "HIGH") return COLORS.red;
  if (sev === "MEDIUM") return COLORS.yellow;
  return COLORS.cyan;
}

export function formatTerminal(result, { color = true, showCta = true } = {}) {
  const out = [];
  out.push("");
  out.push(paint("ai-code-audit-lite — Fast Pre-Ship Security Scan", COLORS.bold + COLORS.cyan, color));
  out.push(
    paint(
      `Target: ${result.target} | Scanned: ${result.scannedFiles} file(s) | Rules: ${result.rulesChecked}`,
      COLORS.dim,
      color
    )
  );
  out.push("");

  if (result.findings.length === 0) {
    out.push(paint("✔ No high-signal static issues detected.", COLORS.green + COLORS.bold, color));
  } else {
    for (const f of result.findings) {
      const badge = paint(`[${f.severity}]`, sevColor(f.severity), color);
      const id = paint(`${f.ruleId} (${f.cwe})`, COLORS.dim, color);
      out.push(`${badge} ${id} ${paint(f.title, COLORS.bold, color)}`);
      out.push(`  Location : ${paint(`${f.file}:${f.line}`, COLORS.cyan, color)}`);
      out.push(`  Match    : ${f.snippet}`);
      out.push(`  Why      : ${f.why}`);
      out.push(`  Fix      : ${f.fix}`);
      out.push("");
    }
  }

  const summaryLine =
    `Summary: ${result.counts.CRITICAL} Critical | ${result.counts.HIGH} High | ${result.counts.MEDIUM} Medium | ${result.counts.LOW} Low`;
  out.push(paint(summaryLine, COLORS.bold, color));

  if (showCta) {
    out.push("");
    out.push(paint("Next step — deep multi-file taint tracing & zero-false-positive verification:", COLORS.magenta, color));
    out.push("  • Install the 2 FREE Open-Core Agent Skills into Claude Code / Cursor / Codex:");
    out.push(paint("      npx ai-code-audit-lite init --target claude", COLORS.cyan, color));
    out.push("  • Want all 13 Security Agent Skills (39 playbooks: LLM/RAG, MCP, RLS/IDOR, Next.js RSC,");
    out.push("    Stripe TOCTOU, Terraform/CI-CD + regression tests)?");
    out.push("      https://aymenkani.gumroad.com/l/ai-security-auditing-agent-skills");
    out.push("  • Or the 3-in-1 Suite (28 Agent Skills + 4-Hr AI-Era Code Auditing Video Course):");
    out.push("      https://aymenkani.gumroad.com/l/autonomous-engineering-security-suite");
  }
  out.push("");
  return out.join("\n");
}

export function formatJson(result) {
  return JSON.stringify(result, null, 2);
}

function toSarifLevel(sev) {
  if (sev === "CRITICAL" || sev === "HIGH") return "error";
  if (sev === "MEDIUM") return "warning";
  return "note";
}

export function formatSarif(result, version = "1.0.0") {
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "ai-code-audit-lite",
            version,
            informationUri: "https://github.com/aymenkani/ai-code-audit-lite",
            rules: RULES.map((r) => ({
              id: r.id,
              name: r.title,
              shortDescription: { text: r.title },
              fullDescription: { text: r.why },
              help: { text: `${r.why}\n\nFix: ${r.fix}` },
              properties: {
                tags: [r.category, r.cwe, "security"],
                "security-severity": r.severity === "CRITICAL" ? "9.0" : r.severity === "HIGH" ? "7.5" : "5.0",
              },
            })),
          },
        },
        results: result.findings.map((f) => ({
          ruleId: f.ruleId,
          level: toSarifLevel(f.severity),
          message: { text: `${f.title}. ${f.fix}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: f.line },
              },
            },
          ],
        })),
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}
