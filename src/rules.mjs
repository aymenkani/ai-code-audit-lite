/* ai-audit-ignore-file */
/**
 * High-signal, low-false-positive static security rules targeting common
 * AI-generated ("vibe-coded") bugs, auth/injection sinks, Next.js leaks,
 * container/IaC misconfigurations, and GitHub Actions supply-chain flaws.
 */

const CODE_EXTS = new Set([".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".py"]);
const JS_TS_EXTS = new Set([".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx"]);
const YAML_EXTS = new Set([".yml", ".yaml"]);
const TF_EXTS = new Set([".tf", ".hcl"]);

const IGNORE_RE = /(?:ai-audit-ignore|nosec)/i;
const IGNORE_FILE_RE = /ai-audit-ignore-file/i;

function isTestLikePath(relPath) {
  return /(?:^|\/)(?:__tests__|tests?|spec|mocks?|fixtures?)\/|\.(?:test|spec)\.[a-z]+$/i.test(relPath);
}

function isCommentLine(trimmed) {
  return trimmed.startsWith("//") || trimmed.startsWith("*") || trimmed.startsWith("/*") || trimmed.startsWith("#");
}

function scanLines(lines, regex, predicate = null) {
  if (lines.length > 0 && IGNORE_FILE_RE.test(lines[0])) return [];
  const hits = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed || isCommentLine(trimmed)) continue;
    if (IGNORE_RE.test(line)) continue;
    const prev = i > 0 ? lines[i - 1] : "";
    if (IGNORE_RE.test(prev)) continue;
    if (regex.test(line) && (!predicate || predicate(line, i, lines))) {
      hits.push({ line: i + 1, snippet: trimmed.slice(0, 140) });
    }
  }
  return hits;
}

export const RULES = [
  // 1. Secrets & Fallback Credentials
  {
    id: "ACA-001",
    title: "Hardcoded Fallback Secret in Auth/Signing Expression",
    severity: "CRITICAL",
    category: "ai-vibe-code",
    cwe: "CWE-798",
    proSkill: "ai-generated-code-audit",
    why: "LLMs frequently add `|| 'dev-secret'` fallbacks so local dev boots easily. If the env var is missing in production, anyone can forge valid sessions or JWTs.",
    fix: "Fail closed at startup when required secrets are missing instead of falling back to a hardcoded string.",
    match({ lines, ext, relPath }) {
      if (!JS_TS_EXTS.has(ext) || isTestLikePath(relPath)) return [];
      const re = /process\.env\.[A-Z0-9_]*(?:SECRET|TOKEN|JWT|PRIVATE|SIGNING|HMAC|API_KEY|PASSWORD)[A-Z0-9_]*\s*(?:\|\||\?\?)\s*['"`][^'"`]{2,}['"`]/;
      return scanLines(lines, re);
    },
  },
  {
    id: "ACA-002",
    title: "Hardcoded Production Secret or Private Key Material",
    severity: "CRITICAL",
    category: "secrets",
    cwe: "CWE-798",
    proSkill: "secrets-iac-and-container-audit",
    why: "Committed live API tokens or private keys can be scraped within seconds of pushing and lead directly to account or cloud compromise.",
    fix: "Revoke/rotate the exposed key immediately, remove it from source & git history, and inject secrets via runtime environment or a secret manager.",
    match({ lines, relPath }) {
      if (isTestLikePath(relPath) || relPath.endsWith(".md")) return [];
      const re = /(?:sk_live_[0-9a-zA-Z]{16,}|ghp_[0-9a-zA-Z]{30,}|github_pat_[0-9a-zA-Z_]{30,}|AKIA[0-9A-Z]{16}|sk-ant-api03-[0-9A-Za-z_-]{20,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)/;
      return scanLines(lines, re);
    },
  },
  {
    id: "ACA-003",
    title: "Client-Exposed Public Env Var Contains Secret Naming",
    severity: "HIGH",
    category: "frontend-nextjs",
    cwe: "CWE-200",
    proSkill: "frontend-nextjs-react-security",
    why: "`NEXT_PUBLIC_` and `VITE_` environment variables are inlined into client JavaScript bundles and visible to every browser visitor.",
    fix: "Remove the `NEXT_PUBLIC_`/`VITE_` prefix and access sensitive credentials exclusively inside server routes or Server Actions.",
    match({ lines, ext, relPath }) {
      if (!JS_TS_EXTS.has(ext) && !relPath.includes(".env")) return [];
      const re = /\b(?:NEXT_PUBLIC|VITE)_[A-Z0-9_]*(?:SECRET|PRIVATE|SERVICE_ROLE|DATABASE_URL|DB_PASS|ADMIN_KEY|STRIPE_SECRET|OPENAI_API_KEY|ANTHROPIC_API_KEY)[A-Z0-9_]*\b/;
      return scanLines(lines, re);
    },
  },

  // 2. TLS, CORS & Transport Security
  {
    id: "ACA-004",
    title: "TLS Certificate Verification Disabled",
    severity: "HIGH",
    category: "ai-vibe-code",
    cwe: "CWE-295",
    proSkill: "ai-generated-code-audit",
    why: "Disabling TLS verification (`rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `verify=False`) enables trivial man-in-the-middle interception.",
    fix: "Remove TLS bypass flags and configure a proper CA certificate bundle instead.",
    match({ lines, ext, relPath }) {
      if (!CODE_EXTS.has(ext) || isTestLikePath(relPath)) return [];
      const re = /(?:NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0['"]?|rejectUnauthorized\s*:\s*false|\bverify\s*=\s*False\b)/;
      return scanLines(lines, re);
    },
  },
  {
    id: "ACA-005",
    title: "Permissive CORS Origin Combined with Credentials",
    severity: "HIGH",
    category: "ai-vibe-code",
    cwe: "CWE-942",
    proSkill: "ai-generated-code-audit",
    why: "Combining `origin: true` or `origin: '*'` with `credentials: true` lets malicious websites make authenticated cross-origin requests on behalf of logged-in users.",
    fix: "Specify an explicit allowlist of trusted origins when `credentials: true` is enabled.",
    match({ content, lines, ext }) {
      if (!JS_TS_EXTS.has(ext)) return [];
      const hits = [];
      const blockRe = /cors\s*\(\s*\{[^}]{0,300}\}\s*\)/gs;
      let m;
      while ((m = blockRe.exec(content)) !== null) {
        const block = m[0];
        const hasCreds = /credentials\s*:\s*true/.test(block);
        const hasWild = /origin\s*:\s*(?:true|['"`]\*['"`])/.test(block);
        if (hasCreds && hasWild) {
          const lineNum = content.slice(0, m.index).split("\n").length;
          if (!IGNORE_RE.test(lines[lineNum - 1] || "")) {
            hits.push({ line: lineNum, snippet: lines[lineNum - 1].trim().slice(0, 140) });
          }
        }
      }
      return hits;
    },
  },

  // 3. Auth & Cryptography
  {
    id: "ACA-006",
    title: "JWT Decoded Without Signature Verification",
    severity: "CRITICAL",
    category: "auth-jwt",
    cwe: "CWE-347",
    proSkill: "auth-session-oauth-audit",
    why: "`jwt.decode()` parses the payload without verifying the cryptographic signature, letting any attacker forge arbitrary user IDs or admin roles.",
    fix: "Use `jwt.verify(token, key, { algorithms: ['RS256'] })` (or `jose.jwtVerify`) with pinned algorithms, issuer, and audience.",
    match({ lines, ext, relPath }) {
      if (!CODE_EXTS.has(ext) || isTestLikePath(relPath)) return [];
      const re = /\bjwt\.decode\s*\(/;
      return scanLines(lines, re);
    },
  },
  {
    id: "ACA-007",
    title: "Non-Cryptographic Math.random() Used in Security Context",
    severity: "HIGH",
    category: "auth-jwt",
    cwe: "CWE-338",
    proSkill: "auth-session-oauth-audit",
    why: "`Math.random()` is predictable and unsuitable for tokens, OTPs, session IDs, API keys, or password-reset links.",
    fix: "Use `crypto.randomBytes()` / `crypto.randomInt()` / `crypto.randomUUID()` from `node:crypto`.",
    match({ lines, ext, relPath }) {
      if (!JS_TS_EXTS.has(ext) || isTestLikePath(relPath)) return [];
      const re = /Math\.random\s*\(\s*\)/;
      const ctxRe = /(?:token|secret|otp|code|nonce|salt|session|password|reset|key|csrf|auth|verify)/i;
      return scanLines(lines, re, (line, idx, all) => {
        const window = all.slice(Math.max(0, idx - 2), Math.min(all.length, idx + 2)).join(" ");
        return ctxRe.test(window);
      });
    },
  },
  {
    id: "ACA-008",
    title: "Weak Empty Catch Block Swallowing Auth or Security Errors",
    severity: "MEDIUM",
    category: "ai-vibe-code",
    cwe: "CWE-390",
    proSkill: "ai-generated-code-audit",
    why: "AI-generated code often wraps verification or permission checks in `catch {}` blocks, silently failing open or hiding security failures.",
    fix: "Fail closed (return 401/403 or rethrow) and log structured security failures without leaking secrets.",
    match({ lines, ext, relPath }) {
      if (!JS_TS_EXTS.has(ext) || isTestLikePath(relPath)) return [];
      const re = /catch\s*(?:\([^)]*\))?\s*\{\s*(?:\/\/[^\n]*)?\s*\}/;
      return scanLines(lines, re);
    },
  },

  // 4. Injection & Unsafe Sinks
  {
    id: "ACA-009",
    title: "Unsafe Raw SQL Sink (Potential SQL Injection)",
    severity: "CRITICAL",
    category: "injection",
    cwe: "CWE-89",
    proSkill: "injection-and-taint-analysis",
    why: "Passing interpolated strings to `$queryRawUnsafe`, `$executeRawUnsafe`, `sql.raw()`, or string-concatenated `.query()` enables SQL injection.",
    fix: "Use parameterized queries (`prisma.$queryRaw` tagged template, Drizzle `sql` template params, or bound `$1` placeholders).",
    match({ lines, ext, relPath }) {
      if (!CODE_EXTS.has(ext) || isTestLikePath(relPath)) return [];
      const re = /(?:\$queryRawUnsafe|\$executeRawUnsafe|\bsql\.raw\s*\(|\.(?:query|execute)\s*\(\s*`[^`]*\$\{)/;
      return scanLines(lines, re);
    },
  },
  {
    id: "ACA-010",
    title: "OS Command Injection Sink (Shell Execution with Dynamic Input)",
    severity: "CRITICAL",
    category: "injection",
    cwe: "CWE-78",
    proSkill: "injection-and-taint-analysis",
    why: "Interpolating variables into `exec`/`execSync`, `spawn(..., { shell: true })`, or Python `subprocess.*(..., shell=True)` allows arbitrary command execution.",
    fix: "Use `execFile`/`spawn` with an argument array and `shell: false` (or `subprocess.run([...], shell=False)`), plus strict allowlist validation.",
    match({ lines, ext, relPath }) {
      if (!CODE_EXTS.has(ext) || isTestLikePath(relPath)) return [];
      const re = /(?:\bexec(?:Sync)?\s*\(\s*`[^`]*\$\{|\bexec(?:Sync)?\s*\([^)]*\+|shell\s*:\s*true|\bsubprocess\.[a-zA-Z_]+\s*\([^)]*shell\s*=\s*True|\bos\.system\s*\()/;
      return scanLines(lines, re);
    },
  },
  {
    id: "ACA-011",
    title: "Dynamic Code Evaluation (eval / new Function)",
    severity: "HIGH",
    category: "injection",
    cwe: "CWE-95",
    proSkill: "injection-and-taint-analysis",
    why: "`eval()` and `new Function()` execute arbitrary code if reached by user, webhook, or LLM-generated strings.",
    fix: "Replace dynamic evaluation with explicit parsers (`JSON.parse`), AST allowlists, or static dispatch maps.",
    match({ lines, ext, relPath }) {
      if (!JS_TS_EXTS.has(ext) || isTestLikePath(relPath)) return [];
      const re = /(?:\beval\s*\(|\bnew\s+Function\s*\()/;
      return scanLines(lines, re);
    },
  },
  {
    id: "ACA-012",
    title: "Unsanitized Raw HTML Sink (dangerouslySetInnerHTML / innerHTML)",
    severity: "HIGH",
    category: "frontend-nextjs",
    cwe: "CWE-79",
    proSkill: "frontend-nextjs-react-security",
    why: "Rendering untrusted or LLM-generated HTML via `dangerouslySetInnerHTML` or `.innerHTML` causes stored/reflected XSS and session theft.",
    fix: "Render plain JSX text or sanitize with DOMPurify using a strict tag/attribute allowlist before rendering.",
    match({ lines, ext, relPath }) {
      if (!JS_TS_EXTS.has(ext) || isTestLikePath(relPath)) return [];
      const re = /(?:dangerouslySetInnerHTML|\.\s*innerHTML\s*=)/;
      return scanLines(lines, re, (line) => !/DOMPurify\.sanitize|sanitizeHtml/i.test(line));
    },
  },
  {
    id: "ACA-013",
    title: "Unverified Non-Constant-Time Signature Comparison",
    severity: "MEDIUM",
    category: "webhooks-api",
    cwe: "CWE-208",
    proSkill: "ssrf-webhooks-and-api-abuse",
    why: "Comparing HMAC signatures or API secrets with `===` / `!==` leaks timing information and often accompanies broken raw-body verification.",
    fix: "Compare equal-length `Buffer` digests with `crypto.timingSafeEqual()` (or Python `hmac.compare_digest()`).",
    match({ lines, ext, relPath }) {
      if (!JS_TS_EXTS.has(ext) || isTestLikePath(relPath)) return [];
      const re = /(?:signature|hmac|digest)\s*(?:===|!==|==|!=)\s*[a-zA-Z0-9_.]+/i;
      return scanLines(lines, re, (line) => !/null|undefined|['"]['"]|length/.test(line));
    },
  },

  // 5. Containers & IaC
  {
    id: "ACA-014",
    title: "Secret Baked into Dockerfile Image Layer (ARG / COPY .env)",
    severity: "CRITICAL",
    category: "iac-containers",
    cwe: "CWE-798",
    proSkill: "secrets-iac-and-container-audit",
    why: "Secrets passed via `ARG`/`ENV` or `COPY .env` stay permanently embedded in Docker image layer history even if deleted in later steps.",
    fix: "Use BuildKit secret mounts (`RUN --mount=type=secret,...`), add `.env*` to `.dockerignore`, and inject secrets only at runtime.",
    match({ lines, relPath }) {
      const base = relPath.split("/").pop() || "";
      if (!/^Dockerfile/i.test(base) && !base.endsWith(".dockerfile")) return [];
      const re = /^(?:\s*(?:ARG|ENV)\s+[A-Z0-9_]*(?:SECRET|PASSWORD|TOKEN|API_KEY|PRIVATE_KEY|DATABASE_URL)\b|\s*COPY\s+[^\n]*\.env\b)/i;
      return scanLines(lines, re);
    },
  },
  {
    id: "ACA-015",
    title: "Docker Socket Mount or Privileged Container",
    severity: "CRITICAL",
    category: "iac-containers",
    cwe: "CWE-250",
    proSkill: "secrets-iac-and-container-audit",
    why: "Mounting `/var/run/docker.sock` or setting `privileged: true` grants container workloads full root-equivalent control over the host machine.",
    fix: "Remove `docker.sock` mounts and `privileged: true`; run with `read_only: true`, non-root `USER`, and dropped Linux capabilities.",
    match({ lines, relPath }) {
      const base = relPath.split("/").pop() || "";
      if (!/docker-compose|compose\.ya?ml|k8s|deployment|pod/i.test(relPath) && !YAML_EXTS.has("." + base.split(".").pop())) {
        return [];
      }
      const re = /(?:\/var\/run\/docker\.sock|privileged\s*:\s*true)/;
      return scanLines(lines, re);
    },
  },
  {
    id: "ACA-016",
    title: "Terraform Overly Permissive IAM Wildcard or IMDSv1 Enabled",
    severity: "HIGH",
    category: "iac-containers",
    cwe: "CWE-732",
    proSkill: "secrets-iac-and-container-audit",
    why: "IAM wildcard actions/resources (`\"*\"`) and IMDSv1 (`http_tokens = \"optional\"`) turn minor SSRF or token leaks into full cloud account takeover.",
    fix: "Scope IAM policies to explicit least-privilege actions/ARNs and enforce IMDSv2 (`http_tokens = \"required\"`).",
    match({ lines, ext }) {
      if (!TF_EXTS.has(ext)) return [];
      const re = /(?:http_tokens\s*=\s*"optional"|Action["']?\s*(?::|=)\s*(?:\[\s*)?"\*"|cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0\/0"\s*\])/;
      return scanLines(lines, re);
    },
  },

  // 6. GitHub Actions CI/CD Supply Chain
  {
    id: "ACA-017",
    title: "GitHub Actions pull_request_target Checkout (Pwn Request RCE)",
    severity: "CRITICAL",
    category: "cicd-supply-chain",
    cwe: "CWE-829",
    proSkill: "cicd-and-supply-chain-audit",
    why: "Checking out untrusted PR head code inside a `pull_request_target` workflow executes attacker-controlled scripts with access to repo secrets and write tokens.",
    fix: "Use `on: pull_request` for running PR code, or never check out `github.event.pull_request.head.*` inside `pull_request_target`.",
    match({ content, lines, relPath }) {
      if (!relPath.startsWith(".github/workflows/") && !relPath.includes("/.github/workflows/")) return [];
      if (!/pull_request_target/.test(content)) return [];
      const re = /ref\s*:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)\s*\}\}/;
      return scanLines(lines, re);
    },
  },
  {
    id: "ACA-018",
    title: "GitHub Actions Untrusted Expression Interpolation in run: Script",
    severity: "HIGH",
    category: "cicd-supply-chain",
    cwe: "CWE-78",
    proSkill: "cicd-and-supply-chain-audit",
    why: "Interpolating attacker-controlled fields (`pull_request.title`, `issue.body`, `head_ref`, `comment.body`) directly in `run:` enables shell command injection in CI.",
    fix: "Pass untrusted expressions through an `env:` variable and reference `\"$VAR\"` safely quoted in bash.",
    match({ lines, relPath }) {
      if (!relPath.startsWith(".github/workflows/") && !relPath.includes("/.github/workflows/")) return [];
      const re = /\$\{\{\s*github\.event\.(?:pull_request\.(?:title|body|head\.ref|head\.label)|issue\.(?:title|body)|comment\.body|review\.body|discussion\.(?:title|body))|github\.head_ref\s*\}\}/;
      return scanLines(lines, re, (line, idx, all) => {
        // Ignore if clearly assigned inside an `env:` block (KEY: ${{ ... }})
        if (/^\s*[A-Z0-9_]+\s*:\s*\$\{\{/.test(line)) return false;
        return true;
      });
    },
  },
];
