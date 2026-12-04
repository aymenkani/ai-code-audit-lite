# Severity Scoring, Deduplication & Executive Reporting

Standards for scoring verified vulnerabilities with an **exploitability-first rubric**, deduplicating multi-file symptoms into single architectural root causes, and formatting executive and engineering-ready audit reports.

---

## 1. Exploitability-First Severity Rubric

Never inflate theoretical defense-in-depth gaps to High/Critical, and never downplay reachable unauthenticated flaws. Score every confirmed finding using **Reachability x Privileges Required x Blast Radius**, aligned with CVSS v3.1/v4.0 concepts:

| Severity | Reachability & Privileges | Concrete Blast Radius Examples | SLA / Merge Gate |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | Unauthenticated (or trivial signup) over network; direct exploit or 2-step chain | Remote Code Execution (RCE), auth bypass, full DB dump, cross-tenant admin takeover, leaked prod root/Stripe key, CI secret exfil via `pull_request_target` | **P0 — Block merge / Hotfix immediately** |
| **HIGH** | Authenticated standard user or specific trigger; reliable cross-boundary impact | BOLA/IDOR reading/writing other tenants, privilege escalation via mass assignment, SSRF hitting internal/metadata services, TOCTOU double-spend, RAG cross-tenant leak | **P1 — Fix before launch / <= 7 days** |
| **MEDIUM** | Requires elevated role, race/timing constraint, user interaction, or partial impact | Reflected/stored XSS with CSP mitigation, missing rate limit on OTP/login, GraphQL depth DoS, verbose stack trace leaking internal schema, weak CORS without credentials | **P2 — Fix within sprint / <= 30 days** |
| **LOW** | Hard to exploit, minimal impact, or requires local/admin precondition | Missing `SameSite` or `HttpOnly` on non-sensitive preference cookie, minor info disclosure (library version), container running non-root with unneeded `curl` | **P3 — Backlog / Hardening** |
| **INFO** | No direct exploit path; architectural hygiene or defense-in-depth | Missing `Permissions-Policy` header, unpinned dev-only GitHub Action, missing audit log on non-sensitive read | **Advisory — Track as tech debt** |

### Severity Calibration Edge Cases & Compound Chain Scoring

- **Downgrade Rule**: If an injection or missing guard is behind an internal-only VPC ingress **and** authenticated mTLS gateway, mark the finding **Medium/Low (Defense-in-Depth)** and document the compensating control explicitly.
- **Upgrade Rule (Compound Chaining)**: If two Medium issues combine cleanly (e.g., open redirect + OAuth `redirect_uri` wildcard = token theft, or IDOR + mass assignment = admin takeover), report the **chain** at **High/Critical** while keeping individual component references linked.

#### ❌ Vulnerable Compound Chain: IDOR + Mass Assignment (Privilege Escalation)

```typescript
// src/app/api/users/[id]/route.ts
import { NextRequest, NextResponse } from 'next/server';
import { getSession } from '@/lib/auth';
import { prisma } from '@/lib/prisma';

export async function PATCH(req: NextRequest, { params }: { params: { id: string } }) {
  const session = await getSession(req);
  if (!session) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });

  const body = await req.json();
  // ❌ IDOR (no check that params.id === session.userId or admin)
  // ❌ + Mass Assignment (body spreads role: "ADMIN" / orgId directly into Prisma update)
  const updated = await prisma.user.update({
    where: { id: params.id },
    data: body,
  });
  return NextResponse.json(updated);
}
```

#### ✅ Secure Remediation: Explicit Ownership Check + Strict Zod Allowlist

```typescript
// src/app/api/users/[id]/route.ts
import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getSession } from '@/lib/auth';
import { prisma } from '@/lib/prisma';

const UpdateProfileSchema = z.object({
  displayName: z.string().trim().min(1).max(80).optional(),
  timezone: z.string().trim().max(64).optional(),
}).strict();

export async function PATCH(req: NextRequest, { params }: { params: { id: string } }) {
  const session = await getSession(req);
  if (!session) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });

  if (params.id !== session.userId && session.role !== 'ADMIN') {
    return NextResponse.json({ error: 'Forbidden' }, { status: 403 });
  }

  const parsed = UpdateProfileSchema.safeParse(await req.json());
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid fields' }, { status: 400 });
  }

  const updated = await prisma.user.update({
    where: { id: params.id, orgId: session.orgId },
    data: parsed.data,
    select: { id: true, displayName: true, timezone: true },
  });
  return NextResponse.json(updated);
}
```

### CVSS v4.0 / v3.1 Triage Quick Mapping

| Triage Signal | CVSS Vector Clue | Resulting Priority |
| :--- | :--- | :--- |
| Internet-facing, no auth, executes code or dumps all tenants | `AV:N/AC:L/PR:N/UI:N/S:C` (9.0–10.0) | **Critical (P0)** |
| Authenticated user crosses tenant/role boundary or triggers SSRF | `AV:N/AC:L/PR:L/UI:N` (7.1–8.8) | **High (P1)** |
| Requires victim click, race condition, or admin-only misconfig | `AV:N/AC:H` or `UI:R` or `PR:H` (4.0–6.9) | **Medium (P2)** |
| Local-only precondition or minimal metadata leak | `AV:L` / `I:N/C:L` (< 4.0) | **Low (P3)** |

---

## 2. Root-Cause Deduplication Rules

AI auditors frequently overwhelm engineering teams by reporting 25 findings that stem from 1 missing architectural control. Apply strict deduplication before reporting:

1. **Same Sink Pattern, Same Layer -> 1 Finding**: If 11 API routes omit `orgId` in `prisma.invoice.findUnique({ where: { id } })`, merge into **one High/Critical finding** (`Missing Tenant Scoping Across Invoice & Document Endpoints`) with an exact `file:line` table of all 11 routes.
2. **Same Misconfigured Shared Utility -> 1 Finding**: If `src/lib/jwt.ts` uses a fallback secret (`process.env.JWT_SECRET || 'dev'`), report it once at the utility definition and list affected consumers.
3. **Distinct Root Causes in One File -> Separate Findings**: If `src/app/api/upload/route.ts` has both an unauthenticated upload (BFLA) **and** a path traversal sink (`path.join(UPLOAD_DIR, file.name)`), keep them separate because they require distinct fixes.

### ❌ Poor Remediation Pattern: Symptom-by-Symptom Patching Without Systemic Guard

```typescript
// ❌ Reporting & patching only 1 of 10 routes leaves the remaining 9 vulnerable
// src/app/api/invoices/[id]/route.ts
export async function GET(req: Request, { params }: { params: { id: string } }) {
  const session = await getSession(req);
  if (!session) return Response.json({ error: 'Unauthorized' }, { status: 401 });
  // Fixed here, but /api/projects/[id], /api/exports/[id], etc. still query without orgId!
  const invoice = await prisma.invoice.findFirst({
    where: { id: params.id, orgId: session.orgId },
  });
  return invoice ? Response.json(invoice) : Response.json({ error: 'Not found' }, { status: 404 });
}
```

### ✅ Secure Remediation: Systemic Tenant-Scoped Data Helper + Shared Enforcement

```typescript
// src/lib/tenant-db.ts — Eliminates the entire class of cross-tenant IDOR across all routes
import { prisma } from '@/lib/prisma';

export function scopedDb(orgId: string) {
  if (!orgId) throw new Error('TENANT_CONTEXT_REQUIRED');
  return {
    findInvoice: (id: string) => prisma.invoice.findFirst({ where: { id, orgId } }),
    findProject: (id: string) => prisma.project.findFirst({ where: { id, orgId } }),
    deleteProject: (id: string) => prisma.project.deleteMany({ where: { id, orgId } }),
  };
}
```

### Verification / Regression Test (Vitest)

```typescript
// tests/security/tenant-isolation.test.ts
import { describe, it, expect } from 'vitest';
import { GET as getInvoice } from '@/app/api/invoices/[id]/route';

describe('Cross-Tenant BOLA Protection', () => {
  it('returns 404 when Org B requests an invoice belonging to Org A', async () => {
    const req = new Request('https://app.test/api/invoices/inv_org_a', {
      headers: { Authorization: `Bearer ${ORG_B_TOKEN}` },
    });
    const res = await getInvoice(req, { params: { id: 'inv_org_a' } });
    expect(res.status).toBe(404);
  });
});
```

---

## 3. Executive Summary & Finding Templates

### Executive Summary Template (Top of Report)

```markdown
# Security Audit Executive Summary — <Project / PR Name>

- **Audit Scope & Mode**: Full-Repo / PR Diff (`<commit-sha>`)
- **Stack Fingerprinted**: <e.g., Next.js 15, Prisma/PostgreSQL, Stripe, OpenAI + MCP, AWS ECS/Terraform>
- **Skills Dispatched**: `<list of specialist skills run>`
- **Overall Release Recommendation**: **BLOCK MERGE / LAUNCH** | **CONDITIONAL PASS (Fix P1s)** | **PASS**

| Severity | Confirmed Findings | Compound Chains | Deduplicated Affected Locations |
| :--- | :---: | :---: | :---: |
| Critical (P0) | 0 | 0 | 0 |
| High (P1) | 0 | 0 | 0 |
| Medium (P2) | 0 | 0 | 0 |
| Low / Info (P3) | 0 | 0 | 0 |

### Top Systemic Risks & Compound Chains
1. **[CHAIN-01] <Title>** (`<Severity>`): `<Source> -> <Hop 1> -> <Hop 2> -> <Impact>`
2. **[SYS-01] <Title>** (`<Severity>`): `<Root cause across N endpoints>`

### Prioritized Remediation Roadmap
- **Immediate (P0 — Before Merge/Deploy)**: `<Finding IDs + 1-line action>`
- **Short-Term (P1 — Within 7 Days)**: `<Finding IDs + 1-line action>`
- **Medium-Term (P2 — Within 30 Days)**: `<Finding IDs + 1-line action>`
```

### Canonical Finding Block Template

```markdown
### [FINDING-ID] <Concise Title>
- **Severity**: CRITICAL | HIGH | MEDIUM | LOW | INFO
- **CWE / Standard**: CWE-639 / OWASP API1:2023 / ASVS 4.2.1
- **Specialist Skill**: `<skill-name>` (Verified via `security-verification-and-remediation`)
- **Affected Files**: `path/to/file.ts:42-58` (plus N deduplicated locations)
- **Source -> Sink Trace**: `<req.params.id / body.url>` -> `<helper/missing check>` -> `<prisma/fetch/exec>`
- **Exploit Scenario / Chain**: `<Exact precondition + HTTP/MCP/CI request + resulting impact>`
- **Minimal Remediation**: `<Patch diff or systemic helper refactor>`
- **Verification Test**: `<Automated Vitest / Supertest / Playwright / Pytest assertion>`
```

---

## 4. Pre-Delivery Quality Gate

Before emitting the final audit report, verify all 5 invariants:
1. Every finding cites **verified file paths and line numbers** observed during this session.
2. Zero speculative vulnerabilities ("could potentially be vulnerable if...") without an actual reachable source-to-sink path.
3. All multi-instance bugs sharing one root cause are **deduplicated** into one finding with an explicit location list.
4. Any cross-domain compound attack chains are explicitly elevated and linked to their constituent findings.
5. Every Critical and High finding includes both a **minimal non-breaking patch** and a **reproducible regression test**.
