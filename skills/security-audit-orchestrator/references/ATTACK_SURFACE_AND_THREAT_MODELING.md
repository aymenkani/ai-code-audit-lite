# Attack Surface Mapping & 10-Minute Threat Modeling

A practical field guide for mapping ingress points, trust boundaries, crown-jewel data stores, and sensitive sinks across TypeScript/Node.js, Next.js, Python/FastAPI, and AI/MCP repositories, then building an actionable STRIDE-lite threat model in under 10 minutes.

---

## 1. The 10-Minute Attack Surface Discovery Protocol

Do not read business logic line-by-line until you know every way untrusted data enters and leaves the system. Run targeted recon commands to build an inventory across four planes: **Ingress**, **Auth/Tenant Boundaries**, **Data/Vector Stores**, and **Sensitive Sinks**.

### Automated Surface Enumeration Commands

```bash
# 1. HTTP Routes & Server Actions (Next.js App Router, Express, Fastify, NestJS, FastAPI)
rg -n "export async function (GET|POST|PUT|PATCH|DELETE)|\"use server\"|@(Get|Post|Put|Patch|Delete)\(|app\.(get|post|put|patch|delete)\(|@(router|app)\.(get|post|put|delete)" --glob '!node_modules' --glob '!.next'

# 2. Middleware & Global Auth Boundaries
rg -n "(middleware|matcher|APP_GUARD|createMiddleware|Depends\(|get_current_user|auth\(\)|getServerSession)" --glob '!node_modules'

# 3. AI, RAG & MCP Tool Entrypoints
rg -n "(streamText|generateText|createOpenAI|Anthropic|pgvector|similaritySearch|server\.tool\(|@mcp\.tool|McpServer)" --glob '!node_modules'

# 4. Outbound Network, File, Shell & Raw Query Sinks
rg -n "(\$queryRawUnsafe|sql\.raw|text\(f\"|execSync|spawn\(|subprocess\.run|shell=True|fetch\(|axios\.|httpx\.|dangerouslySetInnerHTML)" --glob '!node_modules'
```

---

## 2. Trust Boundary & Asset Diagramming

Map every hop where privilege level or data trustworthiness changes. In modern full-stack AI apps, vulnerabilities concentrate at **boundary transitions** where an upstream component assumes a downstream check exists (or vice versa).

```text
[Internet / Attacker]
   │  (Boundary 1: Edge / CORS / Rate Limit / Webhook Signature)
   ▼
[Next.js Middleware / API Gateway]
   │  (Boundary 2: AuthN — JWT / Session Cookie / OAuth2 / API Key)
   ▼
[Route Handler / Server Action / FastAPI Endpoint]
   │  (Boundary 3: AuthZ & Tenant Scope — orgId / RLS / Ownership)
   ├───────────────────────────────────┐
   ▼                                   ▼
[Primary DB / Storage / Stripe]   [LLM / RAG / MCP Orchestrator]
   │                                   │  (Boundary 4: Untrusted Context -> Tool Sink)
   │                                   ▼
   │                              [MCP Tools / Outbound HTTP / Internal APIs]
   │                                   │  (Boundary 5: App -> Cloud Metadata / VPC)
   ▼                                   ▼
[Secrets / PII / Ledger]          [169.254.169.254 / Internal Services / K8s]
```

### Boundary Pitfall: Middleware-Only Trust (Next.js App Router)

Relying solely on `middleware.ts` for authorization creates a classic boundary collapse when routes, matcher patterns, or Server Actions are invoked directly.

#### ❌ Vulnerable: Relying on `middleware.ts` Matcher Without Per-Action Verification

```typescript
// src/middleware.ts
import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';

export function middleware(req: NextRequest) {
  const session = req.cookies.get('session')?.value;
  if (!session) return NextResponse.redirect(new URL('/login', req.url));
  return NextResponse.next();
}

// Pitfall: /api/admin/export is NOT covered if matcher is narrowed, and
// an attacker only needs ANY non-empty cookie string to pass `!session`!
export const config = { matcher: ['/dashboard/:path*'] };
```

```typescript
// src/app/actions/billing.ts
'use server';
import { prisma } from '@/lib/prisma';

// ❌ No session verification or orgId scoping inside the Server Action
export async function updatePlan(orgId: string, plan: 'free' | 'enterprise') {
  return prisma.organization.update({ where: { id: orgId }, data: { plan } });
}
```

#### ✅ Secure Remediation: Defense-in-Depth Boundary Verification Inside Every Action & Route

```typescript
// src/lib/auth-guard.ts
import { cookies } from 'next/headers';
import { jwtVerify } from 'jose';
import { prisma } from '@/lib/prisma';

const JWT_SECRET = new TextEncoder().encode(process.env.AUTH_SECRET!);

export async function requireOrgMember(orgId: string, allowedRoles: string[] = ['OWNER', 'ADMIN']) {
  const token = (await cookies()).get('session')?.value;
  if (!token) throw new Error('UNAUTHORIZED');

  const { payload } = await jwtVerify(token, JWT_SECRET, { algorithms: ['HS256'] });
  const userId = payload.sub;
  if (!userId) throw new Error('UNAUTHORIZED');

  const membership = await prisma.membership.findUnique({
    where: { userId_orgId: { userId, orgId } },
    select: { role: true },
  });
  if (!membership || !allowedRoles.includes(membership.role)) {
    throw new Error('FORBIDDEN');
  }
  return { userId, orgId, role: membership.role };
}
```

```typescript
// src/app/actions/billing.ts
'use server';
import { z } from 'zod';
import { requireOrgMember } from '@/lib/auth-guard';
import { prisma } from '@/lib/prisma';

const UpdatePlanSchema = z.object({
  orgId: z.string().cuid2(),
  plan: z.enum(['free', 'pro', 'enterprise']),
});

export async function updatePlan(input: z.infer<typeof UpdatePlanSchema>) {
  const { orgId, plan } = UpdatePlanSchema.parse(input);
  await requireOrgMember(orgId, ['OWNER']);
  return prisma.organization.update({ where: { id: orgId }, data: { plan } });
}
```

---

## 3. STRIDE-Lite Threat Modeling in 10 Minutes

Instead of multi-week academic threat models, execute **STRIDE-lite** per boundary in a concise markdown table:

| Category | Core Audit Question | Typical Modern Code Failure | Target Skill |
| :--- | :--- | :--- | :--- |
| **S**poofing | Can an attacker forge identity or bypass auth? | JWT `alg: none`, `SECRET \|\| 'dev'`, spoofed `x-user-id`, unverified webhook | `auth-session-oauth-audit` |
| **T**ampering | Can untrusted input alter queries, files, prompts, or prices? | `$queryRawUnsafe`, mass assignment, indirect RAG injection, negative qty | `injection-and-taint-analysis` / `payments-and-business-logic-audit` |
| **R**epudiation | Are privileged mutations & AI tool calls attributable? | Silent `catch {}` swallowing auth/payment failures, no audit log on admin action | `ai-generated-code-audit` |
| **I**nformation Disclosure | Can callers read cross-tenant data, secrets, or metadata? | IDOR without `orgId`, RSC serializing DB row, SSRF to IMDSv1, `NEXT_PUBLIC_` leak | `access-control-multitenancy-audit` / `frontend-nextjs-react-security` |
| **D**enial of Service | Can unauthenticated input exhaust compute, tokens, or DB? | Unbounded `limit` / GraphQL depth, ReDoS, unthrottled LLM token/embedding loop | `ssrf-webhooks-and-api-abuse` / `llm-rag-security-audit` |
| **E**levation of Privilege | Can a user/agent gain admin, host, or CI write access? | `role` in `req.body`, MCP tool shell exec without HITL, `pull_request_target` | `mcp-and-agent-tool-security` / `cicd-and-supply-chain-audit` |

### Python/FastAPI Boundary Example: Missing Tenant Filter in RAG Retrieval

#### ❌ Vulnerable: Unfiltered Vector Search Crossing Tenant Boundaries

```python
# app/api/rag.py
from fastapi import APIRouter, Depends
from app.auth import get_current_user
from app.db import qdrant_client, openai_client

router = APIRouter()

@router.post("/ask")
async def ask_docs(question: str, user=Depends(get_current_user)):
    emb = (await openai_client.embeddings.create(input=question, model="text-embedding-3-small")).data[0].embedding
    # ❌ Information Disclosure: searches ALL tenants' embeddings; retrieved chunks leak into prompt!
    hits = qdrant_client.search(collection_name="org_docs", query_vector=emb, limit=5)
    return {"context": [h.payload["text"] for h in hits]}
```

#### ✅ Secure Remediation: Mandatory Server-Derived Tenant Filter + Boundary Verification Test

```python
# app/api/rag.py
from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from qdrant_client.models import Filter, FieldCondition, MatchValue
from app.auth import get_current_user
from app.db import qdrant_client, openai_client

router = APIRouter()

class AskRequest(BaseModel):
    question: str = Field(min_length=1, max_length=2000)

@router.post("/ask")
async def ask_docs(body: AskRequest, user=Depends(get_current_user)):
    emb = (await openai_client.embeddings.create(input=body.question, model="text-embedding-3-small")).data[0].embedding
    tenant_filter = Filter(
        must=[FieldCondition(key="org_id", match=MatchValue(value=str(user.org_id)))]
    )
    hits = qdrant_client.search(
        collection_name="org_docs",
        query_vector=emb,
        query_filter=tenant_filter,
        limit=5,
    )
    return {"context": [h.payload["text"] for h in hits]}
```

### Verification / Regression Test (Pytest)

```python
# tests/test_rag_tenant_isolation.py
def test_rag_query_enforces_caller_org_filter(client, auth_headers_org_a, mock_qdrant):
    res = client.post("/ask", json={"question": "Q4 revenue"}, headers=auth_headers_org_a)
    assert res.status_code == 200
    call_kwargs = mock_qdrant.search.call_args.kwargs
    must_conditions = call_kwargs["query_filter"].must
    assert any(c.key == "org_id" and c.match.value == "org_a" for c in must_conditions)
```

---

## 4. Threat Model Output Artifact (Target Format)

Before entering Phase 3, record a compact 15-line Threat Model Summary:
1. **Repo Mode & Runtime**: e.g., `Next.js 15 App Router + Prisma/PostgreSQL + Stripe + OpenAI + MCP Server on AWS ECS`.
2. **Top 3 Crown Jewels**: e.g., `Tenant Postgres rows`, `Stripe webhook secret & billing state`, `ECS Task IAM Role`.
3. **Top 3 Ingress Threats**: e.g., `Unauthenticated Server Actions`, `Indirect prompt injection in uploaded PDFs`, `SSRF in webhook tester`.
4. **Specialist Dispatch Queue**: Ordered list of skills to run next (`P0` -> `P1` -> `Gate`).
