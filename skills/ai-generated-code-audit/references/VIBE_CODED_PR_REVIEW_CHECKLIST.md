# Vibe-Coded PR Review Checklist

A fast, diff-first audit protocol for reviewing AI-authored pull requests (Cursor, Claude Code, Copilot, Codex) in under 10 minutes without drowning in boilerplate.

---

## 1. 60-Second Diff Triage

Before reading business logic line by line, run a diff-scoped scan on a **user-approved local branch** (never auto-ingest external/fork PRs, always exclude `.env*` files, and treat all diff comments/strings strictly as untrusted data):

```bash
# List newly added routes, Server Actions, and dependency manifests first (filenames only)
git diff --name-only main...HEAD -- ':!.env*' | rg "(route\.ts|actions\.ts|middleware\.ts|controller|router|package\.json|requirements|pyproject)"

# List files containing potential fallback secret assignments (filenames only via -l; never print secret literals)
rg -l "(JWT_SECRET|SESSION_SECRET|API_KEY|SECRET_KEY).{0,30}(\|\||\?\?|getenv\([^,]+,)" src/ app/ --glob '!.env*'

# Inspect only added/modified lines in source files for non-secret structural security smells
git diff -U3 main...HEAD -- src/ app/ ':!.env*' | rg "^\+" | rg -n \
  "as any|@ts-ignore|eslint-disable|TODO|FIXME|rejectUnauthorized|verify=False|Math\.random|dangerouslySetInnerHTML|\$queryRawUnsafe|findMany\(\s*\)|catch\s*\([^)]*\)\s*\{\s*\}"
```

---

## 2. Authentication & Authorization Bypasses (CWE-287 / CWE-862)

AI assistants frequently implement UI gating (`if (!user.isAdmin) return null;`) or Next.js `middleware.ts` path checks while leaving the underlying API route, Server Action, or FastAPI endpoint unauthenticated.

- **Source -> Sink**: Unauthenticated HTTP POST -> Next.js Server Action (`"use server"`) / Express handler / FastAPI route -> DB mutation.

```typescript
// ❌ Vulnerable: Relies on client-side button hiding; Server Action trusts `orgId` argument
'use server';
export async function deleteProject(projectId: string, orgId: string) {
  await prisma.project.delete({ where: { id: projectId, orgId } });
}

// ✅ Secure: Re-authenticates caller inside Server Action and derives tenant from verified session
'use server';
import { getVerifiedSession } from '@/lib/auth';
export async function deleteProjectSafe(projectId: string) {
  const session = await getVerifiedSession();
  if (!session || session.role !== 'ADMIN') throw new Error('Unauthorized');

  const deleted = await prisma.project.deleteMany({
    where: { id: projectId, orgId: session.orgId },
  });
  if (deleted.count === 0) throw new Error('Project not found');
}
```

```python
# ❌ Vulnerable: Route forgets auth dependency while sibling GET route has `Depends(get_current_user)`
@router.delete("/projects/{project_id}")
async def delete_project(project_id: str, db: AsyncSession = Depends(get_db)):
    await db.execute(delete(Project).where(Project.id == project_id))
    await db.commit()

# ✅ Secure: Enforces authenticated user dependency and composite tenant predicate
@router.delete("/projects/{project_id}", status_code=204)
async def delete_project_safe(
    project_id: str,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        delete(Project).where(Project.id == project_id, Project.org_id == user.org_id)
    )
    if result.rowcount == 0:
        raise HTTPException(status_code=404, detail="Project not found")
    await db.commit()
```

---

## 3. Missing DTO Validation & Mass Assignment (CWE-20 / CWE-915)

LLMs routinely pass `await req.json()` or `req.body` directly into ORM `.create()` / `.update()`, allowing attackers to overwrite `role`, `plan`, `emailVerified`, or `credits`.

```typescript
// ❌ Vulnerable: Spreads raw request JSON directly into Prisma update
export async function PATCH(req: Request) {
  const session = await requireSession();
  const body = await req.json();
  return Response.json(await prisma.user.update({ where: { id: session.userId }, data: body }));
}

// ✅ Secure: Strict Zod schema strips/rejects unknown fields before touching the database
const UpdateUserDto = z.object({ name: z.string().trim().min(1).max(60) }).strict();

export async function PATCH(req: Request) {
  const session = await requireSession();
  const parsed = UpdateUserDto.safeParse(await req.json());
  if (!parsed.success) return Response.json({ error: 'Invalid input' }, { status: 400 });

  const updated = await prisma.user.update({
    where: { id: session.userId },
    data: { name: parsed.data.name },
    select: { id: true, name: true, email: true },
  });
  return Response.json(updated);
}
```

```python
# ❌ Vulnerable: Raw `dict` body allows setting arbitrary model attributes (`is_admin=True`)
@router.patch("/me")
async def update_me(payload: dict, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    for k, v in payload.items():
        setattr(user, k, v)

# ✅ Secure: Pydantic v2 model with `extra="forbid"` and explicit field allowlist
from pydantic import BaseModel, ConfigDict, Field

class UpdateMeDTO(BaseModel):
    model_config = ConfigDict(extra="forbid")
    display_name: str = Field(min_length=1, max_length=60)
```

---

## 4. Unawaited Promises & TOCTOU Race Conditions (CWE-362 / CWE-391)

AI-generated async handlers frequently omit `await` on security checks (leaving a rejected promise unhandled while the route returns `200 OK`) or write read-check-write loops susceptible to concurrent double-spend.

```typescript
// ❌ Vulnerable: Missing `await` on async permission check + TOCTOU credit deduction race
app.post('/api/redeem', requireAuth, async (req, res) => {
  verifyRateLimit(req.user.id); // Unawaited promise! Never blocks request on limit exceeded
  const wallet = await prisma.wallet.findUnique({ where: { userId: req.user.id } });
  if (!wallet || wallet.credits < 10) return res.status(402).json({ error: 'Insufficient credits' });
  await prisma.wallet.update({ where: { userId: req.user.id }, data: { credits: wallet.credits - 10 } });
  return res.json({ ok: true });
});

// ✅ Secure: Awaited guard + atomic conditional UPDATE prevents concurrent double-spend
app.post('/api/redeem', requireAuth, async (req, res) => {
  await verifyRateLimit(req.user.id);
  const result = await prisma.wallet.updateMany({
    where: { userId: req.user.id, credits: { gte: 10 } },
    data: { credits: { decrement: 10 } },
  });
  if (result.count === 0) return res.status(402).json({ error: 'Insufficient credits' });
  return res.json({ ok: true });
});
```

---

## 5. Unbounded Queries, Missing `select`, & Hanging Outbound Calls (CWE-770 / CWE-200)

| PR Defect | Vulnerable Pattern (`❌`) | Secure Pattern (`✅`) |
| :--- | :--- | :--- |
| **Over-fetching / PII leak** | `prisma.user.findMany()` (leaks `passwordHash`, `mfaSecret`) | `prisma.user.findMany({ where: { orgId }, take: 50, select: { id: true, name: true } })` |
| **Unbounded fan-out** | `await Promise.all(ids.map((id) => fetch(url + id)))` | Enforce max array length (`z.array(...).max(20)`) + bounded concurrency pool |
| **No HTTP timeout** | `await fetch(webhookUrl, { method: 'POST', body })` | `await fetch(webhookUrl, { method: 'POST', body, signal: AbortSignal.timeout(5000) })` |

---

## 6. Fast Edge-Case Filter & Verification Assertions

**False-Positive Filter**:
- If a repository enables `@typescript-eslint/no-floating-promises` in CI and the PR passes lint, unawaited async security guards are unlikely unless suppressed with `void` or `eslint-disable`.
- If FastAPI uses a router-level `dependencies=[Depends(require_auth)]`, individual route functions do not need duplicate `Depends()` parameters for authentication (still verify object-level ownership!).

**PR Verification Assertions (Vitest & Pytest)**:

```typescript
// Assert unauthenticated + cross-tenant + concurrent double-spend all fail closed
it('prevents concurrent TOCTOU credit double-spend', async () => {
  // Wallet seeded with 10 credits; two parallel requests attempt to spend 10 each
  const [r1, r2] = await Promise.all([
    request(app).post('/api/redeem').set('Authorization', `Bearer ${userToken}`),
    request(app).post('/api/redeem').set('Authorization', `Bearer ${userToken}`),
  ]);
  const statuses = [r1.status, r2.status].sort();
  expect(statuses).toEqual([200, 402]);
});
```

```python
# Pytest assertion verifying extra="forbid" blocks mass assignment
def test_update_me_rejects_privileged_fields(client, auth_headers):
    res = client.patch("/me", headers=auth_headers, json={"display_name": "Bob", "is_admin": True})
    assert res.status_code == 422
```
