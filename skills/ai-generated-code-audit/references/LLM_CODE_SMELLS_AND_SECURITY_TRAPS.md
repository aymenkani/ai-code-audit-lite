# LLM Code Smells and Security Traps

A catalog of the highest-frequency security defects introduced by coding assistants (Cursor, Claude Code, Copilot, Codex) optimizing for fast compilation and happy-path execution, with TypeScript and Python remediations, source-to-sink traces, and verification tests.

---

## 1. Hardcoded Fallback Secrets (CWE-798 / CWE-1188)

LLMs routinely insert `|| 'dev-secret'` so apps boot without `.env` configuration. If a production deploy omits the variable, attackers forge JWTs or session cookies offline.

- **Source -> Sink**: Unset `process.env.JWT_SECRET` / `os.getenv(...)` -> `jwt.sign` / `jwt.verify` / session HMAC key.

```typescript
// ❌ Vulnerable: Predictable fallback secret allows trivial JWT forgery
import jwt from 'jsonwebtoken';
const JWT_SECRET = process.env.JWT_SECRET || 'super-secret-dev-key';
export const signToken = (userId: string) => jwt.sign({ sub: userId }, JWT_SECRET, { expiresIn: '1d' });

// ✅ Secure: Fail closed at startup with length validation
import { z } from 'zod';
const env = z.object({ JWT_SECRET: z.string().min(32) }).parse(process.env);
export const signTokenSafe = (userId: string) =>
  jwt.sign({ sub: userId }, env.JWT_SECRET, { algorithm: 'HS256', expiresIn: '15m' });
```

```python
# ❌ Vulnerable: Default string silently activates in misconfigured containers
import os, jwt
SECRET_KEY = os.getenv("SECRET_KEY", "changeme-dev-secret")

# ✅ Secure: Crash immediately on startup if missing or too short
SECRET_KEY = os.environ["SECRET_KEY"]
if len(SECRET_KEY) < 32:
    raise RuntimeError("SECRET_KEY must be at least 32 characters")
```

---

## 2. Permissive CORS with Credentials (CWE-942)

To silence browser CORS errors quickly, LLMs set `origin: true` (reflecting any `Origin` header) or `'*'` alongside `credentials: true`, allowing any malicious website to make credentialed cross-origin requests and read responses.

```typescript
// ❌ Vulnerable: Reflects arbitrary Origin + sends cookies/auth headers
import cors from 'cors';
app.use(cors({ origin: true, credentials: true }));

// ✅ Secure: Strict allowlist checked against exact origin strings
const ALLOWED_ORIGINS = new Set((process.env.CORS_ORIGINS ?? '').split(',').filter(Boolean));
app.use(
  cors({
    origin(origin, callback) {
      if (!origin || ALLOWED_ORIGINS.has(origin)) return callback(null, true);
      return callback(new Error('Origin not allowed by CORS'));
    },
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
  }),
);
```

```python
# ❌ Vulnerable: FastAPI wildcard + credentials or dynamic regex .*
from fastapi.middleware.cors import CORSMiddleware
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True, allow_methods=["*"], allow_headers=["*"])

# ✅ Secure: Explicit origin allowlist and bounded methods/headers
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://app.example.com", "https://admin.example.com"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)
```

---

## 3. Disabled TLS Certificate Verification (CWE-295)

When an AI-generated client hits a self-signed dev cert, LLMs disable TLS verification globally or per-socket, exposing traffic to active MITM interception.

```typescript
// ❌ Vulnerable: Disables TLS verification for the entire Node.js process or fetch/pg client
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });

// ✅ Secure: Enforce certificate validation; supply custom CA bundle if using private PKI
import fs from 'node:fs';
const poolSafe = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: true, ca: process.env.DB_CA_CERT ? fs.readFileSync(process.env.DB_CA_CERT, 'utf8') : undefined },
});
```

```python
# ❌ Vulnerable: Disables TLS verification on outbound webhook/API calls
import httpx
resp = httpx.post(webhook_url, json=payload, verify=False)

# ✅ Secure: Keep default verification=True (or pass path to pinned CA bundle)
resp = httpx.post(webhook_url, json=payload, verify=True, timeout=5.0)
```

---

## 4. Silent `catch` Blocks Around Auth & Webhooks (CWE-390 / CWE-636)

LLMs wrap token or signature verification in `try/catch` and swallow the exception or return `null`/`next()`, turning invalid-signature errors into silent passes or unauthenticated fallthroughs.

```typescript
// ❌ Vulnerable: Swallowed JWT/webhook verification failure lets request continue
export async function verifyWebhook(req: Request, res: Response, next: NextFunction) {
  try {
    stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature']!, process.env.STRIPE_WEBHOOK_SECRET!);
  } catch (e) {}
  return next(); // Executes even when signature verification threw!
}

// ✅ Secure: Fail closed immediately inside catch and log structured audit metadata
export async function verifyWebhookSafe(req: Request, res: Response, next: NextFunction) {
  try {
    const sig = req.headers['stripe-signature'];
    if (typeof sig !== 'string') return res.status(400).json({ error: 'Missing signature' });
    req.stripeEvent = stripe.webhooks.constructEvent(req.body, sig, process.env.STRIPE_WEBHOOK_SECRET!);
    return next();
  } catch (err) {
    logger.warn({ err, path: req.path }, 'Webhook signature verification failed');
    return res.status(401).json({ error: 'Invalid webhook signature' });
  }
}
```

```python
# ❌ Vulnerable: Bare except silently treats malformed token as valid or anonymous admin
try:
    claims = jwt.decode(token, PUBLIC_KEY, algorithms=["RS256"])
except Exception:
    pass

# ✅ Secure: Explicit exception handling with fail-closed HTTP 401
from fastapi import HTTPException, status
try:
    claims = jwt.decode(token, PUBLIC_KEY, algorithms=["RS256"])
except jwt.PyJWTError as exc:
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token") from exc
```

---

## 5. Missing Ownership Filters & Client-Trusted Identity (CWE-639 / CWE-915)

Generated CRUD handlers frequently trust `userId`, `role`, or `isAdmin` from `req.body` and query records by primary key `id` alone without scoping to the authenticated tenant.

- **Source -> Sink**: `req.body` / `req.params.id` -> `prisma.invoice.findUnique` / `prisma.user.update`.

```typescript
// ❌ Vulnerable: Trusts body.userId + body.role and queries invoice without caller ownership
app.patch('/api/invoices/:id', requireAuth, async (req, res) => {
  const invoice = await prisma.invoice.findUnique({ where: { id: req.params.id } });
  const updated = await prisma.user.update({ where: { id: req.body.userId }, data: req.body });
  res.json({ invoice, updated });
});

// ✅ Secure: Derives identity from verified session, scopes composite WHERE, and whitelists DTO fields
const UpdateProfileSchema = z.object({ displayName: z.string().min(1).max(80) }).strict();
app.patch('/api/invoices/:id', requireAuth, async (req, res) => {
  const parsed = UpdateProfileSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.flatten() });

  const invoice = await prisma.invoice.findFirst({
    where: { id: req.params.id, orgId: req.session.orgId },
  });
  if (!invoice) return res.status(404).json({ error: 'Not found' });
  return res.json(invoice);
});
```

---

## 6. XSS via `dangerouslySetInnerHTML`, Unbounded `findMany()`, & Weak PRNG

| Trap | Vulnerable (`❌`) | Secure Remediation (`✅`) |
| :--- | :--- | :--- |
| **DOM XSS (CWE-79)** | `<div dangerouslySetInnerHTML={{ __html: bioHtml }} />` | Render plain text `{bio}` or sanitize with `DOMPurify.sanitize(bioHtml, { ALLOWED_TAGS: ['b', 'i', 'a'] })` |
| **Unbounded Query (CWE-770)** | `await prisma.auditLog.findMany()` (returns entire table + sensitive cols) | `await prisma.auditLog.findMany({ where: { orgId }, take: 50, orderBy: { id: 'desc' }, select: { id: true, action: true } })` |
| **Weak PRNG (CWE-338)** | `Math.random().toString(36).slice(2, 8)` or Python `random.randint(100000, 999999)` | `crypto.randomInt(100000, 1000000)` / `crypto.randomBytes(32).toString('hex')` or `secrets.token_urlsafe(32)` |

---

## 7. Audit Search Commands & Edge Cases

```bash
# Scan TypeScript/JavaScript & Python repositories for high-signal LLM traps
# Filenames ONLY (-l) so hardcoded/fallback secret literals are never printed into model context
rg -l "(JWT_SECRET|SECRET_KEY|SESSION_SECRET).{0,25}(\|\||\?\?|getenv\([^)]+,)" src/ app/ --glob '!.env*'
rg -n "NODE_TLS_REJECT_UNAUTHORIZED|rejectUnauthorized:\s*false|verify\s*=\s*False" src/ app/
rg -n "origin:\s*(true|['\"]\*['\"])|allow_origins\s*=\s*\[['\"]\*['\"]\]" src/ app/
rg -n "Math\.random\(|random\.(randint|choice|random)\(|dangerouslySetInnerHTML" src/ app/
rg -n "\.findMany\(\s*\)|\.all\(\)" src/ app/
```

**Edge Cases**:
- `cors({ origin: '*' })` **without** `credentials: true` on truly public read-only assets (e.g., open documentation JSON) is low-risk; it becomes High/Critical when combined with `credentials: true`, cookie auth, or `origin: true` reflection.
- `findUnique({ where: { id } })` followed by an explicit `if (record.orgId !== session.orgId) throw new ForbiddenException()` is safe on reads, though composite `where` prevents timing/existence leaks and race conditions on writes.

## 8. Regression Verification Test (Vitest + Supertest)

```typescript
import request from 'supertest';
import { describe, it, expect } from 'vitest';
import { app } from '../src/app';

describe('LLM Trap Regression Guards', () => {
  it('blocks cross-tenant invoice access (BOLA) and rejects mass-assigned role field', async () => {
    const res = await request(app)
      .patch('/api/invoices/inv_tenant_b')
      .set('Authorization', `Bearer ${tenantAToken}`)
      .send({ displayName: 'Alice', role: 'ADMIN', userId: 'user_tenant_b' });

    expect(res.status).toBe(400); // .strict() rejects extra role/userId keys
  });

  it('rejects untrusted Origin on credentialed CORS preflight', async () => {
    const res = await request(app).options('/api/invoices/123').set('Origin', 'https://evil.attacker.test');
    expect(res.headers['access-control-allow-origin']).toBeUndefined();
  });
});
```
