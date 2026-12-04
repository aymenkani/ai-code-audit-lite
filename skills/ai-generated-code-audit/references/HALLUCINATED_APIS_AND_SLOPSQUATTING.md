# Hallucinated APIs, Deprecated Crypto & Slopsquatting Audit

LLMs regularly invent plausible-sounding security flags, mix deprecated major-version APIs, and cite nonexistent npm/PyPI packages that threat actors register as malicious "slopsquatted" dependencies. This guide provides detection workflows, vulnerable vs. verified patterns, and registry verification commands.

---

## 1. Hallucinated SDK & Middleware Security Flags (CWE-636 / CWE-1188)

Because JavaScript object literals and Python `**kwargs` often accept extra keys—or LLMs add `as any` to silence TypeScript errors—invented security flags fail silently at runtime while giving reviewers false confidence.

- **Source -> Sink**: Untyped config object / `as any` cast -> security middleware (`cors`, `helmet`, `express-rate-limit`, `express-session`, `jsonwebtoken`, FastAPI middleware) -> security control silently falls back to permissive defaults.

```typescript
// ❌ Vulnerable: Invented option names (`allowedOrigins`, `maxRequests`, `windowSeconds`) silently ignored
import cors from 'cors';
import rateLimit from 'express-rate-limit';

app.use(cors({ allowedOrigins: ['https://app.example.com'], credentials: true } as any));
app.use('/api/login', rateLimit({ maxRequests: 5, windowSeconds: 60 } as any)); // Falls back to default 15m / 100 reqs or fails!

// ✅ Secure: Strictly typed options verified against installed @types/* definitions
app.use(cors({ origin: ['https://app.example.com'], credentials: true }));
app.use(
  '/api/login',
  rateLimit({
    windowMs: 60 * 1000,
    limit: 5,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
  }),
);
```

```python
# ❌ Vulnerable: Hallucinated JWT verification flag `verify_signature` without `algorithms` or wrong kwarg
import jwt
# In PyJWT 2.x, omitting `algorithms` raises InvalidAlgorithmError OR AI disables verification via options!
claims = jwt.decode(token, PUBLIC_KEY, options={"verify_exp": True, "verify_signature": False})

# ✅ Secure: Explicit signature verification, algorithm pinning, and audience/issuer checks
claims = jwt.decode(
    token,
    PUBLIC_KEY,
    algorithms=["RS256"],
    audience="api.example.com",
    issuer="https://auth.example.com",
    options={"require": ["exp", "sub", "aud", "iss"]},
)
```

### Common LLM Middleware Hallucinations to Verify Against `node_modules/`

| Library | Hallucinated / Stale Flag (`❌`) | Real Current API (`✅`) |
| :--- | :--- | :--- |
| `cors` | `allowedOrigins`, `allowCredentials` | `origin`, `credentials` |
| `express-rate-limit` v7 | `maxRequests`, `windowSeconds`, `max` (deprecated) | `limit`, `windowMs` |
| `helmet` v7+ | `xssFilter: true` (removed/deprecated), `hidePoweredBy` | Enabled by default; configure `contentSecurityPolicy`, `xPoweredBy: false` |
| `jsonwebtoken` | `jwt.decode(token, secret)` (ignores signature!) | `jwt.verify(token, secret, { algorithms: ['HS256'] })` |
| `express-session` | `cookie: { secure: true }` without `app.set('trust proxy', 1)` behind TLS proxy | Set `httpOnly: true`, `sameSite: 'lax'`, `secure: process.env.NODE_ENV === 'production'`, and `trust proxy` |

---

## 2. Deprecated Crypto Defaults & Broken Primitives (CWE-327 / CWE-328)

LLMs trained on legacy StackOverflow snippets generate removed or broken cryptographic calls (`crypto.createCipher`, static IVs, ECB mode, unsalted SHA-256/MD5 password hashes).

```typescript
// ❌ Vulnerable: `createCipher` uses broken EVP_BytesToKey (no random IV) and was removed in Node.js 22+
import crypto from 'node:crypto';
export function encryptLegacy(text: string, key: string) {
  const cipher = crypto.createCipher('aes-256-cbc', key);
  return cipher.update(text, 'utf8', 'hex') + cipher.final('hex');
}

// ✅ Secure: Authenticated encryption (AES-256-GCM) with unique 96-bit CSPRNG IV and auth tag
export function encryptGcm(plaintext: string, key32Bytes: Buffer): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key32Bytes, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, ciphertext]).toString('base64url');
}
```

```python
# ❌ Vulnerable: Raw SHA-256 without salt/work-factor or unmaintained passlib defaults
import hashlib
def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()

# ✅ Secure: Argon2id via `argon2-cffi` (memory-hard, salted by default)
from argon2 import PasswordHasher
ph = PasswordHasher()

def hash_password_safe(password: str) -> str:
    return ph.hash(password)
```

---

## 3. Detecting Phantom & Slopsquatted Dependencies (CWE-829 / Supply Chain)

When an LLM invents a helper package (e.g., `next-auth-rate-limiter`, `fastapi-jwt-shield`, `zod-xss-sanitizer`), two outcomes occur:
1. **Phantom Package**: `npm install` / `pip install` fails—or worse, the agent edits `package.json` without installing, breaking CI.
2. **Slopsquatting**: Attackers monitor common LLM package hallucinations, register those exact names on npm or PyPI with malicious `postinstall` / `setup.py` hooks, and wait for developers to blindly install them.

### Registry & Lockfile Verification Protocol

Run these checks on every newly introduced package in a PR diff:

```bash
# 1. List newly added dependencies in the current PR
git diff origin/main...HEAD -- package.json requirements.txt pyproject.toml

# 2. Verify npm package existence, creation timestamp, maintainers, and lifecycle scripts
npm view <pkg> name time.created time.modified maintainers dist-tags repository.url --json
npm view <pkg> scripts --json  # Flag any `preinstall`, `install`, or `postinstall` script!

# 3. Verify PyPI package metadata, release count, and author/maintainer history
curl -sS "https://pypi.org/pypi/<pkg>/json" | jq '{name: .info.name, author: .info.author, summary: .info.summary, first_release: (.releases | to_entries | first | .key)}'

# 4. Enforce lockfile integrity and block arbitrary install scripts during verification
npm ci --ignore-scripts
pip install --require-hashes -r requirements.lock
```

### Red Flags for Slopsquatted or Typosquatted Packages

| Signal | Risk Assessment | Required Action |
| :--- | :--- | :--- |
| Created within last 30–90 days with `< 100` weekly downloads | **High (Potential Slopsquat)** | Reject package; replace with verified stdlib or official SDK |
| Contains `postinstall` / `preinstall` shell scripts in a utility lib | **Critical (Supply-Chain Execution)** | Inspect unpacked tarball (`npm pack <pkg>`) before running |
| Name swaps hyphens/scopes of official SDK (e.g., `zod-validate` vs `zod`) | **High (Typosquat / Confusion)** | Confirm exact official org scope (`@modelcontextprotocol/sdk`, `jose`) |
| Accompanied by `as any` or `declare module '<pkg>'` in `src/` | **High (Hallucinated API)** | Verify real exports in `node_modules/<pkg>/package.json` |

---

## 4. Audit Grep Patterns & Edge Cases

```bash
# Hunt type suppressions often inserted to mask hallucinated API options
rg -n "as any|@ts-ignore|@ts-expect-error|declare module ['\"]" src/ app/

# Hunt deprecated/insecure crypto and unverified JWT decode calls
rg -n "createCipher\(|createDecipher\(|createHash\(['\"](md5|sha1)['\"]\)|jwt\.decode\(" src/ app/
rg -n "hashlib\.(md5|sha1|sha256)\(|verify_signature[\"']:\s*False|algorithms=\[[\"']none" src/ app/
```

**Edge Cases**:
- `jwt.decode()` used strictly for reading an unverified `kid` header **before** passing the matching public key into `jwt.verify()` is valid only if `jwt.verify()` executes unconditionally afterward and rejects `alg: none`.
- `hashlib.sha256` used for content-addressable cache keys, webhook payload digests, or hashing high-entropy API tokens (`>= 256` bits) is valid; it is only vulnerable when used for user passwords or unkeyed message authentication.

## 5. Verification Test (Crypto & Package Integrity)

```typescript
import { describe, it, expect } from 'vitest';
import jwt from 'jsonwebtoken';
import { encryptGcm } from '../src/crypto';

describe('API & Crypto Verification', () => {
  it('rejects unsigned alg:none or mismatched algorithm JWTs', () => {
    const forged = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url') +
      '.' + Buffer.from(JSON.stringify({ sub: 'admin' })).toString('base64url') + '.';
    expect(() => jwt.verify(forged, 'test-32-char-minimum-secret-key!!', { algorithms: ['HS256'] })).toThrow();
  });

  it('produces unique nonces for identical plaintexts under AES-256-GCM', () => {
    const key = Buffer.alloc(32, 7);
    expect(encryptGcm('secret', key)).not.toBe(encryptGcm('secret', key));
  });
});
```
