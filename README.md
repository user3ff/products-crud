# Products CRUD (hardened Express + Bootstrap + Axios)

Products with categories, image uploads and authenticated editing.

## Run

```bash
npm install            # commit the generated package-lock.json
npm start              # http://localhost:3000
```

**First run:** an `admin` account is created and its random password is printed once in the console.
To choose it yourself, start with `ADMIN_PASSWORD='at-least-12-characters'` on the first run.
Change it any time with the "Change password" button.

### Production

```bash
NODE_ENV=production JWT_SECRET="$(openssl rand -hex 32)" TRUST_PROXY=1 npm start
```

- The app **refuses to start** in production without a `JWT_SECRET` of 32+ characters.
- Run it behind an HTTPS reverse proxy. In production the session cookie is `Secure` + `__Host-`
  prefixed, so it will not work over plain HTTP.
- `TRUST_PROXY=1` (number of proxies in front) makes rate limiting and logs use the real client IP.
- Use `npm ci` in deployments so the locked dependency versions are installed. Run `npm audit` regularly.

## API

| Method | Endpoint | Access |
|---|---|---|
| POST | `/api/auth/login` | public, rate limited |
| GET | `/api/auth/me` | public (returns `user: null` when signed out) |
| POST | `/api/auth/logout` | public |
| POST | `/api/auth/password` | signed in |
| GET | `/api/categories`, `/api/products`, `/api/products/:id` | public |
| POST/PUT/DELETE | `/api/categories`, `/api/products` | signed in + CSRF header |

## OWASP Top 10 (2021) mapping

| Risk | Controls in this app |
|---|---|
| **A01 Broken Access Control** | Every write route is behind `requireAuth` (server side, deny by default). Sessions are `HttpOnly`, `SameSite=Strict` cookies. Writes also need a per-session CSRF token header and a same-origin `Origin` check. IDs are strictly validated; image paths use `basename` (no path traversal); request bodies are whitelisted (no mass assignment). |
| **A02 Cryptographic Failures** | Passwords hashed with bcrypt (cost 12). JWT signed with HS256, algorithm pinned, issuer/audience checked, 2 h expiry. Production requires a strong `JWT_SECRET`, `Secure` cookies, HSTS. Secrets are never logged or returned. |
| **A03 Injection** | No SQL/shell/eval. All inputs are type-checked and length/format validated server side. Client output is HTML-escaped, and a strict Content-Security-Policy (`script-src 'self'`, no inline scripts) backs it up. |
| **A04 Insecure Design** | Rate limits (login, writes, whole API), 10 KB JSON limit, upload limits (2 MB, 1 file, field caps), list results capped at 200. Uploads accept only images and are checked by magic bytes; stored under random server-made names. |
| **A05 Security Misconfiguration** | `helmet` headers (CSP, frame-ancestors none, nosniff, Referrer-Policy, HSTS). No stack traces to clients. `X-Powered-By` removed. Uploads served with `CSP: sandbox` and `nosniff`. Data, log and DB files are created with owner-only permissions. Only three vendor files are exposed from `node_modules`. |
| **A06 Vulnerable Components** | Few, current dependencies (multer 2.x, not the vulnerable 1.x). No CDN scripts. `npm run audit` and `npm ci` with a lockfile. |
| **A07 Identification & Authentication Failures** | No default credentials (random first-run password; old `admin123` is auto-reset). Min 12-char passwords, change-password flow that revokes all other sessions, login throttling, generic error messages and equalised timing (no user enumeration), server-side logout. |
| **A08 Software & Data Integrity Failures** | Front-end libraries are served locally from locked npm packages (no unpinned third-party scripts). JWT algorithm pinned. DB writes are atomic. No deserialisation of untrusted data beyond JSON. |
| **A09 Logging & Monitoring Failures** | JSON audit log (`logs/audit.log` and console): logins (success/failure), logouts, password changes, CSRF/origin failures, auth failures, rate-limit hits, rejected uploads and every create/update/delete. Rotate and monitor this file in production. |
| **A10 SSRF** | The server never fetches a URL supplied by a user (images are uploaded files, not URLs). |

## Known limits (be aware)

- Rate-limit counters and logout revocations are in memory: fine for one instance, use a shared store (Redis) if you scale out.
- JSON-file storage is for small deployments; use a real database with parameterised queries for more.
- Single admin account, no MFA. Uploaded images are validated, not re-encoded.
- This is hardening by design, not a penetration test. Run OWASP ZAP or similar before going live.
