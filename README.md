# CyberBodha Auth (`auth.cyberbodha.com`)

Independent Cloudflare Worker + D1 shared **OIDC (Authorization Code + PKCE)** identity and **course entitlement** service for the three-application CyberBodha ecosystem:

- `https://cyberbodha.com` (`cyberbodha-website`)
- `https://socacademy.cyberbodha.com` (`socacademy`)
- `https://ethicalacademy.cyberbodha.com` (`cyberbodha-cehv13-AI`)

## Security Architecture

- **OIDC Authorization Code Flow with mandatory PKCE (`S256`)** across all three origins.
- **No shared parent-domain cookies:** SSO session cookies on `auth.cyberbodha.com` are strictly host-only (`HttpOnly; Secure; SameSite=Lax; Path=/`, no `Domain=` attribute). Each academy maintains its own independent host-only session after completing OIDC PKCE.
- **Asymmetric ES256 JWTs + JWKS:** Access tokens and ID tokens are signed with ECDSA P-256 (`ES256`) and verified via `/.well-known/jwks.json`.
- **Real-time server-side entitlement & revocation verification:** Academy backends/edge functions verify course access via `POST /api/v1/entitlements/verify` using a server-to-server `X-Service-Key`. Revoking or expiring an enrollment immediately denies access.

## Endpoints

| Endpoint | Purpose |
| :--- | :--- |
| `GET /health` | Health check |
| `GET /.well-known/openid-configuration` | OIDC Discovery metadata |
| `GET /.well-known/jwks.json` | ES256 public JWKS for independent JWT verification |
| `GET/POST /oauth/authorize` | OIDC Authorization Code + PKCE (`S256`) sign-in endpoint |
| `POST /oauth/token` | Authorization code + PKCE exchange and refresh token rotation |
| `GET /oauth/userinfo` | Authenticated user identity & roles |
| `GET/POST /oauth/logout` | Revokes SSO session & refresh tokens |
| `GET /api/v1/courses` | Canonical published cross-academy course registry |
| `GET /api/v1/me/entitlements` | Current student's enrollments & launch URLs |
| `POST /api/v1/entitlements/verify` | Server-to-server live entitlement & revocation check |
| `POST /api/v1/bootstrap` | One-time first-admin bootstrap (only when 0 admins exist) |
| `GET/POST/PATCH /api/v1/admin/users` | Admin user & role management |
| `GET/POST/PATCH /api/v1/admin/enrollments` | Admin enrollment creation & expiry management |
| `POST /api/v1/admin/enrollments/:id/revoke` | Immediate enrollment revocation |
| `GET /api/v1/admin/audit` | Security & enrollment audit log |

## Local Development & Verification

```bash
npm install
npm run keygen          # Generate ES256 OIDC_SIGNING_PRIVATE_JWK
cp .dev.vars.example .dev.vars
npm run typecheck
npm test
npm run db:migrate:local
npm run dev
```

See [DEPLOYMENT.md](./DEPLOYMENT.md) for preview deployment, secrets setup, and production cutover instructions.
