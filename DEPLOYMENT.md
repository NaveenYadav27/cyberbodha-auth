# CyberBodha Auth — Independent Deployment & Rollback Runbook

> **Production Safety Rule:** Never modify DNS (`auth.cyberbodha.com`), Cloudflare routes, or production secrets without explicit approval. Always deploy and test on the isolated `preview` environment first.

## 1. Preview Environment Provisioning

1. **Create Preview D1 Database:**
   ```bash
   npx wrangler d1 create cyberbodha-auth-db-preview
   ```
   Copy the returned `database_id` into `wrangler.jsonc` under `env.preview.d1_databases[0].database_id`.

2. **Apply D1 Migrations & Preview-Only OAuth Clients (Preview D1 ONLY):**
   ```bash
   npm run db:migrate:preview
   npx wrangler d1 execute cyberbodha-auth-db-preview --remote --file=scripts/seed-preview-clients.sql
   ```
   > Preview uses explicit `*-preview` client IDs (`cyberbodha-website-preview`, `socacademy-preview`, `ethicalacademy-preview`) and `ISSUER_URL=https://cyberbodha-auth-preview.<account>.workers.dev`, guaranteeing strict issuer and audience isolation from production.

3. **Generate and Set Preview Secrets (Never Commit to Git, Never Reuse Production Keys):**
   ```bash
   npm run keygen
   npx wrangler secret put OIDC_SIGNING_PRIVATE_JWK --env preview
   npx wrangler secret put OIDC_CLIENT_SECRETS_JSON --env preview
   npx wrangler secret put SERVICE_API_KEYS --env preview
   npx wrangler secret put BOOTSTRAP_ADMIN_SECRET --env preview
   ```
   Set `ALLOWED_PREVIEW_REDIRECT_ORIGINS` (comma-separated preview origins of `cyberbodha-website`, `socacademy`, and `cyberbodha-cehv13-AI`) in `wrangler.jsonc` under `env.preview.vars` or Cloudflare Dashboard.
   Example `OIDC_CLIENT_SECRETS_JSON` (preview):
   ```json
   {
     "cyberbodha-website-preview": "<strong-preview-secret-1>",
     "socacademy-preview": "<strong-preview-secret-2>",
     "ethicalacademy-preview": "<strong-preview-secret-3>"
   }
   ```
   Example `SERVICE_API_KEYS` (preview):
   ```text
   cyberbodha-website-preview:<key-1>,socacademy-preview:<key-2>,ethicalacademy-preview:<key-3>
   ```

4. **Deploy Preview Worker:**
   ```bash
   npm run deploy:preview
   ```

5. **Bootstrap First Admin (Preview):**
   ```bash
   curl -X POST https://cyberbodha-auth-preview.<account>.workers.dev/api/v1/bootstrap \
     -H "Content-Type: application/json" \
     -H "X-Bootstrap-Secret: <BOOTSTRAP_ADMIN_SECRET>" \
     -d '{"email":"admin@cyberbodha.com","password":"<strong-password>","full_name":"CyberBodha Admin"}'
   ```

## 2. Production Cutover (Approval Required)

1. Provision production D1 database (`cyberbodha-auth-db`), apply migrations, and set production Worker secrets (`OIDC_SIGNING_PRIVATE_JWK`, `OIDC_CLIENT_SECRETS_JSON`, `SERVICE_API_KEYS`).
2. Deploy `cyberbodha-auth` Worker and bind custom domain `auth.cyberbodha.com` (Cloudflare Workers Custom Domain — automatically manages DNS & TLS).
3. Verify:
   - `GET https://auth.cyberbodha.com/health` → `200 OK`
   - `GET https://auth.cyberbodha.com/.well-known/openid-configuration` → valid discovery doc
   - `GET https://auth.cyberbodha.com/.well-known/jwks.json` → active ES256 public key

## 3. Independent Rollback

`cyberbodha-auth` is deployed independently from `cyberbodha.com`, `socacademy.cyberbodha.com`, and `ethicalacademy.cyberbodha.com`.

```bash
npx wrangler deployments list
npx wrangler rollback <deployment-id>
```
