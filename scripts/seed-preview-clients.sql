-- Preview-Only OAuth Client Seed (DO NOT APPLY TO PRODUCTION D1)
-- Provides explicit client_id / JWT audience separation between preview and production.
-- Redirect URIs exclude all production *.cyberbodha.com domains; add your preview
-- Cloudflare Pages/Workers origins via ALLOWED_PREVIEW_REDIRECT_ORIGINS.

INSERT OR IGNORE INTO oauth_clients (
  client_id,
  name,
  academy,
  client_type,
  client_secret_hash,
  redirect_uris_json,
  post_logout_redirect_uris_json,
  allowed_scopes,
  created_at
)
VALUES
  (
    'cyberbodha-website-preview',
    'CyberBodha Primary Website (Preview)',
    'cyberbodha',
    'confidential',
    NULL,
    '["http://localhost:3000/auth/callback","http://127.0.0.1:3000/auth/callback"]',
    '["http://localhost:3000/","http://127.0.0.1:3000/"]',
    'openid profile email entitlements admin',
    '2026-12-01T00:00:00.000Z'
  ),
  (
    'socacademy-preview',
    'CyberBodha SOC Academy (Preview)',
    'socacademy',
    'confidential',
    NULL,
    '["http://localhost:4000/api/auth/oidc/callback","http://localhost:5173/api/auth/oidc/callback"]',
    '["http://localhost:4000/","http://localhost:5173/"]',
    'openid profile email entitlements',
    '2026-12-01T00:00:00.000Z'
  ),
  (
    'ethicalacademy-preview',
    'CyberBodha Ethical Academy (Preview)',
    'ethicalacademy',
    'confidential',
    NULL,
    '["http://localhost:4173/auth/callback","http://127.0.0.1:4173/auth/callback"]',
    '["http://localhost:4173/","http://127.0.0.1:4173/"]',
    'openid profile email entitlements',
    '2026-12-01T00:00:00.000Z'
  );
