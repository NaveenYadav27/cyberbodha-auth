-- CyberBodha Shared Identity & Entitlement Service
-- Migration 0002: Seed canonical courses and OIDC client registrations (without secrets).
-- Client secrets are supplied at runtime via Worker secret OIDC_CLIENT_SECRETS_JSON.

INSERT OR IGNORE INTO courses (slug, academy, title, description, launch_url, published, created_at, updated_at)
VALUES
  (
    'soc-analyst-professional',
    'socacademy',
    'SOC Analyst Professional Program',
    'SOC monitoring, alert triage, SIEM investigation, MITRE ATT&CK mapping, and hands-on SOC practical labs.',
    'https://socacademy.cyberbodha.com',
    1,
    '2026-12-01T00:00:00.000Z',
    '2026-12-01T00:00:00.000Z'
  ),
  (
    'soc-grc-governance',
    'socacademy',
    'GRC & Security Operations Governance',
    'Governance, risk management, compliance frameworks, audit readiness, and SOC-GRC integration labs.',
    'https://socacademy.cyberbodha.com',
    1,
    '2026-12-01T00:00:00.000Z',
    '2026-12-01T00:00:00.000Z'
  ),
  (
    'siem-engineering-operations',
    'socacademy',
    'SIEM Engineering & Detection Operations',
    'Telemetry pipelines, detection-as-code with Sigma, correlation tuning, and SOC tooling labs.',
    'https://socacademy.cyberbodha.com',
    1,
    '2026-12-01T00:00:00.000Z',
    '2026-12-01T00:00:00.000Z'
  ),
  (
    'ceh-v13-ai-ethical-hacking',
    'ethicalacademy',
    'CEH v13 AI Integrated Ethical Hacking',
    'AI-integrated ethical hacking curriculum, guided reconnaissance and exploitation labs, assessments, and portfolio proof.',
    'https://ethicalacademy.cyberbodha.com',
    1,
    '2026-12-01T00:00:00.000Z',
    '2026-12-01T00:00:00.000Z'
  ),
  (
    'vapt-professional',
    'ethicalacademy',
    'Vulnerability Assessment & Penetration Testing Professional',
    'End-to-end web, API, and network penetration testing labs, validation workflows, and audit reporting.',
    'https://ethicalacademy.cyberbodha.com',
    1,
    '2026-12-01T00:00:00.000Z',
    '2026-12-01T00:00:00.000Z'
  ),
  (
    'linux-networking-cybersecurity',
    'cyberbodha',
    'Linux & Networking for Cybersecurity',
    'Foundational Linux administration, TCP/IP packet analysis, and network hardening labs.',
    'https://cyberbodha.com/courses/linux-networking-cybersecurity',
    1,
    '2026-12-01T00:00:00.000Z',
    '2026-12-01T00:00:00.000Z'
  ),
  (
    'cybersecurity-career-accelerator',
    'cyberbodha',
    'Cybersecurity Career Accelerator',
    'Structured career foundation pathway across defensive operations, offensive security, and portfolio mentorship.',
    'https://cyberbodha.com/courses/cybersecurity-career-accelerator',
    1,
    '2026-12-01T00:00:00.000Z',
    '2026-12-01T00:00:00.000Z'
  );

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
    'cyberbodha-website',
    'CyberBodha Primary Website',
    'cyberbodha',
    'confidential',
    NULL,
    '["https://cyberbodha.com/auth/callback","http://localhost:3000/auth/callback","http://127.0.0.1:3000/auth/callback"]',
    '["https://cyberbodha.com/","http://localhost:3000/","http://127.0.0.1:3000/"]',
    'openid profile email entitlements admin',
    '2026-12-01T00:00:00.000Z'
  ),
  (
    'socacademy',
    'CyberBodha SOC Academy',
    'socacademy',
    'confidential',
    NULL,
    '["https://socacademy.cyberbodha.com/api/auth/oidc/callback","http://localhost:4000/api/auth/oidc/callback","http://localhost:5173/api/auth/oidc/callback"]',
    '["https://socacademy.cyberbodha.com/","http://localhost:4000/","http://localhost:5173/"]',
    'openid profile email entitlements',
    '2026-12-01T00:00:00.000Z'
  ),
  (
    'ethicalacademy',
    'CyberBodha Ethical Academy',
    'ethicalacademy',
    'confidential',
    NULL,
    '["https://ethicalacademy.cyberbodha.com/auth/callback","http://localhost:4173/auth/callback","http://127.0.0.1:4173/auth/callback"]',
    '["https://ethicalacademy.cyberbodha.com/","http://localhost:4173/","http://127.0.0.1:4173/"]',
    'openid profile email entitlements',
    '2026-12-01T00:00:00.000Z'
  );
