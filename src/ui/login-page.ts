function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export interface LoginPageParams {
  clientName: string;
  clientId: string;
  redirectUri: string;
  scope: string;
  state: string;
  nonce: string;
  codeChallenge: string;
  codeChallengeMethod: string;
  csrfToken: string;
  email?: string;
  error?: string;
}

export function renderLoginPage(params: LoginPageParams): string {
  const errorBlock = params.error
    ? `<div role="alert" class="alert">${escapeHtml(params.error)}</div>`
    : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Sign in | CyberBodha Identity</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #070d19;
      --surface: #0f172a;
      --border: #1e293b;
      --text: #f8fafc;
      --muted: #94a3b8;
      --accent: #ef4444;
      --accent-hover: #dc2626;
      --cyan: #38bdf8;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      display: grid;
      place-items: center;
      background: radial-gradient(circle at top, #13213c 0%, var(--bg) 60%);
      color: var(--text);
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      padding: 24px;
    }
    .card {
      width: 100%;
      max-width: 420px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 32px;
      box-shadow: 0 24px 64px rgba(0, 0, 0, 0.45);
    }
    .brand {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 20px;
    }
    .wordmark {
      font-size: 22px;
      font-weight: 800;
      letter-spacing: -0.02em;
    }
    .wordmark span { color: var(--accent); }
    .badge {
      font-size: 11px;
      font-weight: 600;
      color: var(--cyan);
      background: rgba(56, 189, 248, 0.12);
      border: 1px solid rgba(56, 189, 248, 0.25);
      padding: 3px 8px;
      border-radius: 999px;
    }
    h1 { font-size: 20px; margin: 0 0 6px; }
    p.sub { font-size: 13px; color: var(--muted); margin: 0 0 20px; line-height: 1.5; }
    .alert {
      background: rgba(239, 68, 68, 0.12);
      border: 1px solid rgba(239, 68, 68, 0.4);
      color: #fecaca;
      padding: 10px 12px;
      border-radius: 8px;
      font-size: 13px;
      margin-bottom: 16px;
    }
    label { display: block; font-size: 12px; font-weight: 600; color: #cbd5e1; margin-bottom: 6px; }
    input[type="email"], input[type="password"] {
      width: 100%;
      padding: 10px 12px;
      border-radius: 8px;
      border: 1px solid #334155;
      background: #020617;
      color: var(--text);
      font-size: 14px;
      margin-bottom: 14px;
    }
    input:focus {
      outline: 2px solid var(--cyan);
      border-color: transparent;
    }
    button[type="submit"] {
      width: 100%;
      padding: 11px 16px;
      border: 0;
      border-radius: 8px;
      background: var(--accent);
      color: #fff;
      font-size: 14px;
      font-weight: 700;
      cursor: pointer;
    }
    button[type="submit"]:hover { background: var(--accent-hover); }
    .meta {
      margin-top: 20px;
      padding-top: 16px;
      border-top: 1px solid var(--border);
      font-size: 12px;
      color: var(--muted);
      line-height: 1.5;
    }
    .meta a { color: var(--cyan); text-decoration: none; }
    .meta a:hover { text-decoration: underline; }
  </style>
</head>
<body>
  <main class="card">
    <div class="brand">
      <div class="wordmark">Cyber<span>Bodha</span></div>
      <span class="badge">OIDC · PKCE</span>
    </div>
    <h1>Student &amp; Staff Sign In</h1>
    <p class="sub">Sign in once to access <strong>${escapeHtml(params.clientName)}</strong> and your authorized CyberBodha academies.</p>
    ${errorBlock}
    <form method="POST" action="/oauth/authorize">
      <input type="hidden" name="csrf_token" value="${escapeHtml(params.csrfToken)}" />
      <input type="hidden" name="client_id" value="${escapeHtml(params.clientId)}" />
      <input type="hidden" name="redirect_uri" value="${escapeHtml(params.redirectUri)}" />
      <input type="hidden" name="response_type" value="code" />
      <input type="hidden" name="scope" value="${escapeHtml(params.scope)}" />
      <input type="hidden" name="state" value="${escapeHtml(params.state)}" />
      <input type="hidden" name="nonce" value="${escapeHtml(params.nonce)}" />
      <input type="hidden" name="code_challenge" value="${escapeHtml(params.codeChallenge)}" />
      <input type="hidden" name="code_challenge_method" value="${escapeHtml(params.codeChallengeMethod)}" />

      <label for="email">Email address</label>
      <input id="email" name="email" type="email" required autocomplete="email" value="${escapeHtml(params.email ?? "")}" placeholder="student@cyberbodha.com" />

      <label for="password">Password</label>
      <input id="password" name="password" type="password" required autocomplete="current-password" placeholder="Enter your password" />

      <button type="submit">Continue to ${escapeHtml(params.clientName)}</button>
    </form>
    <div class="meta">
      Protected by CyberBodha Central Identity (<code>auth.cyberbodha.com</code>).
      Need enrollment assistance? Return to <a href="https://cyberbodha.com">CyberBodha Home</a>.
    </div>
  </main>
</body>
</html>`;
}
