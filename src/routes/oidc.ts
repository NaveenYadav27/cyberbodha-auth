import type { AccessTokenClaims, AuthWorkerEnv, IdTokenClaims, OAuthClientRecord } from "../types.js";
import { getJwks, signJwt, verifyAccessToken, verifyPkceS256 } from "../crypto/jwt.js";
import { randomToken, sha256Base64Url, timingSafeEqualString, verifyPassword } from "../crypto/password.js";
import { AuthRepository } from "../db/repository.js";
import { renderLoginPage } from "../ui/login-page.js";

export function resolveIssuer(request: Request, env: AuthWorkerEnv): string {
  const configured = env.ISSUER_URL?.trim();
  if (configured) return configured.replace(/\/+$/, "");
  const url = new URL(request.url);
  return `${url.protocol}//${url.host}`;
}

function isHttpsRequest(request: Request): boolean {
  return new URL(request.url).protocol === "https:";
}

function ssoCookieName(request: Request): string {
  return isHttpsRequest(request) ? "__Host-cb_auth_sso" : "cb_auth_sso";
}

function csrfCookieName(request: Request): string {
  return isHttpsRequest(request) ? "__Host-cb_auth_csrf" : "cb_auth_csrf";
}

export function parseCookies(request: Request): Record<string, string> {
  const header = request.headers.get("cookie") ?? "";
  const out: Record<string, string> = {};
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    out[key] = decodeURIComponent(val);
  }
  return out;
}

function buildHostOnlyCookie(
  request: Request,
  name: string,
  value: string,
  maxAgeSeconds: number,
): string {
  // Strictly host-only cookie (NO Domain= attribute) scoped to auth.cyberbodha.com only.
  const parts = [
    `${name}=${encodeURIComponent(value)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${Math.max(0, Math.floor(maxAgeSeconds))}`,
  ];
  if (isHttpsRequest(request)) {
    parts.push("Secure");
  }
  return parts.join("; ");
}

function parsePreviewOrigins(env: AuthWorkerEnv): string[] {
  if (!env.ALLOWED_PREVIEW_REDIRECT_ORIGINS?.trim()) return [];
  return env.ALLOWED_PREVIEW_REDIRECT_ORIGINS.split(",")
    .map((o) => o.trim().replace(/\/+$/, ""))
    .filter(Boolean);
}

function isAllowedRedirectUri(
  uri: string,
  registeredUrisJson: string,
  env: AuthWorkerEnv,
  allowedCallbackPaths: string[],
): boolean {
  let registered: string[] = [];
  try {
    registered = JSON.parse(registeredUrisJson) as string[];
  } catch {
    registered = [];
  }
  if (registered.includes(uri)) {
    return true;
  }
  // Support explicitly allowlisted Cloudflare preview origins with exact registered path suffixes
  const previewOrigins = parsePreviewOrigins(env);
  if (previewOrigins.length === 0) return false;
  try {
    const parsed = new URL(uri);
    const origin = `${parsed.protocol}//${parsed.host}`;
    if (!previewOrigins.includes(origin)) return false;
    return allowedCallbackPaths.includes(parsed.pathname);
  } catch {
    return false;
  }
}

async function verifyClientSecret(
  client: OAuthClientRecord,
  providedSecret: string | null,
  env: AuthWorkerEnv,
): Promise<boolean> {
  if (client.client_type === "public") return true;

  // Check Worker secret JSON map first (keeps real secrets out of SQL migrations)
  if (env.OIDC_CLIENT_SECRETS_JSON?.trim()) {
    try {
      const secrets = JSON.parse(env.OIDC_CLIENT_SECRETS_JSON) as Record<string, string>;
      const expected = secrets[client.client_id];
      if (typeof expected === "string" && expected.length > 0) {
        return providedSecret !== null && timingSafeEqualString(providedSecret, expected);
      }
    } catch {
      return false;
    }
  }

  // Fallback to hashed secret stored in D1 if configured
  if (client.client_secret_hash) {
    if (!providedSecret) return false;
    const providedHash = await sha256Base64Url(providedSecret);
    return timingSafeEqualString(providedHash, client.client_secret_hash);
  }

  // If no secret has been configured for a confidential client, fail closed unless explicitly public.
  return false;
}

function jsonResponse(body: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      pragma: "no-cache",
      ...extraHeaders,
    },
  });
}

function redirectWithCode(redirectUri: string, code: string, state: string): Response {
  const target = new URL(redirectUri);
  target.searchParams.set("code", code);
  if (state) target.searchParams.set("state", state);
  return Response.redirect(target.toString(), 302);
}

export async function handleOpenIdConfiguration(request: Request, env: AuthWorkerEnv): Promise<Response> {
  const issuer = resolveIssuer(request, env);
  return new Response(
    JSON.stringify({
      issuer,
      authorization_endpoint: `${issuer}/oauth/authorize`,
      token_endpoint: `${issuer}/oauth/token`,
      userinfo_endpoint: `${issuer}/oauth/userinfo`,
      end_session_endpoint: `${issuer}/oauth/logout`,
      jwks_uri: `${issuer}/.well-known/jwks.json`,
      response_types_supported: ["code"],
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["ES256"],
      scopes_supported: ["openid", "profile", "email", "entitlements", "admin"],
      token_endpoint_auth_methods_supported: ["client_secret_post", "client_secret_basic", "none"],
      code_challenge_methods_supported: ["S256"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      claims_supported: ["sub", "iss", "aud", "exp", "iat", "nonce", "email", "name", "roles", "entitlement_version"],
    }),
    {
      status: 200,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "public, max-age=300",
      },
    },
  );
}

export async function handleJwks(env: AuthWorkerEnv): Promise<Response> {
  const jwks = await getJwks(env);
  return new Response(JSON.stringify(jwks), {
    status: 200,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "public, max-age=300",
    },
  });
}

function filterAllowedScopes(requested: string, allowed: string): string {
  const allowedSet = new Set(allowed.split(/\s+/).filter(Boolean));
  const granted = requested
    .split(/\s+/)
    .filter((s) => s && allowedSet.has(s));
  if (!granted.includes("openid") && allowedSet.has("openid")) {
    granted.unshift("openid");
  }
  return Array.from(new Set(granted)).join(" ");
}

export async function handleAuthorizeGet(
  request: Request,
  env: AuthWorkerEnv,
  repo: AuthRepository,
): Promise<Response> {
  const url = new URL(request.url);
  const clientId = url.searchParams.get("client_id") ?? "";
  const redirectUri = url.searchParams.get("redirect_uri") ?? "";
  const responseType = url.searchParams.get("response_type") ?? "";
  const rawScope = url.searchParams.get("scope") ?? "openid profile email entitlements";
  const state = url.searchParams.get("state") ?? "";
  const nonce = url.searchParams.get("nonce") ?? "";
  const codeChallenge = url.searchParams.get("code_challenge") ?? "";
  const codeChallengeMethod = url.searchParams.get("code_challenge_method") ?? "";
  const prompt = url.searchParams.get("prompt") ?? "";

  if (responseType !== "code") {
    return jsonResponse({ error: "unsupported_response_type", error_description: "Only response_type=code is supported." }, 400);
  }
  if (!codeChallenge || codeChallengeMethod !== "S256") {
    return jsonResponse({ error: "invalid_request", error_description: "PKCE with code_challenge_method=S256 is required." }, 400);
  }

  const client = await repo.findOAuthClient(clientId);
  if (!client) {
    return jsonResponse({ error: "unauthorized_client", error_description: "Unknown client_id." }, 400);
  }
  const scope = filterAllowedScopes(rawScope, client.allowed_scopes);
  const registeredPaths = (JSON.parse(client.redirect_uris_json) as string[]).map((u) => new URL(u).pathname);
  if (!isAllowedRedirectUri(redirectUri, client.redirect_uris_json, env, registeredPaths)) {
    return jsonResponse({ error: "invalid_redirect_uri", error_description: "redirect_uri is not registered for this client." }, 400);
  }

  // If user already holds an active SSO session on auth.cyberbodha.com (and prompt !== login), issue code directly
  if (prompt !== "login") {
    const cookies = parseCookies(request);
    const rawSession = cookies[ssoCookieName(request)];
    if (rawSession) {
      const nowIso = new Date().toISOString();
      const sessionHash = await sha256Base64Url(rawSession);
      const session = await repo.findActiveSsoSession(sessionHash, nowIso);
      if (session) {
        const user = await repo.findUserById(session.user_id);
        if (user && user.status === "active") {
          const code = randomToken(32);
          const codeHash = await sha256Base64Url(code);
          const expiresAt = new Date(Date.now() + 60_000).toISOString();
          await repo.createAuthCode({
            code_hash: codeHash,
            client_id: client.client_id,
            user_id: user.id,
            redirect_uri: redirectUri,
            scope,
            code_challenge: codeChallenge,
            code_challenge_method: "S256",
            nonce: nonce || null,
            expires_at: expiresAt,
            used_at: null,
            created_at: nowIso,
          });
          return redirectWithCode(redirectUri, code, state);
        }
      }
    }
  }

  const csrfToken = randomToken(24);
  const html = renderLoginPage({
    clientName: client.name,
    clientId: client.client_id,
    redirectUri,
    scope,
    state,
    nonce,
    codeChallenge,
    codeChallengeMethod: "S256",
    csrfToken,
  });

  const headers = new Headers({
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store",
    "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "x-frame-options": "DENY",
  });
  headers.append("set-cookie", buildHostOnlyCookie(request, csrfCookieName(request), csrfToken, 600));
  return new Response(html, { status: 200, headers });
}

export async function handleAuthorizePost(
  request: Request,
  env: AuthWorkerEnv,
  repo: AuthRepository,
): Promise<Response> {
  const form = await request.formData();
  const str = (key: string) => String(form.get(key) ?? "").trim();

  const clientId = str("client_id");
  const redirectUri = str("redirect_uri");
  const rawScope = str("scope") || "openid profile email entitlements";
  const state = str("state");
  const nonce = str("nonce");
  const codeChallenge = str("code_challenge");
  const codeChallengeMethod = str("code_challenge_method");
  const csrfForm = str("csrf_token");
  const email = str("email").toLowerCase();
  const password = String(form.get("password") ?? "");

  if (!codeChallenge || codeChallengeMethod !== "S256") {
    return jsonResponse({ error: "invalid_request", error_description: "PKCE S256 is required." }, 400);
  }
  const client = await repo.findOAuthClient(clientId);
  if (!client) {
    return jsonResponse({ error: "unauthorized_client", error_description: "Unknown client_id." }, 400);
  }
  const scope = filterAllowedScopes(rawScope, client.allowed_scopes);
  const registeredPaths = (JSON.parse(client.redirect_uris_json) as string[]).map((u) => new URL(u).pathname);
  if (!isAllowedRedirectUri(redirectUri, client.redirect_uris_json, env, registeredPaths)) {
    return jsonResponse({ error: "invalid_redirect_uri", error_description: "redirect_uri is not registered." }, 400);
  }

  const cookies = parseCookies(request);
  const csrfCookie = cookies[csrfCookieName(request)] ?? "";
  if (!csrfForm || !csrfCookie || !timingSafeEqualString(csrfForm, csrfCookie)) {
    const nextCsrf = randomToken(24);
    const headers = new Headers({ "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
    headers.append("set-cookie", buildHostOnlyCookie(request, csrfCookieName(request), nextCsrf, 600));
    return new Response(
      renderLoginPage({
        clientName: client.name,
        clientId,
        redirectUri,
        scope,
        state,
        nonce,
        codeChallenge,
        codeChallengeMethod,
        csrfToken: nextCsrf,
        email,
        error: "Your sign-in form expired. Please try again.",
      }),
      { status: 403, headers },
    );
  }

  const nowIso = new Date().toISOString();
  const user = await repo.findUserByEmail(email);
  const passwordOk = user ? await verifyPassword(password, user.password_hash) : false;

  if (!user || !passwordOk || user.status !== "active") {
    await repo.recordAudit({
      actorId: user?.id ?? null,
      action: "AUTH_LOGIN_FAILED",
      targetType: "user",
      targetId: email || "unknown",
      metadata: { client_id: clientId, reason: !user || !passwordOk ? "invalid_credentials" : user.status },
      nowIso,
    });
    const nextCsrf = randomToken(24);
    const headers = new Headers({ "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
    headers.append("set-cookie", buildHostOnlyCookie(request, csrfCookieName(request), nextCsrf, 600));
    return new Response(
      renderLoginPage({
        clientName: client.name,
        clientId,
        redirectUri,
        scope,
        state,
        nonce,
        codeChallenge,
        codeChallengeMethod,
        csrfToken: nextCsrf,
        email,
        error:
          user && user.status !== "active"
            ? "This account is currently suspended. Contact CyberBodha admissions."
            : "Invalid email address or password.",
      }),
      { status: 401, headers },
    );
  }

  const ssoTtl = Number(env.SSO_SESSION_TTL_SECONDS ?? "43200") || 43200;
  const rawSsoToken = randomToken(32);
  const ssoHash = await sha256Base64Url(rawSsoToken);
  await repo.createSsoSession({
    session_hash: ssoHash,
    user_id: user.id,
    expires_at: new Date(Date.now() + ssoTtl * 1000).toISOString(),
    revoked_at: null,
    created_at: nowIso,
    user_agent: request.headers.get("user-agent"),
  });

  const code = randomToken(32);
  const codeHash = await sha256Base64Url(code);
  await repo.createAuthCode({
    code_hash: codeHash,
    client_id: client.client_id,
    user_id: user.id,
    redirect_uri: redirectUri,
    scope,
    code_challenge: codeChallenge,
    code_challenge_method: "S256",
    nonce: nonce || null,
    expires_at: new Date(Date.now() + 60_000).toISOString(),
    used_at: null,
    created_at: nowIso,
  });

  await repo.recordAudit({
    actorId: user.id,
    action: "AUTH_LOGIN_SUCCESS",
    targetType: "oauth_client",
    targetId: client.client_id,
    metadata: { scope },
    nowIso,
  });

  const target = new URL(redirectUri);
  target.searchParams.set("code", code);
  if (state) target.searchParams.set("state", state);

  const headers = new Headers({
    location: target.toString(),
    "cache-control": "no-store",
  });
  headers.append("set-cookie", buildHostOnlyCookie(request, ssoCookieName(request), rawSsoToken, ssoTtl));
  headers.append("set-cookie", buildHostOnlyCookie(request, csrfCookieName(request), "", 0));
  return new Response(null, { status: 302, headers });
}

async function parseTokenRequestBody(request: Request): Promise<Record<string, string>> {
  const ct = request.headers.get("content-type") ?? "";
  if (ct.includes("application/json")) {
    const body = (await request.json()) as Record<string, unknown>;
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(body)) {
      if (v !== undefined && v !== null) out[k] = String(v);
    }
    return out;
  }
  const text = await request.text();
  const params = new URLSearchParams(text);
  const out: Record<string, string> = {};
  for (const [k, v] of params.entries()) out[k] = v;
  return out;
}

function extractBasicAuth(request: Request): { clientId: string; clientSecret: string } | null {
  const auth = request.headers.get("authorization");
  if (!auth || !auth.startsWith("Basic ")) return null;
  try {
    const decoded = atob(auth.slice(6).trim());
    const idx = decoded.indexOf(":");
    if (idx < 0) return null;
    return {
      clientId: decodeURIComponent(decoded.slice(0, idx)),
      clientSecret: decodeURIComponent(decoded.slice(idx + 1)),
    };
  } catch {
    return null;
  }
}

export async function handleTokenPost(
  request: Request,
  env: AuthWorkerEnv,
  repo: AuthRepository,
): Promise<Response> {
  const body = await parseTokenRequestBody(request);
  const basic = extractBasicAuth(request);
  const grantType = body["grant_type"] ?? "";
  const clientId = basic?.clientId ?? body["client_id"] ?? "";
  const clientSecret = basic?.clientSecret ?? body["client_secret"] ?? null;

  const client = await repo.findOAuthClient(clientId);
  if (!client) {
    return jsonResponse({ error: "invalid_client", error_description: "Unknown client_id." }, 401);
  }
  const secretOk = await verifyClientSecret(client, clientSecret, env);
  if (!secretOk) {
    return jsonResponse({ error: "invalid_client", error_description: "Client authentication failed." }, 401);
  }

  const issuer = resolveIssuer(request, env);
  const accessTtl = Number(env.ACCESS_TOKEN_TTL_SECONDS ?? "600") || 600;
  const refreshTtl = Number(env.REFRESH_TOKEN_TTL_SECONDS ?? "1209600") || 1209600;
  const nowMs = Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const nowIso = new Date(nowMs).toISOString();

  if (grantType === "authorization_code") {
    const code = body["code"] ?? "";
    const redirectUri = body["redirect_uri"] ?? "";
    const codeVerifier = body["code_verifier"] ?? "";

    if (!code || !redirectUri || !codeVerifier) {
      return jsonResponse(
        { error: "invalid_request", error_description: "code, redirect_uri, and code_verifier are required." },
        400,
      );
    }

    const codeHash = await sha256Base64Url(code);
    const authCode = await repo.findAuthCode(codeHash);
    if (!authCode) {
      return jsonResponse({ error: "invalid_grant", error_description: "Invalid authorization code." }, 400);
    }
    if (authCode.used_at) {
      await repo.revokeAllRefreshTokensForUser(authCode.user_id, nowIso);
      return jsonResponse({ error: "invalid_grant", error_description: "Authorization code has already been used." }, 400);
    }
    if (authCode.client_id !== client.client_id || authCode.redirect_uri !== redirectUri) {
      return jsonResponse({ error: "invalid_grant", error_description: "Client or redirect_uri mismatch." }, 400);
    }
    if (Date.parse(authCode.expires_at) <= nowMs) {
      return jsonResponse({ error: "invalid_grant", error_description: "Authorization code expired." }, 400);
    }

    const pkceValid = await verifyPkceS256(codeVerifier, authCode.code_challenge);
    if (!pkceValid) {
      return jsonResponse({ error: "invalid_grant", error_description: "PKCE code_verifier mismatch." }, 400);
    }

    await repo.markAuthCodeUsed(codeHash, nowIso);

    const user = await repo.findUserById(authCode.user_id);
    if (!user || user.status !== "active") {
      return jsonResponse({ error: "invalid_grant", error_description: "User account is not active." }, 400);
    }
    const roles = await repo.getUserRoles(user.id);

    const accessClaims: AccessTokenClaims = {
      iss: issuer,
      sub: user.id,
      aud: client.client_id,
      iat: nowSec,
      exp: nowSec + accessTtl,
      jti: crypto.randomUUID(),
      email: user.email,
      name: user.full_name,
      roles,
      entitlement_version: user.entitlement_version,
      scope: authCode.scope,
      client_id: client.client_id,
      token_use: "access",
    };

    const idClaims: IdTokenClaims = {
      iss: issuer,
      sub: user.id,
      aud: client.client_id,
      iat: nowSec,
      exp: nowSec + accessTtl,
      auth_time: nowSec,
      ...(authCode.nonce ? { nonce: authCode.nonce } : {}),
      email: user.email,
      name: user.full_name,
      roles,
    };

    const [accessToken, idToken] = await Promise.all([
      signJwt(accessClaims as unknown as Record<string, unknown>, env, "at+jwt"),
      signJwt(idClaims as unknown as Record<string, unknown>, env, "JWT"),
    ]);

    const rawRefreshToken = randomToken(40);
    const refreshHash = await sha256Base64Url(rawRefreshToken);
    await repo.createRefreshToken({
      token_hash: refreshHash,
      family_id: crypto.randomUUID(),
      user_id: user.id,
      client_id: client.client_id,
      scope: authCode.scope,
      entitlement_version: user.entitlement_version,
      expires_at: new Date(nowMs + refreshTtl * 1000).toISOString(),
      revoked_at: null,
      replaced_by_hash: null,
      created_at: nowIso,
    });

    return jsonResponse({
      token_type: "Bearer",
      access_token: accessToken,
      id_token: idToken,
      refresh_token: rawRefreshToken,
      expires_in: accessTtl,
      scope: authCode.scope,
    });
  }

  if (grantType === "refresh_token") {
    const rawRefresh = body["refresh_token"] ?? "";
    if (!rawRefresh) {
      return jsonResponse({ error: "invalid_request", error_description: "refresh_token is required." }, 400);
    }
    const tokenHash = await sha256Base64Url(rawRefresh);
    const existing = await repo.findRefreshToken(tokenHash);
    if (!existing || existing.client_id !== client.client_id) {
      return jsonResponse({ error: "invalid_grant", error_description: "Invalid refresh token." }, 400);
    }
    if (existing.revoked_at) {
      // Reuse of a rotated/revoked refresh token revokes the entire token family
      await repo.revokeRefreshTokenFamily(existing.family_id, nowIso);
      return jsonResponse({ error: "invalid_grant", error_description: "Refresh token has been revoked." }, 400);
    }
    if (Date.parse(existing.expires_at) <= nowMs) {
      return jsonResponse({ error: "invalid_grant", error_description: "Refresh token expired." }, 400);
    }

    const user = await repo.findUserById(existing.user_id);
    if (!user || user.status !== "active") {
      return jsonResponse({ error: "invalid_grant", error_description: "User account is not active." }, 400);
    }
    const roles = await repo.getUserRoles(user.id);

    const nextRawRefresh = randomToken(40);
    const nextRefreshHash = await sha256Base64Url(nextRawRefresh);
    await repo.rotateRefreshToken(tokenHash, nextRefreshHash, nowIso);
    await repo.createRefreshToken({
      token_hash: nextRefreshHash,
      family_id: existing.family_id,
      user_id: user.id,
      client_id: client.client_id,
      scope: existing.scope,
      entitlement_version: user.entitlement_version,
      expires_at: new Date(nowMs + refreshTtl * 1000).toISOString(),
      revoked_at: null,
      replaced_by_hash: null,
      created_at: nowIso,
    });

    const accessClaims: AccessTokenClaims = {
      iss: issuer,
      sub: user.id,
      aud: client.client_id,
      iat: nowSec,
      exp: nowSec + accessTtl,
      jti: crypto.randomUUID(),
      email: user.email,
      name: user.full_name,
      roles,
      entitlement_version: user.entitlement_version,
      scope: existing.scope,
      client_id: client.client_id,
      token_use: "access",
    };

    const accessToken = await signJwt(accessClaims as unknown as Record<string, unknown>, env, "at+jwt");
    return jsonResponse({
      token_type: "Bearer",
      access_token: accessToken,
      refresh_token: nextRawRefresh,
      expires_in: accessTtl,
      scope: existing.scope,
    });
  }

  return jsonResponse({ error: "unsupported_grant_type", error_description: "Unsupported grant_type." }, 400);
}

export const REGISTERED_CLIENT_AUDIENCES = [
  "cyberbodha-website",
  "socacademy",
  "ethicalacademy",
] as const;

export function resolveAdminClientId(env: AuthWorkerEnv): string {
  const configured = env.ADMIN_CLIENT_ID?.trim();
  return configured && configured.length > 0 ? configured : "cyberbodha-website";
}

export function resolveRegisteredClientAudiences(env: AuthWorkerEnv): string[] {
  const configured = env.ALLOWED_CLIENT_AUDIENCES?.trim();
  if (configured) {
    const parsed = configured
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (parsed.length > 0) return parsed;
  }
  return [...REGISTERED_CLIENT_AUDIENCES];
}

export async function authenticateBearer(
  request: Request,
  env: AuthWorkerEnv,
  expectedAudience: string | string[],
): Promise<AccessTokenClaims | null> {
  const auth = request.headers.get("authorization");
  if (!auth || !auth.startsWith("Bearer ")) return null;
  const token = auth.slice(7).trim();
  if (!token) return null;
  const issuer = resolveIssuer(request, env);
  return verifyAccessToken(token, env, issuer, expectedAudience);
}

export async function handleUserInfo(
  request: Request,
  env: AuthWorkerEnv,
  repo: AuthRepository,
): Promise<Response> {
  const claims = await authenticateBearer(request, env, resolveRegisteredClientAudiences(env));
  if (!claims) {
    return jsonResponse({ error: "invalid_token", error_description: "Valid Bearer token required." }, 401);
  }
  const user = await repo.findUserById(claims.sub);
  if (!user || user.status !== "active") {
    return jsonResponse({ error: "invalid_token", error_description: "User account is inactive." }, 401);
  }
  const roles = await repo.getUserRoles(user.id);
  return jsonResponse({
    sub: user.id,
    email: user.email,
    name: user.full_name,
    roles,
    status: user.status,
    entitlement_version: user.entitlement_version,
  });
}

export async function handleLogout(
  request: Request,
  env: AuthWorkerEnv,
  repo: AuthRepository,
): Promise<Response> {
  const nowIso = new Date().toISOString();
  const cookies = parseCookies(request);
  const rawSso = cookies[ssoCookieName(request)];
  if (rawSso) {
    const hash = await sha256Base64Url(rawSso);
    const session = await repo.findActiveSsoSession(hash, nowIso);
    if (session) {
      await repo.revokeSsoSession(hash, nowIso);
      await repo.revokeAllRefreshTokensForUser(session.user_id, nowIso);
      await repo.recordAudit({
        actorId: session.user_id,
        action: "AUTH_LOGOUT",
        targetType: "user",
        targetId: session.user_id,
        nowIso,
      });
    }
  }

  const url = new URL(request.url);
  const postLogout = url.searchParams.get("post_logout_redirect_uri");
  const clientId = url.searchParams.get("client_id");

  const headers = new Headers({ "cache-control": "no-store" });
  headers.append("set-cookie", buildHostOnlyCookie(request, ssoCookieName(request), "", 0));

  if (postLogout && clientId) {
    const client = await repo.findOAuthClient(clientId);
    if (client) {
      const allowedPaths = (JSON.parse(client.post_logout_redirect_uris_json) as string[]).map(
        (u) => new URL(u).pathname,
      );
      if (isAllowedRedirectUri(postLogout, client.post_logout_redirect_uris_json, env, allowedPaths)) {
        headers.set("location", postLogout);
        return new Response(null, { status: 302, headers });
      }
    }
  }

  headers.set("content-type", "application/json; charset=utf-8");
  return new Response(JSON.stringify({ logged_out: true }), { status: 200, headers });
}
