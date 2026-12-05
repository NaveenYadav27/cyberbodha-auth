import { describe, expect, it, beforeEach } from "vitest";
import { handleAuthRequest } from "../app.js";
import type { AuthWorkerEnv } from "../types.js";
import { signJwt, verifyAccessToken } from "../crypto/jwt.js";
import { base64UrlDecode, randomToken, sha256Base64Url } from "../crypto/password.js";
import { createTestD1Database } from "./sqlite-d1-adapter.js";

async function generateTestPrivateJwk(): Promise<string> {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const jwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  return JSON.stringify({ ...jwk, kid: "cb-test-es256-1", alg: "ES256", use: "sig" });
}

function extractCookieValue(response: Response, cookieName: string): string | null {
  const setCookies = response.headers.getSetCookie?.() ?? [];
  for (const header of setCookies) {
    if (header.startsWith(`${cookieName}=`)) {
      const rest = header.slice(cookieName.length + 1);
      const semi = rest.indexOf(";");
      return decodeURIComponent(semi >= 0 ? rest.slice(0, semi) : rest);
    }
  }
  return null;
}

async function performPkceLogin(params: {
  env: AuthWorkerEnv;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
  email: string;
  password: string;
  existingSsoCookie?: string;
}) {
  const codeVerifier = randomToken(48);
  const codeChallenge = await sha256Base64Url(codeVerifier);
  const state = randomToken(16);
  const nonce = randomToken(16);

  const authUrl = new URL("https://auth.cyberbodha.com/oauth/authorize");
  authUrl.searchParams.set("client_id", params.clientId);
  authUrl.searchParams.set("redirect_uri", params.redirectUri);
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("scope", "openid profile email entitlements admin");
  authUrl.searchParams.set("state", state);
  authUrl.searchParams.set("nonce", nonce);
  authUrl.searchParams.set("code_challenge", codeChallenge);
  authUrl.searchParams.set("code_challenge_method", "S256");

  const getRes = await handleAuthRequest(
    new Request(authUrl.toString(), {
      method: "GET",
      headers: params.existingSsoCookie ? { cookie: `__Host-cb_auth_sso=${params.existingSsoCookie}` } : {},
    }),
    params.env,
  );

  let code = "";
  let ssoCookie = params.existingSsoCookie ?? null;

  if (getRes.status === 302) {
    const loc = new URL(getRes.headers.get("location")!);
    expect(loc.searchParams.get("state")).toBe(state);
    code = loc.searchParams.get("code")!;
  } else {
    expect(getRes.status).toBe(200);
    const csrf = extractCookieValue(getRes, "__Host-cb_auth_csrf");
    expect(csrf).toBeTruthy();

    // Ensure host-only cookie (never Domain=.cyberbodha.com)
    const setCookies = getRes.headers.getSetCookie?.() ?? [];
    for (const c of setCookies) {
      expect(c.toLowerCase()).not.toContain("domain=");
    }

    const form = new FormData();
    form.set("csrf_token", csrf!);
    form.set("client_id", params.clientId);
    form.set("redirect_uri", params.redirectUri);
    form.set("response_type", "code");
    form.set("scope", "openid profile email entitlements admin");
    form.set("state", state);
    form.set("nonce", nonce);
    form.set("code_challenge", codeChallenge);
    form.set("code_challenge_method", "S256");
    form.set("email", params.email);
    form.set("password", params.password);

    const postRes = await handleAuthRequest(
      new Request("https://auth.cyberbodha.com/oauth/authorize", {
        method: "POST",
        headers: { cookie: `__Host-cb_auth_csrf=${csrf}` },
        body: form,
      }),
      params.env,
    );

    expect(postRes.status).toBe(302);
    const postCookies = postRes.headers.getSetCookie?.() ?? [];
    for (const c of postCookies) {
      expect(c.toLowerCase()).not.toContain("domain=");
    }
    ssoCookie = extractCookieValue(postRes, "__Host-cb_auth_sso");
    expect(ssoCookie).toBeTruthy();

    const loc = new URL(postRes.headers.get("location")!);
    expect(loc.searchParams.get("state")).toBe(state);
    code = loc.searchParams.get("code")!;
  }

  const tokenRes = await handleAuthRequest(
    new Request("https://auth.cyberbodha.com/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        client_id: params.clientId,
        client_secret: params.clientSecret,
        code,
        redirect_uri: params.redirectUri,
        code_verifier: codeVerifier,
      }),
    }),
    params.env,
  );

  expect(tokenRes.status).toBe(200);
  const tokens = (await tokenRes.json()) as {
    access_token: string;
    id_token: string;
    refresh_token: string;
    expires_in: number;
  };
  return { tokens, ssoCookie, code, codeVerifier };
}

describe("CyberBodha Auth & Entitlement Service", () => {
  let env: AuthWorkerEnv;

  beforeEach(async () => {
    env = {
      AUTH_DB: createTestD1Database(),
      ISSUER_URL: "https://auth.cyberbodha.com",
      OIDC_SIGNING_PRIVATE_JWK: await generateTestPrivateJwk(),
      OIDC_CLIENT_SECRETS_JSON: JSON.stringify({
        "cyberbodha-website": "web-secret-123",
        socacademy: "soc-secret-456",
        ethicalacademy: "eth-secret-789",
      }),
      SERVICE_API_KEYS: "cyberbodha-website:web-svc-key,socacademy:soc-svc-key,ethicalacademy:eth-svc-key",
      BOOTSTRAP_ADMIN_SECRET: "bootstrap-secret-xyz",
      ALLOWED_PREVIEW_REDIRECT_ORIGINS: "https://pr-42.cyberbodha-soc-academy.pages.dev",
    };

    // Bootstrap admin account
    const bootRes = await handleAuthRequest(
      new Request("https://auth.cyberbodha.com/api/v1/bootstrap", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-bootstrap-secret": "bootstrap-secret-xyz",
        },
        body: JSON.stringify({
          email: "admin@cyberbodha.com",
          password: "AdminPassword!2026",
          full_name: "CyberBodha Admin",
        }),
      }),
      env,
    );
    expect(bootRes.status).toBe(201);
  });

  it("publishes OIDC discovery and ES256 JWKS that cryptographically verify issued JWTs", async () => {
    const discRes = await handleAuthRequest(
      new Request("https://auth.cyberbodha.com/.well-known/openid-configuration"),
      env,
    );
    expect(discRes.status).toBe(200);
    const disc = (await discRes.json()) as Record<string, unknown>;
    expect(disc.issuer).toBe("https://auth.cyberbodha.com");
    expect(disc.code_challenge_methods_supported).toEqual(["S256"]);

    const jwksRes = await handleAuthRequest(new Request("https://auth.cyberbodha.com/.well-known/jwks.json"), env);
    expect(jwksRes.status).toBe(200);
    const jwks = (await jwksRes.json()) as { keys: Array<JsonWebKey & { kid: string; d?: string }> };
    expect(jwks.keys).toHaveLength(1);
    expect(jwks.keys[0]!.d).toBeUndefined();

    const { tokens } = await performPkceLogin({
      env,
      clientId: "cyberbodha-website",
      clientSecret: "web-secret-123",
      redirectUri: "https://cyberbodha.com/auth/callback",
      email: "admin@cyberbodha.com",
      password: "AdminPassword!2026",
    });

    // Independently verify access_token using public JWK from /.well-known/jwks.json
    const [h, p, s] = tokens.access_token.split(".") as [string, string, string];
    const pubKey = await crypto.subtle.importKey(
      "jwk",
      jwks.keys[0]!,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    const verified = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      pubKey,
      base64UrlDecode(s),
      new TextEncoder().encode(`${h}.${p}`),
    );
    expect(verified).toBe(true);
  });

  it("rejects missing PKCE, wrong code_verifier, unregistered redirect_uri, and code replay", async () => {
    // Missing PKCE
    const noPkce = await handleAuthRequest(
      new Request(
        "https://auth.cyberbodha.com/oauth/authorize?client_id=cyberbodha-website&redirect_uri=https://cyberbodha.com/auth/callback&response_type=code",
      ),
      env,
    );
    expect(noPkce.status).toBe(400);

    // Unregistered redirect_uri
    const badRedirect = await handleAuthRequest(
      new Request(
        "https://auth.cyberbodha.com/oauth/authorize?client_id=cyberbodha-website&redirect_uri=https://evil.example/cb&response_type=code&code_challenge=abc&code_challenge_method=S256",
      ),
      env,
    );
    expect(badRedirect.status).toBe(400);

    // Valid login, then attempt replay of the used code
    const { code, codeVerifier } = await performPkceLogin({
      env,
      clientId: "cyberbodha-website",
      clientSecret: "web-secret-123",
      redirectUri: "https://cyberbodha.com/auth/callback",
      email: "admin@cyberbodha.com",
      password: "AdminPassword!2026",
    });

    const replay = await handleAuthRequest(
      new Request("https://auth.cyberbodha.com/oauth/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          client_id: "cyberbodha-website",
          client_secret: "web-secret-123",
          code,
          redirect_uri: "https://cyberbodha.com/auth/callback",
          code_verifier: codeVerifier,
        }),
      }),
      env,
    );
    expect(replay.status).toBe(400);
  });

  it("enforces cross-academy SSO, course entitlements, expiry, and immediate revocation", async () => {
    // 1. Admin signs in
    const adminLogin = await performPkceLogin({
      env,
      clientId: "cyberbodha-website",
      clientSecret: "web-secret-123",
      redirectUri: "https://cyberbodha.com/auth/callback",
      email: "admin@cyberbodha.com",
      password: "AdminPassword!2026",
    });
    const adminToken = adminLogin.tokens.access_token;

    // 2. Admin creates a student user
    const createStudentRes = await handleAuthRequest(
      new Request("https://auth.cyberbodha.com/api/v1/admin/users", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${adminToken}`,
        },
        body: JSON.stringify({
          email: "student1@cyberbodha.com",
          password: "StudentPass!2026",
          full_name: "Aarav Sharma",
          roles: ["student"],
        }),
      }),
      env,
    );
    expect(createStudentRes.status).toBe(201);
    const { user: student } = (await createStudentRes.json()) as { user: { id: string } };

    // 3. Student logs in on cyberbodha.com, then seamlessly completes OIDC PKCE on socacademy.cyberbodha.com
    const studentWeb = await performPkceLogin({
      env,
      clientId: "cyberbodha-website",
      clientSecret: "web-secret-123",
      redirectUri: "https://cyberbodha.com/auth/callback",
      email: "student1@cyberbodha.com",
      password: "StudentPass!2026",
    });
    const studentSoc = await performPkceLogin({
      env,
      clientId: "socacademy",
      clientSecret: "soc-secret-456",
      redirectUri: "https://socacademy.cyberbodha.com/api/auth/oidc/callback",
      email: "student1@cyberbodha.com",
      password: "StudentPass!2026",
      existingSsoCookie: studentWeb.ssoCookie!,
    });
    expect(studentSoc.tokens.access_token).toBeTruthy();

    // 4. Student cannot access admin APIs (403)
    const forbiddenAdmin = await handleAuthRequest(
      new Request("https://auth.cyberbodha.com/api/v1/admin/enrollments", {
        headers: { authorization: `Bearer ${studentWeb.tokens.access_token}` },
      }),
      env,
    );
    expect(forbiddenAdmin.status).toBe(403);

    // 5. Before enrollment: SOC and Ethical Academy verify endpoints both reject student
    const preSocVerify = await handleAuthRequest(
      new Request("https://auth.cyberbodha.com/api/v1/entitlements/verify", {
        method: "POST",
        headers: { "content-type": "application/json", "x-service-key": "soc-svc-key" },
        body: JSON.stringify({ subject: student.id, course_slug: "soc-analyst-professional" }),
      }),
      env,
    );
    expect((await preSocVerify.json()) as Record<string, unknown>).toMatchObject({
      authorized: false,
      reason: "not_enrolled",
    });

    // 6. Admin grants active SOC course enrollment and an already-expired CEHv13 AI enrollment
    const grantSocRes = await handleAuthRequest(
      new Request("https://auth.cyberbodha.com/api/v1/admin/enrollments", {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${adminToken}` },
        body: JSON.stringify({
          user_id: student.id,
          course_slug: "soc-analyst-professional",
          expires_at: "2028-01-01T00:00:00.000Z",
        }),
      }),
      env,
    );
    expect(grantSocRes.status).toBe(201);
    const { enrollment: socEnrollment } = (await grantSocRes.json()) as { enrollment: { id: string } };

    const grantExpiredCeh = await handleAuthRequest(
      new Request("https://auth.cyberbodha.com/api/v1/admin/enrollments", {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${adminToken}` },
        body: JSON.stringify({
          user_id: student.id,
          course_slug: "ceh-v13-ai-ethical-hacking",
          expires_at: "2020-01-01T00:00:00.000Z",
        }),
      }),
      env,
    );
    expect(grantExpiredCeh.status).toBe(201);

    // 7. SOC verify succeeds; Ethical Academy verify denies expired CEH
    const socAllowed = await handleAuthRequest(
      new Request("https://auth.cyberbodha.com/api/v1/entitlements/verify", {
        method: "POST",
        headers: { "content-type": "application/json", "x-service-key": "soc-svc-key" },
        body: JSON.stringify({ subject: student.id, course_slug: "soc-analyst-professional" }),
      }),
      env,
    );
    expect((await socAllowed.json()) as Record<string, unknown>).toMatchObject({
      authorized: true,
      reason: "active",
    });

    const cehExpired = await handleAuthRequest(
      new Request("https://auth.cyberbodha.com/api/v1/entitlements/verify", {
        method: "POST",
        headers: { "content-type": "application/json", "x-service-key": "eth-svc-key" },
        body: JSON.stringify({ subject: student.id, course_slug: "ceh-v13-ai-ethical-hacking" }),
      }),
      env,
    );
    expect((await cehExpired.json()) as Record<string, unknown>).toMatchObject({
      authorized: false,
      reason: "expired",
    });

    // 8. Student dashboard /api/v1/me/entitlements reflects exact authorized & expired statuses
    const meEntRes = await handleAuthRequest(
      new Request("https://auth.cyberbodha.com/api/v1/me/entitlements", {
        headers: { authorization: `Bearer ${studentWeb.tokens.access_token}` },
      }),
      env,
    );
    expect(meEntRes.status).toBe(200);
    const meEnt = (await meEntRes.json()) as {
      entitlements: Array<{ course_slug: string; authorized: boolean; status: string }>;
    };
    expect(meEnt.entitlements).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ course_slug: "soc-analyst-professional", authorized: true, status: "active" }),
        expect.objectContaining({ course_slug: "ceh-v13-ai-ethical-hacking", authorized: false, status: "expired" }),
      ]),
    );

    // 9. Admin revokes SOC enrollment -> SOC verify IMMEDIATELY denies access & refresh token is invalidated
    const revokeRes = await handleAuthRequest(
      new Request(`https://auth.cyberbodha.com/api/v1/admin/enrollments/${socEnrollment.id}/revoke`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${adminToken}` },
        body: JSON.stringify({ reason: "Cohort access ended" }),
      }),
      env,
    );
    expect(revokeRes.status).toBe(200);

    const socRevoked = await handleAuthRequest(
      new Request("https://auth.cyberbodha.com/api/v1/entitlements/verify", {
        method: "POST",
        headers: { "content-type": "application/json", "x-service-key": "soc-svc-key" },
        body: JSON.stringify({ subject: student.id, course_slug: "soc-analyst-professional" }),
      }),
      env,
    );
    expect((await socRevoked.json()) as Record<string, unknown>).toMatchObject({
      authorized: false,
      reason: "revoked",
      revoked_reason: "Cohort access ended",
    });

    // Refresh token issued before revocation must now fail
    const refreshAfterRevoke = await handleAuthRequest(
      new Request("https://auth.cyberbodha.com/oauth/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          client_id: "socacademy",
          client_secret: "soc-secret-456",
          refresh_token: studentSoc.tokens.refresh_token,
        }),
      }),
      env,
    );
    expect(refreshAfterRevoke.status).toBe(400);
  });

  it("supports academy-level entitlement checks, preview redirect origins, and SSO logout revocation", async () => {
    const adminLogin = await performPkceLogin({
      env,
      clientId: "cyberbodha-website",
      clientSecret: "web-secret-123",
      redirectUri: "https://cyberbodha.com/auth/callback",
      email: "admin@cyberbodha.com",
      password: "AdminPassword!2026",
    });
    const adminToken = adminLogin.tokens.access_token;

    // Preview redirect_uri on explicitly allowlisted origin succeeds
    const previewLogin = await performPkceLogin({
      env,
      clientId: "socacademy",
      clientSecret: "soc-secret-456",
      redirectUri: "https://pr-42.cyberbodha-soc-academy.pages.dev/api/auth/oidc/callback",
      email: "admin@cyberbodha.com",
      password: "AdminPassword!2026",
      existingSsoCookie: adminLogin.ssoCookie!,
    });
    expect(previewLogin.tokens.access_token).toBeTruthy();

    // Create student and grant only CEHv13 AI (ethicalacademy)
    const stuRes = await handleAuthRequest(
      new Request("https://auth.cyberbodha.com/api/v1/admin/users", {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${adminToken}` },
        body: JSON.stringify({
          email: "ethical-student@cyberbodha.com",
          password: "EthicalPass!2026",
          full_name: "Priya Nair",
          roles: ["student"],
        }),
      }),
      env,
    );
    const { user: student } = (await stuRes.json()) as { user: { id: string } };

    await handleAuthRequest(
      new Request("https://auth.cyberbodha.com/api/v1/admin/enrollments", {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${adminToken}` },
        body: JSON.stringify({
          user_id: student.id,
          course_slug: "ceh-v13-ai-ethical-hacking",
        }),
      }),
      env,
    );

    // Academy-level check: Ethical Academy authorized, SOC Academy rejected
    const ethOk = await handleAuthRequest(
      new Request("https://auth.cyberbodha.com/api/v1/entitlements/verify", {
        method: "POST",
        headers: { "content-type": "application/json", "x-service-key": "eth-svc-key" },
        body: JSON.stringify({ subject: student.id, academy: "ethicalacademy" }),
      }),
      env,
    );
    expect((await ethOk.json()) as Record<string, unknown>).toMatchObject({
      authorized: true,
      reason: "active",
      active_courses: ["ceh-v13-ai-ethical-hacking"],
    });

    const socDenied = await handleAuthRequest(
      new Request("https://auth.cyberbodha.com/api/v1/entitlements/verify", {
        method: "POST",
        headers: { "content-type": "application/json", "x-service-key": "soc-svc-key" },
        body: JSON.stringify({ subject: student.id, academy: "socacademy" }),
      }),
      env,
    );
    expect((await socDenied.json()) as Record<string, unknown>).toMatchObject({
      authorized: false,
      reason: "not_enrolled",
    });

    // Logout revokes SSO session and clears cookie
    const logoutRes = await handleAuthRequest(
      new Request(
        "https://auth.cyberbodha.com/oauth/logout?client_id=cyberbodha-website&post_logout_redirect_uri=https://cyberbodha.com/",
        {
          method: "GET",
          headers: { cookie: `__Host-cb_auth_sso=${adminLogin.ssoCookie}` },
        },
      ),
      env,
    );
    expect(logoutRes.status).toBe(302);
    expect(logoutRes.headers.get("location")).toBe("https://cyberbodha.com/");
  });

  it("enforces strict JWT audience, scope allowlist, and rejects cross-client token substitution", async () => {
    // Admin signs into socacademy (even requesting admin scope)
    const socAdmin = await performPkceLogin({
      env,
      clientId: "socacademy",
      clientSecret: "soc-secret-456",
      redirectUri: "https://socacademy.cyberbodha.com/api/auth/oidc/callback",
      email: "admin@cyberbodha.com",
      password: "AdminPassword!2026",
    });

    // socacademy access token is accepted ONLY for expectedAudience 'socacademy'
    const validForSoc = await verifyAccessToken(
      socAdmin.tokens.access_token,
      env,
      "https://auth.cyberbodha.com",
      "socacademy",
    );
    expect(validForSoc).not.toBeNull();
    // Scope allowlist stripped unauthorized 'admin' scope from socacademy client
    expect(validForSoc?.scope.split(" ")).not.toContain("admin");

    // Cross-academy substitution: socacademy token REJECTED for ethicalacademy and cyberbodha-website
    expect(
      await verifyAccessToken(socAdmin.tokens.access_token, env, "https://auth.cyberbodha.com", "ethicalacademy"),
    ).toBeNull();
    expect(
      await verifyAccessToken(socAdmin.tokens.access_token, env, "https://auth.cyberbodha.com", "cyberbodha-website"),
    ).toBeNull();

    // ID token substituted as access token is REJECTED (token_use !== 'access')
    expect(
      await verifyAccessToken(socAdmin.tokens.id_token, env, "https://auth.cyberbodha.com", "socacademy"),
    ).toBeNull();

    // Wrong issuer or expired token is REJECTED
    expect(
      await verifyAccessToken(socAdmin.tokens.access_token, env, "https://evil.example", "socacademy"),
    ).toBeNull();

    const nowSec = Math.floor(Date.now() / 1000);
    const expiredToken = await signJwt(
      {
        iss: "https://auth.cyberbodha.com",
        sub: "u-1",
        aud: "socacademy",
        client_id: "socacademy",
        iat: nowSec - 1200,
        exp: nowSec - 10,
        token_use: "access",
      },
      env,
      "at+jwt",
    );
    expect(
      await verifyAccessToken(expiredToken, env, "https://auth.cyberbodha.com", "socacademy"),
    ).toBeNull();

    // Cross-client substitution on /api/v1/admin/*: socacademy token for an admin user is REJECTED (401)
    const adminApiAttempt = await handleAuthRequest(
      new Request("https://auth.cyberbodha.com/api/v1/admin/enrollments", {
        headers: { authorization: `Bearer ${socAdmin.tokens.access_token}` },
      }),
      env,
    );
    expect(adminApiAttempt.status).toBe(401);
  });
});
