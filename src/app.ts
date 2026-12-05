import type { AuthWorkerEnv } from "./types.js";
import { AuthRepository } from "./db/repository.js";
import {
  handleAuthorizeGet,
  handleAuthorizePost,
  handleJwks,
  handleLogout,
  handleOpenIdConfiguration,
  handleTokenPost,
  handleUserInfo,
  resolveIssuer,
} from "./routes/oidc.js";
import {
  handleMyEntitlements,
  handlePublicCourses,
  handleVerifyEntitlement,
} from "./routes/entitlements.js";
import { handleAdminRoutes, handleBootstrapAdmin } from "./routes/admin.js";
import { checkRateLimit } from "./middleware/rate-limit.js";

function withSecurityHeaders(response: Response): Response {
  const headers = new Headers(response.headers);
  headers.set("x-content-type-options", "nosniff");
  headers.set("referrer-policy", "strict-origin-when-cross-origin");
  if (!headers.has("x-frame-options")) {
    headers.set("x-frame-options", "DENY");
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function getClientIp(request: Request): string {
  return (
    request.headers.get("cf-connecting-ip") ||
    request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ||
    "unknown"
  );
}

export async function handleAuthRequest(request: Request, env: AuthWorkerEnv): Promise<Response> {
  try {
    const url = new URL(request.url);
    const method = request.method.toUpperCase();
    const repo = new AuthRepository(env.AUTH_DB);

    // Rate-limit sensitive authentication and bootstrap endpoints
    const isRateLimited =
      method === "POST" &&
      (url.pathname === "/oauth/authorize" ||
        url.pathname === "/oauth/token" ||
        url.pathname === "/api/v1/bootstrap");
    if (isRateLimited) {
      const maxPerMin = Number(env.RATE_LIMIT_MAX_PER_MIN ?? "60") || 60;
      const rl = checkRateLimit({
        key: `${url.pathname}:${getClientIp(request)}`,
        maxRequests: maxPerMin,
        windowMs: 60_000,
      });
      if (!rl.allowed) {
        return withSecurityHeaders(
          new Response(
            JSON.stringify({
              error: "rate_limited",
              message: "Too many authentication requests. Please retry shortly.",
            }),
            {
              status: 429,
              headers: {
                "content-type": "application/json; charset=utf-8",
                "retry-after": String(rl.retryAfterSeconds),
              },
            },
          ),
        );
      }
    }

    if (url.pathname === "/health" && method === "GET") {
      return withSecurityHeaders(
        new Response(
          JSON.stringify({
            status: "ok",
            service: "cyberbodha-auth",
            issuer: resolveIssuer(request, env),
            timestamp: new Date().toISOString(),
          }),
          { status: 200, headers: { "content-type": "application/json; charset=utf-8" } },
        ),
      );
    }

    if (url.pathname === "/.well-known/openid-configuration" && method === "GET") {
      return withSecurityHeaders(await handleOpenIdConfiguration(request, env));
    }

    if (url.pathname === "/.well-known/jwks.json" && method === "GET") {
      return withSecurityHeaders(await handleJwks(env));
    }

    if (url.pathname === "/oauth/authorize" && method === "GET") {
      return withSecurityHeaders(await handleAuthorizeGet(request, env, repo));
    }

    if (url.pathname === "/oauth/authorize" && method === "POST") {
      return withSecurityHeaders(await handleAuthorizePost(request, env, repo));
    }

    if (url.pathname === "/oauth/token" && method === "POST") {
      return withSecurityHeaders(await handleTokenPost(request, env, repo));
    }

    if (url.pathname === "/oauth/userinfo" && method === "GET") {
      return withSecurityHeaders(await handleUserInfo(request, env, repo));
    }

    if (url.pathname === "/oauth/logout" && (method === "GET" || method === "POST")) {
      return withSecurityHeaders(await handleLogout(request, env, repo));
    }

    if (url.pathname === "/api/v1/courses" && method === "GET") {
      return withSecurityHeaders(await handlePublicCourses(repo));
    }

    if (url.pathname === "/api/v1/me/entitlements" && method === "GET") {
      return withSecurityHeaders(await handleMyEntitlements(request, env, repo));
    }

    if (url.pathname === "/api/v1/entitlements/verify" && method === "POST") {
      return withSecurityHeaders(await handleVerifyEntitlement(request, env, repo));
    }

    if (url.pathname === "/api/v1/bootstrap" && method === "POST") {
      return withSecurityHeaders(await handleBootstrapAdmin(request, env, repo));
    }

    const adminResponse = await handleAdminRoutes(request, url, env, repo);
    if (adminResponse) {
      return withSecurityHeaders(adminResponse);
    }

    return withSecurityHeaders(
      new Response(JSON.stringify({ error: "not_found", path: url.pathname }), {
        status: 404,
        headers: { "content-type": "application/json; charset=utf-8" },
      }),
    );
  } catch (error) {
    console.error("[cyberbodha-auth] unhandled error:", error);
    return withSecurityHeaders(
      new Response(JSON.stringify({ error: "server_error", message: "Internal authentication service error." }), {
        status: 500,
        headers: { "content-type": "application/json; charset=utf-8" },
      }),
    );
  }
}
