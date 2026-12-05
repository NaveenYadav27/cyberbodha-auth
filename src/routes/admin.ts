import type { AuthWorkerEnv, UserRole, UserStatus } from "../types.js";
import { hashPassword, timingSafeEqualString } from "../crypto/password.js";
import { AuthRepository } from "../db/repository.js";
import { authenticateBearer, resolveAdminClientId } from "./oidc.js";

const VALID_ROLES = new Set<UserRole>(["student", "instructor", "admin"]);
const VALID_STATUSES = new Set<UserStatus>(["active", "suspended", "disabled"]);

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

async function requireAdmin(
  request: Request,
  env: AuthWorkerEnv,
  repo: AuthRepository,
): Promise<{ userId: string } | Response> {
  // Strictly require an access token issued to the environment's admin client
  // (`cyberbodha-website` in production, `cyberbodha-website-preview` in preview)
  // with the granted `admin` scope — academy-scoped tokens cannot call admin APIs.
  const expectedAdminClient = resolveAdminClientId(env);
  const claims = await authenticateBearer(request, env, expectedAdminClient);
  if (!claims) {
    return json({ error: "unauthorized", message: `Valid ${expectedAdminClient} Bearer token required.` }, 401);
  }
  const grantedScopes = (claims.scope || "").split(/\s+/);
  if (!grantedScopes.includes("admin")) {
    return json({ error: "forbidden", message: "Token lacks required admin scope." }, 403);
  }
  const user = await repo.findUserById(claims.sub);
  if (!user || user.status !== "active") {
    return json({ error: "unauthorized", message: "Account is inactive." }, 401);
  }
  const roles = await repo.getUserRoles(user.id);
  if (!roles.includes("admin")) {
    return json({ error: "forbidden", message: "Admin role required." }, 403);
  }
  return { userId: user.id };
}

function normalizeRoles(input: unknown): UserRole[] | null {
  if (!Array.isArray(input) || input.length === 0) return null;
  const out: UserRole[] = [];
  for (const item of input) {
    if (typeof item !== "string" || !VALID_ROLES.has(item as UserRole)) return null;
    if (!out.includes(item as UserRole)) out.push(item as UserRole);
  }
  return out;
}

export async function handleBootstrapAdmin(
  request: Request,
  env: AuthWorkerEnv,
  repo: AuthRepository,
): Promise<Response> {
  const secret = env.BOOTSTRAP_ADMIN_SECRET?.trim();
  if (!secret) {
    return json({ error: "disabled", message: "Bootstrap endpoint is disabled." }, 403);
  }
  const provided = request.headers.get("x-bootstrap-secret")?.trim() ?? "";
  if (!provided || !timingSafeEqualString(provided, secret)) {
    return json({ error: "forbidden", message: "Invalid bootstrap secret." }, 403);
  }

  const existingAdmins = await repo.countAdmins();
  if (existingAdmins > 0) {
    return json({ error: "conflict", message: "An admin account already exists." }, 409);
  }

  let body: { email?: string; password?: string; full_name?: string };
  try {
    body = (await request.json()) as typeof body;
  } catch {
    return json({ error: "invalid_request", message: "JSON body required." }, 400);
  }
  const email = body.email?.trim().toLowerCase() ?? "";
  const password = body.password ?? "";
  const fullName = body.full_name?.trim() ?? "";

  if (!email.includes("@") || password.length < 10 || fullName.length < 2) {
    return json(
      { error: "invalid_request", message: "Valid email, full_name, and password (>= 10 chars) are required." },
      400,
    );
  }

  const nowIso = new Date().toISOString();
  const passwordHash = await hashPassword(password);
  const user = await repo.createUser({
    id: crypto.randomUUID(),
    email,
    passwordHash,
    fullName,
    roles: ["admin", "student"],
    grantedBy: "bootstrap",
    nowIso,
  });

  await repo.recordAudit({
    actorId: user.id,
    action: "BOOTSTRAP_ADMIN_CREATED",
    targetType: "user",
    targetId: user.id,
    metadata: { email: user.email },
    nowIso,
  });

  return json(
    {
      user: {
        id: user.id,
        email: user.email,
        full_name: user.full_name,
        roles: ["admin", "student"],
      },
    },
    201,
  );
}

export async function handleAdminRoutes(
  request: Request,
  url: URL,
  env: AuthWorkerEnv,
  repo: AuthRepository,
): Promise<Response | null> {
  if (!url.pathname.startsWith("/api/v1/admin/")) return null;

  const admin = await requireAdmin(request, env, repo);
  if (admin instanceof Response) return admin;

  const method = request.method.toUpperCase();
  const path = url.pathname;
  const nowIso = new Date().toISOString();

  // GET /api/v1/admin/users
  if (path === "/api/v1/admin/users" && method === "GET") {
    const users = await repo.listUsers();
    return json({ users });
  }

  // POST /api/v1/admin/users
  if (path === "/api/v1/admin/users" && method === "POST") {
    let body: { email?: string; password?: string; full_name?: string; roles?: UserRole[] };
    try {
      body = (await request.json()) as typeof body;
    } catch {
      return json({ error: "invalid_request", message: "JSON body required." }, 400);
    }

    const email = body.email?.trim().toLowerCase() ?? "";
    const password = body.password ?? "";
    const fullName = body.full_name?.trim() ?? "";
    const roles = normalizeRoles(body.roles ?? ["student"]);

    if (!email.includes("@") || password.length < 8 || fullName.length < 2 || !roles) {
      return json(
        { error: "invalid_request", message: "Valid email, full_name, password (>= 8 chars), and roles are required." },
        400,
      );
    }

    const existing = await repo.findUserByEmail(email);
    if (existing) {
      return json({ error: "conflict", message: "A user with this email already exists." }, 409);
    }

    const passwordHash = await hashPassword(password);
    const created = await repo.createUser({
      id: crypto.randomUUID(),
      email,
      passwordHash,
      fullName,
      roles,
      grantedBy: admin.userId,
      nowIso,
    });

    await repo.recordAudit({
      actorId: admin.userId,
      action: "ADMIN_USER_CREATED",
      targetType: "user",
      targetId: created.id,
      metadata: { email: created.email, roles },
      nowIso,
    });

    return json(
      {
        user: {
          id: created.id,
          email: created.email,
          full_name: created.full_name,
          status: created.status,
          roles,
          created_at: created.created_at,
        },
      },
      201,
    );
  }

  // PATCH /api/v1/admin/users/:id
  const userMatch = path.match(/^\/api\/v1\/admin\/users\/([^/]+)$/);
  if (userMatch && method === "PATCH") {
    const targetUserId = decodeURIComponent(userMatch[1]!);
    let body: { full_name?: string; status?: UserStatus; roles?: UserRole[] };
    try {
      body = (await request.json()) as typeof body;
    } catch {
      return json({ error: "invalid_request", message: "JSON body required." }, 400);
    }

    if (body.status && !VALID_STATUSES.has(body.status)) {
      return json({ error: "invalid_request", message: "Invalid user status." }, 400);
    }
    const roles = body.roles ? normalizeRoles(body.roles) : undefined;
    if (body.roles && !roles) {
      return json({ error: "invalid_request", message: "Invalid roles list." }, 400);
    }

    const updated = await repo.updateUser({
      userId: targetUserId,
      fullName: body.full_name,
      status: body.status,
      roles: roles ?? undefined,
      grantedBy: admin.userId,
      nowIso,
    });
    if (!updated) {
      return json({ error: "not_found", message: "User not found." }, 404);
    }
    const updatedRoles = await repo.getUserRoles(updated.id);

    await repo.recordAudit({
      actorId: admin.userId,
      action: "ADMIN_USER_UPDATED",
      targetType: "user",
      targetId: updated.id,
      metadata: { status: updated.status, roles: updatedRoles },
      nowIso,
    });

    return json({
      user: {
        id: updated.id,
        email: updated.email,
        full_name: updated.full_name,
        status: updated.status,
        entitlement_version: updated.entitlement_version,
        roles: updatedRoles,
      },
    });
  }

  // GET /api/v1/admin/enrollments
  if (path === "/api/v1/admin/enrollments" && method === "GET") {
    const enrollments = await repo.listAllEnrollments();
    return json({ enrollments });
  }

  // POST /api/v1/admin/enrollments
  if (path === "/api/v1/admin/enrollments" && method === "POST") {
    let body: {
      user_id?: string;
      email?: string;
      course_slug?: string;
      starts_at?: string;
      expires_at?: string | null;
      notes?: string | null;
    };
    try {
      body = (await request.json()) as typeof body;
    } catch {
      return json({ error: "invalid_request", message: "JSON body required." }, 400);
    }

    const courseSlug = body.course_slug?.trim() ?? "";
    const course = await repo.findCourseBySlug(courseSlug);
    if (!course) {
      return json({ error: "not_found", message: `Unknown course_slug: ${courseSlug}` }, 404);
    }

    const targetUser = body.user_id
      ? await repo.findUserById(body.user_id.trim())
      : body.email
        ? await repo.findUserByEmail(body.email)
        : null;
    if (!targetUser) {
      return json({ error: "not_found", message: "Target user not found." }, 404);
    }

    const startsAt = body.starts_at?.trim() || nowIso;
    const expiresAt = body.expires_at ? body.expires_at.trim() : null;
    if (expiresAt && Number.isNaN(Date.parse(expiresAt))) {
      return json({ error: "invalid_request", message: "expires_at must be a valid ISO-8601 timestamp." }, 400);
    }

    const enrollment = await repo.upsertEnrollment({
      id: crypto.randomUUID(),
      userId: targetUser.id,
      courseSlug: course.slug,
      startsAt,
      expiresAt,
      grantedBy: admin.userId,
      notes: body.notes ?? null,
      nowIso,
    });

    await repo.recordAudit({
      actorId: admin.userId,
      action: "ENROLLMENT_GRANTED",
      targetType: "enrollment",
      targetId: enrollment.id,
      metadata: {
        user_id: targetUser.id,
        user_email: targetUser.email,
        course_slug: course.slug,
        expires_at: expiresAt,
      },
      nowIso,
    });

    return json({ enrollment }, 201);
  }

  // PATCH /api/v1/admin/enrollments/:id
  const enrollMatch = path.match(/^\/api\/v1\/admin\/enrollments\/([^/]+)$/);
  if (enrollMatch && method === "PATCH") {
    const enrollmentId = decodeURIComponent(enrollMatch[1]!);
    let body: { starts_at?: string; expires_at?: string | null; notes?: string | null };
    try {
      body = (await request.json()) as typeof body;
    } catch {
      return json({ error: "invalid_request", message: "JSON body required." }, 400);
    }

    if (body.expires_at && Number.isNaN(Date.parse(body.expires_at))) {
      return json({ error: "invalid_request", message: "expires_at must be a valid ISO-8601 timestamp." }, 400);
    }

    const updated = await repo.updateEnrollment({
      id: enrollmentId,
      startsAt: body.starts_at,
      expiresAt: body.expires_at,
      notes: body.notes,
      nowIso,
    });
    if (!updated) {
      return json({ error: "not_found", message: "Enrollment not found." }, 404);
    }

    await repo.recordAudit({
      actorId: admin.userId,
      action: "ENROLLMENT_UPDATED",
      targetType: "enrollment",
      targetId: updated.id,
      metadata: { expires_at: updated.expires_at, notes: updated.notes },
      nowIso,
    });

    return json({ enrollment: updated });
  }

  // POST /api/v1/admin/enrollments/:id/revoke
  const revokeMatch = path.match(/^\/api\/v1\/admin\/enrollments\/([^/]+)\/revoke$/);
  if (revokeMatch && method === "POST") {
    const enrollmentId = decodeURIComponent(revokeMatch[1]!);
    let reason = "Revoked by administrator";
    try {
      const body = (await request.json()) as { reason?: string };
      if (body.reason?.trim()) reason = body.reason.trim();
    } catch {
      // Optional JSON body
    }

    const revoked = await repo.revokeEnrollment({ id: enrollmentId, reason, nowIso });
    if (!revoked) {
      return json({ error: "not_found", message: "Enrollment not found." }, 404);
    }

    await repo.recordAudit({
      actorId: admin.userId,
      action: "ENROLLMENT_REVOKED",
      targetType: "enrollment",
      targetId: revoked.id,
      metadata: {
        user_id: revoked.user_id,
        course_slug: revoked.course_slug,
        reason,
      },
      nowIso,
    });

    return json({ enrollment: revoked });
  }

  // GET /api/v1/admin/audit
  if (path === "/api/v1/admin/audit" && method === "GET") {
    const limit = Number(url.searchParams.get("limit") ?? "50") || 50;
    const events = await repo.listAuditEvents(limit);
    return json({ events });
  }

  return json({ error: "not_found", message: "Admin route not found." }, 404);
}
