import type { AcademyId, AuthWorkerEnv } from "../types.js";
import { timingSafeEqualString } from "../crypto/password.js";
import { AuthRepository, evaluateEnrollmentStatus } from "../db/repository.js";
import { authenticateBearer } from "./oidc.js";

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

function authenticateServiceKey(request: Request, env: AuthWorkerEnv): string | null {
  const configured = env.SERVICE_API_KEYS?.trim();
  if (!configured) return null;

  const provided = request.headers.get("x-service-key")?.trim();
  if (!provided) return null;

  for (const entry of configured.split(",")) {
    const idx = entry.indexOf(":");
    if (idx <= 0) continue;
    const serviceName = entry.slice(0, idx).trim();
    const secret = entry.slice(idx + 1).trim();
    if (secret && timingSafeEqualString(provided, secret)) {
      return serviceName;
    }
  }
  return null;
}

export async function handlePublicCourses(repo: AuthRepository): Promise<Response> {
  const courses = await repo.listCourses(true);
  return new Response(
    JSON.stringify({
      courses: courses.map((c) => ({
        slug: c.slug,
        academy: c.academy,
        title: c.title,
        description: c.description,
        launch_url: c.launch_url,
        published: Boolean(c.published),
      })),
    }),
    {
      status: 200,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "public, max-age=120",
      },
    },
  );
}

export async function handleMyEntitlements(
  request: Request,
  env: AuthWorkerEnv,
  repo: AuthRepository,
): Promise<Response> {
  const claims = await authenticateBearer(request, env);
  if (!claims) {
    return json({ error: "unauthorized", message: "Valid access token required." }, 401);
  }

  const user = await repo.findUserById(claims.sub);
  if (!user || user.status !== "active") {
    return json({ error: "unauthorized", message: "User account is not active." }, 401);
  }

  const roles = await repo.getUserRoles(user.id);
  const enrollments = await repo.listUserEnrollments(user.id);

  return json({
    user: {
      id: user.id,
      email: user.email,
      full_name: user.full_name,
      status: user.status,
      entitlement_version: user.entitlement_version,
      roles,
    },
    entitlements: enrollments.map((e) => ({
      id: e.id,
      course_slug: e.course_slug,
      course_title: e.course_title,
      academy: e.course_academy,
      launch_url: e.course_launch_url,
      description: e.course_description,
      status: e.effective_status,
      authorized: e.authorized,
      starts_at: e.starts_at,
      expires_at: e.expires_at,
      revoked_at: e.revoked_at,
      revoked_reason: e.revoked_reason,
    })),
  });
}

export async function handleVerifyEntitlement(
  request: Request,
  env: AuthWorkerEnv,
  repo: AuthRepository,
): Promise<Response> {
  const serviceName = authenticateServiceKey(request, env);
  if (!serviceName) {
    return json({ error: "unauthorized_service", message: "Valid X-Service-Key is required." }, 401);
  }

  let body: {
    subject?: string;
    course_slug?: string;
    academy?: AcademyId;
    allow_admin_bypass?: boolean;
    allow_instructor_bypass?: boolean;
  };
  try {
    body = (await request.json()) as typeof body;
  } catch {
    return json({ error: "invalid_request", message: "JSON body required." }, 400);
  }

  const subject = body.subject?.trim();
  if (!subject) {
    return json({ error: "invalid_request", message: "subject (user id) is required." }, 400);
  }
  if (!body.course_slug && !body.academy) {
    return json({ error: "invalid_request", message: "Provide course_slug or academy." }, 400);
  }

  const user = await repo.findUserById(subject);
  if (!user) {
    return json({
      authorized: false,
      reason: "user_not_found",
      subject,
      verified_by: serviceName,
      checked_at: new Date().toISOString(),
    });
  }
  if (user.status !== "active") {
    return json({
      authorized: false,
      reason: "user_suspended",
      subject: user.id,
      entitlement_version: user.entitlement_version,
      verified_by: serviceName,
      checked_at: new Date().toISOString(),
    });
  }

  const roles = await repo.getUserRoles(user.id);
  const nowMs = Date.now();
  const checkedAt = new Date(nowMs).toISOString();

  if (body.allow_admin_bypass !== false && roles.includes("admin")) {
    return json({
      authorized: true,
      reason: "role_bypass",
      bypass_role: "admin",
      subject: user.id,
      roles,
      entitlement_version: user.entitlement_version,
      verified_by: serviceName,
      checked_at: checkedAt,
    });
  }

  if (body.allow_instructor_bypass === true && roles.includes("instructor")) {
    return json({
      authorized: true,
      reason: "role_bypass",
      bypass_role: "instructor",
      subject: user.id,
      roles,
      entitlement_version: user.entitlement_version,
      verified_by: serviceName,
      checked_at: checkedAt,
    });
  }

  if (body.course_slug) {
    const enrollment = await repo.findEnrollmentByUserAndCourse(user.id, body.course_slug.trim());
    const result = evaluateEnrollmentStatus(user.status, enrollment, nowMs);
    return json({
      authorized: result.authorized,
      reason: result.status,
      subject: user.id,
      course_slug: body.course_slug.trim(),
      roles,
      entitlement_version: user.entitlement_version,
      expires_at: enrollment?.expires_at ?? null,
      revoked_at: enrollment?.revoked_at ?? null,
      revoked_reason: enrollment?.revoked_reason ?? null,
      verified_by: serviceName,
      checked_at: checkedAt,
    });
  }

  // Academy-level check: authorized if user holds at least one active course enrollment in this academy
  const enrollments = await repo.listUserEnrollments(user.id, nowMs);
  const academyEnrollments = enrollments.filter((e) => e.course_academy === body.academy);
  const activeCourses = academyEnrollments.filter((e) => e.authorized).map((e) => e.course_slug);

  if (activeCourses.length > 0) {
    return json({
      authorized: true,
      reason: "active",
      subject: user.id,
      academy: body.academy,
      active_courses: activeCourses,
      roles,
      entitlement_version: user.entitlement_version,
      verified_by: serviceName,
      checked_at: checkedAt,
    });
  }

  const hasRevoked = academyEnrollments.some((e) => e.effective_status === "revoked");
  const hasExpired = academyEnrollments.some((e) => e.effective_status === "expired");
  const reason = hasRevoked ? "revoked" : hasExpired ? "expired" : "not_enrolled";

  return json({
    authorized: false,
    reason,
    subject: user.id,
    academy: body.academy,
    active_courses: [],
    roles,
    entitlement_version: user.entitlement_version,
    verified_by: serviceName,
    checked_at: checkedAt,
  });
}
