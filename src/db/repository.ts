import type {
  AcademyId,
  AuditEventRecord,
  CourseRecord,
  D1DatabaseLike,
  EffectiveEntitlementStatus,
  EnrollmentRecord,
  OAuthAuthCodeRecord,
  OAuthClientRecord,
  RefreshTokenRecord,
  SsoSessionRecord,
  UserRecord,
  UserRole,
  UserStatus,
} from "../types.js";

export interface EnrollmentWithCourse extends EnrollmentRecord {
  course_title: string;
  course_academy: AcademyId;
  course_launch_url: string;
  course_description: string;
  effective_status: EffectiveEntitlementStatus;
  authorized: boolean;
}

export function evaluateEnrollmentStatus(
  userStatus: UserStatus,
  enrollment: EnrollmentRecord | null,
  nowMs = Date.now(),
): { authorized: boolean; status: EffectiveEntitlementStatus } {
  if (userStatus !== "active") {
    return { authorized: false, status: "user_suspended" };
  }
  if (!enrollment) {
    return { authorized: false, status: "not_enrolled" };
  }
  if (enrollment.status === "revoked" || enrollment.revoked_at) {
    return { authorized: false, status: "revoked" };
  }
  const startsMs = Date.parse(enrollment.starts_at);
  if (!Number.isNaN(startsMs) && startsMs > nowMs) {
    return { authorized: false, status: "not_started" };
  }
  if (enrollment.expires_at) {
    const expiresMs = Date.parse(enrollment.expires_at);
    if (!Number.isNaN(expiresMs) && expiresMs <= nowMs) {
      return { authorized: false, status: "expired" };
    }
  }
  return { authorized: true, status: "active" };
}

export class AuthRepository {
  constructor(private readonly db: D1DatabaseLike) {}

  async countAdmins(): Promise<number> {
    const row = await this.db
      .prepare(`SELECT COUNT(*) AS count FROM user_roles WHERE role = 'admin'`)
      .first<{ count: number }>();
    return Number(row?.count ?? 0);
  }

  async findUserByEmail(email: string): Promise<UserRecord | null> {
    return this.db
      .prepare(`SELECT * FROM users WHERE lower(email) = lower(?)`)
      .bind(email.trim())
      .first<UserRecord>();
  }

  async findUserById(userId: string): Promise<UserRecord | null> {
    return this.db.prepare(`SELECT * FROM users WHERE id = ?`).bind(userId).first<UserRecord>();
  }

  async listUsers(): Promise<Array<Omit<UserRecord, "password_hash"> & { roles: UserRole[] }>> {
    const { results } = await this.db
      .prepare(
        `SELECT id, email, full_name, status, entitlement_version, created_at, updated_at
         FROM users ORDER BY created_at DESC`,
      )
      .all<Omit<UserRecord, "password_hash">>();

    const out: Array<Omit<UserRecord, "password_hash"> & { roles: UserRole[] }> = [];
    for (const user of results) {
      const roles = await this.getUserRoles(user.id);
      out.push({ ...user, roles });
    }
    return out;
  }

  async getUserRoles(userId: string): Promise<UserRole[]> {
    const { results } = await this.db
      .prepare(`SELECT role FROM user_roles WHERE user_id = ? ORDER BY role ASC`)
      .bind(userId)
      .all<{ role: UserRole }>();
    return results.map((r) => r.role);
  }

  async createUser(params: {
    id: string;
    email: string;
    passwordHash: string;
    fullName: string;
    roles: UserRole[];
    grantedBy: string | null;
    nowIso: string;
  }): Promise<UserRecord> {
    const normalizedEmail = params.email.trim().toLowerCase();
    await this.db
      .prepare(
        `INSERT INTO users (id, email, password_hash, full_name, status, entitlement_version, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'active', 1, ?, ?)`,
      )
      .bind(params.id, normalizedEmail, params.passwordHash, params.fullName.trim(), params.nowIso, params.nowIso)
      .run();

    for (const role of params.roles) {
      await this.db
        .prepare(
          `INSERT OR IGNORE INTO user_roles (user_id, role, granted_by, granted_at)
           VALUES (?, ?, ?, ?)`,
        )
        .bind(params.id, role, params.grantedBy, params.nowIso)
        .run();
    }

    const created = await this.findUserById(params.id);
    if (!created) throw new Error("Failed to read created user.");
    return created;
  }

  async updateUser(params: {
    userId: string;
    fullName?: string;
    status?: UserStatus;
    roles?: UserRole[];
    grantedBy: string | null;
    nowIso: string;
  }): Promise<UserRecord | null> {
    const existing = await this.findUserById(params.userId);
    if (!existing) return null;

    const nextName = params.fullName?.trim() || existing.full_name;
    const nextStatus = params.status ?? existing.status;
    const bumpVersion = nextStatus !== existing.status || Boolean(params.roles);

    await this.db
      .prepare(
        `UPDATE users
         SET full_name = ?, status = ?, entitlement_version = ?, updated_at = ?
         WHERE id = ?`,
      )
      .bind(
        nextName,
        nextStatus,
        bumpVersion ? existing.entitlement_version + 1 : existing.entitlement_version,
        params.nowIso,
        params.userId,
      )
      .run();

    if (params.roles) {
      await this.db.prepare(`DELETE FROM user_roles WHERE user_id = ?`).bind(params.userId).run();
      for (const role of params.roles) {
        await this.db
          .prepare(
            `INSERT OR IGNORE INTO user_roles (user_id, role, granted_by, granted_at)
             VALUES (?, ?, ?, ?)`,
          )
          .bind(params.userId, role, params.grantedBy, params.nowIso)
          .run();
      }
    }

    if (nextStatus !== "active") {
      await this.revokeAllRefreshTokensForUser(params.userId, params.nowIso);
      await this.revokeAllSsoSessionsForUser(params.userId, params.nowIso);
    }

    return this.findUserById(params.userId);
  }

  async listCourses(onlyPublished = true): Promise<CourseRecord[]> {
    const sql = onlyPublished
      ? `SELECT * FROM courses WHERE published = 1 ORDER BY academy ASC, title ASC`
      : `SELECT * FROM courses ORDER BY academy ASC, title ASC`;
    const { results } = await this.db.prepare(sql).all<CourseRecord>();
    return results;
  }

  async findCourseBySlug(slug: string): Promise<CourseRecord | null> {
    return this.db.prepare(`SELECT * FROM courses WHERE slug = ?`).bind(slug).first<CourseRecord>();
  }

  async listUserEnrollments(userId: string, nowMs = Date.now()): Promise<EnrollmentWithCourse[]> {
    const user = await this.findUserById(userId);
    if (!user) return [];

    const { results } = await this.db
      .prepare(
        `SELECT e.*, c.title AS course_title, c.academy AS course_academy,
                c.launch_url AS course_launch_url, c.description AS course_description
         FROM enrollments e
         JOIN courses c ON c.slug = e.course_slug
         WHERE e.user_id = ?
         ORDER BY e.updated_at DESC`,
      )
      .bind(userId)
      .all<
        EnrollmentRecord & {
          course_title: string;
          course_academy: AcademyId;
          course_launch_url: string;
          course_description: string;
        }
      >();

    return results.map((row) => {
      const evaluated = evaluateEnrollmentStatus(user.status, row, nowMs);
      return {
        ...row,
        effective_status: evaluated.status,
        authorized: evaluated.authorized,
      };
    });
  }

  async listAllEnrollments(nowMs = Date.now()): Promise<
    Array<
      EnrollmentWithCourse & {
        user_email: string;
        user_full_name: string;
        user_status: UserStatus;
      }
    >
  > {
    const { results } = await this.db
      .prepare(
        `SELECT e.*,
                c.title AS course_title, c.academy AS course_academy,
                c.launch_url AS course_launch_url, c.description AS course_description,
                u.email AS user_email, u.full_name AS user_full_name, u.status AS user_status
         FROM enrollments e
         JOIN courses c ON c.slug = e.course_slug
         JOIN users u ON u.id = e.user_id
         ORDER BY e.updated_at DESC`,
      )
      .all<
        EnrollmentRecord & {
          course_title: string;
          course_academy: AcademyId;
          course_launch_url: string;
          course_description: string;
          user_email: string;
          user_full_name: string;
          user_status: UserStatus;
        }
      >();

    return results.map((row) => {
      const evaluated = evaluateEnrollmentStatus(row.user_status, row, nowMs);
      return {
        ...row,
        effective_status: evaluated.status,
        authorized: evaluated.authorized,
      };
    });
  }

  async findEnrollmentById(id: string): Promise<EnrollmentRecord | null> {
    return this.db.prepare(`SELECT * FROM enrollments WHERE id = ?`).bind(id).first<EnrollmentRecord>();
  }

  async findEnrollmentByUserAndCourse(userId: string, courseSlug: string): Promise<EnrollmentRecord | null> {
    return this.db
      .prepare(`SELECT * FROM enrollments WHERE user_id = ? AND course_slug = ?`)
      .bind(userId, courseSlug)
      .first<EnrollmentRecord>();
  }

  async upsertEnrollment(params: {
    id: string;
    userId: string;
    courseSlug: string;
    startsAt: string;
    expiresAt: string | null;
    grantedBy: string;
    notes: string | null;
    nowIso: string;
  }): Promise<EnrollmentRecord> {
    const existing = await this.findEnrollmentByUserAndCourse(params.userId, params.courseSlug);
    if (existing) {
      await this.db
        .prepare(
          `UPDATE enrollments
           SET status = 'active', starts_at = ?, expires_at = ?, revoked_at = NULL,
               revoked_reason = NULL, granted_by = ?, notes = ?, updated_at = ?
           WHERE id = ?`,
        )
        .bind(
          params.startsAt,
          params.expiresAt,
          params.grantedBy,
          params.notes,
          params.nowIso,
          existing.id,
        )
        .run();
      await this.bumpEntitlementVersion(params.userId, params.nowIso);
      return (await this.findEnrollmentById(existing.id))!;
    }

    await this.db
      .prepare(
        `INSERT INTO enrollments (
           id, user_id, course_slug, status, starts_at, expires_at,
           revoked_at, revoked_reason, granted_by, notes, created_at, updated_at
         ) VALUES (?, ?, ?, 'active', ?, ?, NULL, NULL, ?, ?, ?, ?)`,
      )
      .bind(
        params.id,
        params.userId,
        params.courseSlug,
        params.startsAt,
        params.expiresAt,
        params.grantedBy,
        params.notes,
        params.nowIso,
        params.nowIso,
      )
      .run();
    await this.bumpEntitlementVersion(params.userId, params.nowIso);
    return (await this.findEnrollmentById(params.id))!;
  }

  async updateEnrollment(params: {
    id: string;
    expiresAt?: string | null;
    notes?: string | null;
    startsAt?: string;
    nowIso: string;
  }): Promise<EnrollmentRecord | null> {
    const existing = await this.findEnrollmentById(params.id);
    if (!existing) return null;

    const nextExpires = params.expiresAt === undefined ? existing.expires_at : params.expiresAt;
    const nextNotes = params.notes === undefined ? existing.notes : params.notes;
    const nextStarts = params.startsAt ?? existing.starts_at;

    await this.db
      .prepare(
        `UPDATE enrollments
         SET starts_at = ?, expires_at = ?, notes = ?, updated_at = ?
         WHERE id = ?`,
      )
      .bind(nextStarts, nextExpires, nextNotes, params.nowIso, params.id)
      .run();

    await this.bumpEntitlementVersion(existing.user_id, params.nowIso);
    return this.findEnrollmentById(params.id);
  }

  async revokeEnrollment(params: {
    id: string;
    reason: string;
    nowIso: string;
  }): Promise<EnrollmentRecord | null> {
    const existing = await this.findEnrollmentById(params.id);
    if (!existing) return null;

    await this.db
      .prepare(
        `UPDATE enrollments
         SET status = 'revoked', revoked_at = ?, revoked_reason = ?, updated_at = ?
         WHERE id = ?`,
      )
      .bind(params.nowIso, params.reason, params.nowIso, params.id)
      .run();

    await this.bumpEntitlementVersion(existing.user_id, params.nowIso);
    await this.revokeAllRefreshTokensForUser(existing.user_id, params.nowIso);
    return this.findEnrollmentById(params.id);
  }

  async bumpEntitlementVersion(userId: string, nowIso: string): Promise<void> {
    await this.db
      .prepare(
        `UPDATE users SET entitlement_version = entitlement_version + 1, updated_at = ? WHERE id = ?`,
      )
      .bind(nowIso, userId)
      .run();
  }

  async findOAuthClient(clientId: string): Promise<OAuthClientRecord | null> {
    return this.db
      .prepare(`SELECT * FROM oauth_clients WHERE client_id = ?`)
      .bind(clientId)
      .first<OAuthClientRecord>();
  }

  async createAuthCode(record: OAuthAuthCodeRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO oauth_auth_codes (
           code_hash, client_id, user_id, redirect_uri, scope,
           code_challenge, code_challenge_method, nonce, expires_at, used_at, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)`,
      )
      .bind(
        record.code_hash,
        record.client_id,
        record.user_id,
        record.redirect_uri,
        record.scope,
        record.code_challenge,
        record.code_challenge_method,
        record.nonce,
        record.expires_at,
        record.created_at,
      )
      .run();
  }

  async findAuthCode(codeHash: string): Promise<OAuthAuthCodeRecord | null> {
    return this.db
      .prepare(`SELECT * FROM oauth_auth_codes WHERE code_hash = ?`)
      .bind(codeHash)
      .first<OAuthAuthCodeRecord>();
  }

  async markAuthCodeUsed(codeHash: string, nowIso: string): Promise<void> {
    await this.db
      .prepare(`UPDATE oauth_auth_codes SET used_at = ? WHERE code_hash = ?`)
      .bind(nowIso, codeHash)
      .run();
  }

  async createSsoSession(record: SsoSessionRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO sso_sessions (session_hash, user_id, expires_at, revoked_at, created_at, user_agent)
         VALUES (?, ?, ?, NULL, ?, ?)`,
      )
      .bind(record.session_hash, record.user_id, record.expires_at, record.created_at, record.user_agent)
      .run();
  }

  async findActiveSsoSession(sessionHash: string, nowIso: string): Promise<SsoSessionRecord | null> {
    return this.db
      .prepare(
        `SELECT * FROM sso_sessions
         WHERE session_hash = ? AND revoked_at IS NULL AND expires_at > ?`,
      )
      .bind(sessionHash, nowIso)
      .first<SsoSessionRecord>();
  }

  async revokeSsoSession(sessionHash: string, nowIso: string): Promise<void> {
    await this.db
      .prepare(`UPDATE sso_sessions SET revoked_at = ? WHERE session_hash = ?`)
      .bind(nowIso, sessionHash)
      .run();
  }

  async revokeAllSsoSessionsForUser(userId: string, nowIso: string): Promise<void> {
    await this.db
      .prepare(`UPDATE sso_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`)
      .bind(nowIso, userId)
      .run();
  }

  async createRefreshToken(record: RefreshTokenRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO refresh_tokens (
           token_hash, family_id, user_id, client_id, scope,
           entitlement_version, expires_at, revoked_at, replaced_by_hash, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?)`,
      )
      .bind(
        record.token_hash,
        record.family_id,
        record.user_id,
        record.client_id,
        record.scope,
        record.entitlement_version,
        record.expires_at,
        record.created_at,
      )
      .run();
  }

  async findRefreshToken(tokenHash: string): Promise<RefreshTokenRecord | null> {
    return this.db
      .prepare(`SELECT * FROM refresh_tokens WHERE token_hash = ?`)
      .bind(tokenHash)
      .first<RefreshTokenRecord>();
  }

  async rotateRefreshToken(oldHash: string, newHash: string, nowIso: string): Promise<void> {
    await this.db
      .prepare(`UPDATE refresh_tokens SET revoked_at = ?, replaced_by_hash = ? WHERE token_hash = ?`)
      .bind(nowIso, newHash, oldHash)
      .run();
  }

  async revokeRefreshTokenFamily(familyId: string, nowIso: string): Promise<void> {
    await this.db
      .prepare(`UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL`)
      .bind(nowIso, familyId)
      .run();
  }

  async revokeAllRefreshTokensForUser(userId: string, nowIso: string): Promise<void> {
    await this.db
      .prepare(`UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`)
      .bind(nowIso, userId)
      .run();
  }

  async recordAudit(params: {
    actorId: string | null;
    action: string;
    targetType: string;
    targetId: string;
    metadata?: Record<string, unknown>;
    nowIso: string;
  }): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO audit_events (id, actor_id, action, target_type, target_id, metadata_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        crypto.randomUUID(),
        params.actorId,
        params.action,
        params.targetType,
        params.targetId,
        JSON.stringify(params.metadata ?? {}),
        params.nowIso,
      )
      .run();
  }

  async listAuditEvents(limit = 50): Promise<AuditEventRecord[]> {
    const safeLimit = Math.min(Math.max(limit, 1), 200);
    const { results } = await this.db
      .prepare(`SELECT * FROM audit_events ORDER BY created_at DESC LIMIT ?`)
      .bind(safeLimit)
      .all<AuditEventRecord>();
    return results;
  }
}
