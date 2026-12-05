export type UserRole = "student" | "instructor" | "admin";
export type UserStatus = "active" | "suspended" | "disabled";
export type AcademyId = "socacademy" | "ethicalacademy" | "cyberbodha";
export type EnrollmentStatus = "active" | "revoked";
export type EffectiveEntitlementStatus =
  | "active"
  | "not_enrolled"
  | "not_started"
  | "expired"
  | "revoked"
  | "user_suspended";

export interface D1PreparedStatementLike {
  bind(...values: unknown[]): D1PreparedStatementLike;
  first<T = Record<string, unknown>>(colName?: string): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<{ results: T[] }>;
  run(): Promise<{ success: boolean; meta?: Record<string, unknown> }>;
}

export interface D1DatabaseLike {
  prepare(query: string): D1PreparedStatementLike;
}

export interface AuthWorkerEnv {
  AUTH_DB: D1DatabaseLike;
  ISSUER_URL?: string;
  OIDC_SIGNING_PRIVATE_JWK?: string;
  OIDC_PUBLIC_JWKS_EXTRA?: string;
  /** JSON map of { "<client_id>": "<plain_client_secret>" } stored in Worker secret */
  OIDC_CLIENT_SECRETS_JSON?: string;
  /** Comma-separated "<serviceName>:<secret>" entries for /api/v1/entitlements/verify */
  SERVICE_API_KEYS?: string;
  /** Optional one-time bootstrap secret when 0 admin users exist */
  BOOTSTRAP_ADMIN_SECRET?: string;
  /** Comma-separated allowed preview origins (e.g. https://pr-12.cyberbodha-soc-academy.pages.dev) */
  ALLOWED_PREVIEW_REDIRECT_ORIGINS?: string;
  /** Expected client_id / audience for /api/v1/admin/* (default: cyberbodha-website; preview: cyberbodha-website-preview) */
  ADMIN_CLIENT_ID?: string;
  /** Comma-separated allowed client audiences for /oauth/userinfo & /api/v1/me/entitlements */
  ALLOWED_CLIENT_AUDIENCES?: string;
  ACCESS_TOKEN_TTL_SECONDS?: string;
  REFRESH_TOKEN_TTL_SECONDS?: string;
  SSO_SESSION_TTL_SECONDS?: string;
  ALLOW_SELF_REGISTRATION?: string;
  RATE_LIMIT_MAX_PER_MIN?: string;
}

export interface UserRecord {
  id: string;
  email: string;
  password_hash: string;
  full_name: string;
  status: UserStatus;
  entitlement_version: number;
  created_at: string;
  updated_at: string;
}

export interface CourseRecord {
  slug: string;
  academy: AcademyId;
  title: string;
  description: string;
  launch_url: string;
  published: number;
  created_at: string;
  updated_at: string;
}

export interface EnrollmentRecord {
  id: string;
  user_id: string;
  course_slug: string;
  status: EnrollmentStatus;
  starts_at: string;
  expires_at: string | null;
  revoked_at: string | null;
  revoked_reason: string | null;
  granted_by: string | null;
  notes: string | null;
  created_at: string;
  updated_at: string;
}

export interface OAuthClientRecord {
  client_id: string;
  name: string;
  academy: AcademyId;
  client_type: "confidential" | "public";
  client_secret_hash: string | null;
  redirect_uris_json: string;
  post_logout_redirect_uris_json: string;
  allowed_scopes: string;
  created_at: string;
}

export interface OAuthAuthCodeRecord {
  code_hash: string;
  client_id: string;
  user_id: string;
  redirect_uri: string;
  scope: string;
  code_challenge: string;
  code_challenge_method: string;
  nonce: string | null;
  expires_at: string;
  used_at: string | null;
  created_at: string;
}

export interface SsoSessionRecord {
  session_hash: string;
  user_id: string;
  expires_at: string;
  revoked_at: string | null;
  created_at: string;
  user_agent: string | null;
}

export interface RefreshTokenRecord {
  token_hash: string;
  family_id: string;
  user_id: string;
  client_id: string;
  scope: string;
  entitlement_version: number;
  expires_at: string;
  revoked_at: string | null;
  replaced_by_hash: string | null;
  created_at: string;
}

export interface AuditEventRecord {
  id: string;
  actor_id: string | null;
  action: string;
  target_type: string;
  target_id: string;
  metadata_json: string;
  created_at: string;
}

export interface AccessTokenClaims {
  iss: string;
  sub: string;
  aud: string;
  iat: number;
  exp: number;
  jti: string;
  email: string;
  name: string;
  roles: UserRole[];
  entitlement_version: number;
  scope: string;
  client_id: string;
  token_use: "access";
}

export interface IdTokenClaims {
  iss: string;
  sub: string;
  aud: string;
  iat: number;
  exp: number;
  auth_time: number;
  nonce?: string;
  email: string;
  name: string;
  roles: UserRole[];
}
