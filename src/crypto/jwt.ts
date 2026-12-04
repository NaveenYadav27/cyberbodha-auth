import type { AccessTokenClaims, AuthWorkerEnv } from "../types.js";
import { base64UrlDecode, base64UrlEncode, sha256Base64Url, timingSafeEqualString } from "./password.js";

export interface PublicJwk extends JsonWebKey {
  kid: string;
  alg: "ES256";
  use: "sig";
  kty: "EC";
  crv: "P-256";
  x: string;
  y: string;
}

interface PrivateJwk extends PublicJwk {
  d: string;
}

interface SigningKeyBundle {
  kid: string;
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  publicJwk: PublicJwk;
}

let cachedKeyBundle: { raw: string; bundle: SigningKeyBundle } | null = null;

function toPublicJwk(jwk: PrivateJwk): PublicJwk {
  return {
    kty: "EC",
    crv: "P-256",
    x: jwk.x,
    y: jwk.y,
    kid: jwk.kid,
    alg: "ES256",
    use: "sig",
  };
}

export async function loadSigningKey(env: AuthWorkerEnv): Promise<SigningKeyBundle> {
  const raw = env.OIDC_SIGNING_PRIVATE_JWK?.trim();
  if (!raw) {
    throw new Error("OIDC_SIGNING_PRIVATE_JWK secret is not configured.");
  }
  if (cachedKeyBundle && cachedKeyBundle.raw === raw) {
    return cachedKeyBundle.bundle;
  }

  const parsed = JSON.parse(raw) as Partial<PrivateJwk>;
  if (parsed.kty !== "EC" || parsed.crv !== "P-256" || !parsed.x || !parsed.y || !parsed.d) {
    throw new Error("OIDC_SIGNING_PRIVATE_JWK must be a valid EC P-256 private JWK.");
  }
  const kid = parsed.kid || "cb-es256-default";
  const privateJwk: PrivateJwk = {
    kty: "EC",
    crv: "P-256",
    x: parsed.x,
    y: parsed.y,
    d: parsed.d,
    kid,
    alg: "ES256",
    use: "sig",
  };
  const publicJwk = toPublicJwk(privateJwk);

  const privateKey = await crypto.subtle.importKey(
    "jwk",
    privateJwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
  const publicKey = await crypto.subtle.importKey(
    "jwk",
    publicJwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );

  const bundle: SigningKeyBundle = { kid, privateKey, publicKey, publicJwk };
  cachedKeyBundle = { raw, bundle };
  return bundle;
}

export async function getJwks(env: AuthWorkerEnv): Promise<{ keys: PublicJwk[] }> {
  const active = await loadSigningKey(env);
  const keys: PublicJwk[] = [active.publicJwk];
  if (env.OIDC_PUBLIC_JWKS_EXTRA?.trim()) {
    try {
      const extra = JSON.parse(env.OIDC_PUBLIC_JWKS_EXTRA) as PublicJwk[];
      if (Array.isArray(extra)) {
        for (const item of extra) {
          if (item && item.kty === "EC" && item.crv === "P-256" && item.kid && item.kid !== active.kid) {
            keys.push({
              kty: "EC",
              crv: "P-256",
              x: item.x,
              y: item.y,
              kid: item.kid,
              alg: "ES256",
              use: "sig",
            });
          }
        }
      }
    } catch {
      // Ignore malformed optional extra JWKS
    }
  }
  return { keys };
}

export async function signJwt(
  payload: Record<string, unknown>,
  env: AuthWorkerEnv,
  typ: "JWT" | "at+jwt" = "JWT",
): Promise<string> {
  const { kid, privateKey } = await loadSigningKey(env);
  const header = { alg: "ES256", typ, kid };
  const enc = new TextEncoder();
  const headerSegment = base64UrlEncode(enc.encode(JSON.stringify(header)));
  const payloadSegment = base64UrlEncode(enc.encode(JSON.stringify(payload)));
  const signingInput = `${headerSegment}.${payloadSegment}`;

  const signatureBuffer = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    enc.encode(signingInput),
  );
  const signatureSegment = base64UrlEncode(new Uint8Array(signatureBuffer));
  return `${signingInput}.${signatureSegment}`;
}

export async function verifyAccessToken(
  token: string,
  env: AuthWorkerEnv,
  expectedIssuer: string,
  expectedAudience: string | string[],
): Promise<AccessTokenClaims | null> {
  const allowedAudiences = (Array.isArray(expectedAudience) ? expectedAudience : [expectedAudience])
    .map((a) => a.trim())
    .filter(Boolean);
  if (allowedAudiences.length === 0) return null;

  const segments = token.split(".");
  if (segments.length !== 3) return null;
  const [headerSeg, payloadSeg, sigSeg] = segments as [string, string, string];

  let header: { alg?: string; kid?: string; typ?: string };
  let payload: Partial<AccessTokenClaims>;
  try {
    const dec = new TextDecoder();
    header = JSON.parse(dec.decode(base64UrlDecode(headerSeg))) as {
      alg?: string;
      kid?: string;
      typ?: string;
    };
    payload = JSON.parse(dec.decode(base64UrlDecode(payloadSeg))) as Partial<AccessTokenClaims>;
  } catch {
    return null;
  }

  if (header.alg !== "ES256" || !header.kid) return null;

  const { keys } = await getJwks(env);
  const matched = keys.find((k) => k.kid === header.kid);
  if (!matched) return null;

  const publicKey = await crypto.subtle.importKey(
    "jwk",
    matched,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );

  const validSig = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    publicKey,
    base64UrlDecode(sigSeg),
    new TextEncoder().encode(`${headerSeg}.${payloadSeg}`),
  );
  if (!validSig) return null;

  const now = Math.floor(Date.now() / 1000);
  if (payload.iss !== expectedIssuer) return null;
  if (typeof payload.aud !== "string" || !allowedAudiences.includes(payload.aud)) return null;
  if (typeof payload.client_id !== "string" || payload.client_id !== payload.aud) return null;
  if (payload.token_use !== "access") return null;
  if (typeof payload.exp !== "number" || payload.exp <= now) return null;
  if (typeof payload.sub !== "string" || !payload.sub) return null;

  return payload as AccessTokenClaims;
}

export async function verifyPkceS256(codeVerifier: string, expectedChallenge: string): Promise<boolean> {
  // RFC 7636: code_verifier length is 43..128 characters
  if (codeVerifier.length < 43 || codeVerifier.length > 128) {
    return false;
  }
  const computed = await sha256Base64Url(codeVerifier);
  return timingSafeEqualString(computed, expectedChallenge);
}
