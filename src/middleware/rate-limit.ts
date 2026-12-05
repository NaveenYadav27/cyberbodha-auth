/**
 * Lightweight sliding-window rate limiter for sensitive auth endpoints
 * (/oauth/authorize POST, /oauth/token, /api/v1/bootstrap).
 * Note: In Cloudflare Workers, in-isolate state limits per-edge-PoP bursts;
 * combine with Cloudflare WAF Rate Limiting rules in production for global enforcement.
 */

interface Bucket {
  timestamps: number[];
}

const buckets = new Map<string, Bucket>();

export function clearRateLimitBucketsForTest(): void {
  buckets.clear();
}

export function checkRateLimit(params: {
  key: string;
  maxRequests: number;
  windowMs: number;
  nowMs?: number;
}): { allowed: boolean; remaining: number; retryAfterSeconds: number } {
  const now = params.nowMs ?? Date.now();
  const cutoff = now - params.windowMs;
  const bucket = buckets.get(params.key) ?? { timestamps: [] };
  bucket.timestamps = bucket.timestamps.filter((t) => t > cutoff);

  if (bucket.timestamps.length >= params.maxRequests) {
    const oldest = bucket.timestamps[0] ?? now;
    const retryAfterSeconds = Math.max(1, Math.ceil((oldest + params.windowMs - now) / 1000));
    buckets.set(params.key, bucket);
    return { allowed: false, remaining: 0, retryAfterSeconds };
  }

  bucket.timestamps.push(now);
  buckets.set(params.key, bucket);
  return {
    allowed: true,
    remaining: Math.max(0, params.maxRequests - bucket.timestamps.length),
    retryAfterSeconds: 0,
  };
}
