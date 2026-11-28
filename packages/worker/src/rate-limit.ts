/**
 * D1-Backed Atomic Fixed-Window Rate Limiter (INV-6, CR-65).
 *
 * Stores ONLY salted SHA-256 hashes of client IPs (`SHA-256(salt + CF-Connecting-IP)`)
 * using `resolveFingerprintSalt(env)` so raw IPs are never persisted and production never
 * falls back to a public hardcoded salt.
 */

import { sha256HexAsync } from '../../core/src/crypto.ts';
import { redactSecrets } from '../../core/src/secret-guard.ts';
import { resolveFingerprintSalt } from './storage.ts';
import type { D1LikeDatabase, WorkerEnv } from './types.ts';

export interface RateLimitOptions {
  readonly limit?: number;
  readonly windowSeconds?: number;
  readonly nowMs?: number;
}

export interface RateLimitResult {
  readonly allowed: boolean;
  readonly limit: number;
  readonly remaining: number;
  readonly count: number;
  readonly resetAt: number;
  readonly retryAfterSeconds: number;
}

const DEFAULT_LIMIT = 60;
const MAX_SAFE_LIMIT = 10_000;
const DEFAULT_WINDOW_SECONDS = 60;

export function parseRateLimitMax(raw: string | undefined, fallback = DEFAULT_LIMIT): number {
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed) || parsed < 1) return fallback;
  return Math.min(parsed, MAX_SAFE_LIMIT);
}

/**
 * Scales a per-route rate limit relative to `env.RATE_LIMIT_MAX_PER_MIN` (base 60)
 * so configuring `RATE_LIMIT_MAX_PER_MIN = "60"` preserves distinct route ceilings
 * (e.g., 30 on expensive `/remediate`, 120 on `/badge` and `/webhooks`), while tight
 * test overrides like `"2"` or `"1"` still cap routes proportionally (CR-65).
 */
export function resolveRouteRateLimit(
  env: Pick<WorkerEnv, 'RATE_LIMIT_MAX_PER_MIN'>,
  routeDefault: number,
): number {
  const base = parseRateLimitMax(env.RATE_LIMIT_MAX_PER_MIN, DEFAULT_LIMIT);
  if (base === DEFAULT_LIMIT) return routeDefault;
  if (base <= 5) return Math.min(base, routeDefault);
  const scaled = Math.round((routeDefault * base) / DEFAULT_LIMIT);
  return Math.max(1, Math.min(scaled, MAX_SAFE_LIMIT));
}

function parseIpv6Hextets(raw: string): number[] | null {
  const trimmed = raw.trim().toLowerCase().replace(/^\[|\]$/g, '');
  const zoneIdx = trimmed.indexOf('%');
  const addr = zoneIdx >= 0 ? trimmed.slice(0, zoneIdx) : trimmed;
  if (!addr.includes(':')) return null;

  let working = addr;
  // Convert trailing embedded IPv4 (e.g., ::ffff:192.0.2.1) into two 16-bit hex groups
  const lastColon = working.lastIndexOf(':');
  const tail = working.slice(lastColon + 1);
  if (tail.includes('.')) {
    const octets = tail.split('.');
    if (octets.length !== 4) return null;
    const nums = octets.map((o) => (/^\d{1,3}$/.test(o) ? Number.parseInt(o, 10) : -1));
    if (nums.some((n) => n < 0 || n > 255)) return null;
    const hi = ((nums[0]! << 8) | nums[1]!).toString(16);
    const lo = ((nums[2]! << 8) | nums[3]!).toString(16);
    working = `${working.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const dblParts = working.split('::');
  if (dblParts.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (side === '') return [];
    const groups = side.split(':');
    const out: number[] = [];
    for (const g of groups) {
      if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
      out.push(Number.parseInt(g, 16));
    }
    return out;
  };

  if (dblParts.length === 1) {
    const groups = parseSide(dblParts[0]!);
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parseSide(dblParts[0]!);
  const right = parseSide(dblParts[1]!);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

/**
 * Normalizes a client IP for rate-limit bucketing (SEC-41):
 * - IPv6 addresses are normalized to their canonical `/64` prefix (`g0:g1:g2:g3::/64`)
 *   so rotating interface identifiers within a `/64` allocation shares one bucket.
 * - IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are normalized to canonical IPv4 `a.b.c.d`.
 * - Self-hosted (non-Cloudflare) deployments MUST inject a trusted proxy `CF-Connecting-IP`
 *   header to avoid collapsing clients into the fallback `'unknown'` bucket.
 */
export function normalizeClientIp(rawIp: string | null | undefined): string {
  const trimmed = rawIp?.trim();
  if (!trimmed || trimmed.length > 64) return 'unknown';
  if (!trimmed.includes(':')) {
    return trimmed.toLowerCase();
  }
  const groups = parseIpv6Hextets(trimmed);
  if (!groups) {
    return trimmed.toLowerCase();
  }
  // IPv4-mapped IPv6 (`::ffff:a.b.c.d`) -> normalize to canonical IPv4
  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff
  ) {
    const a = (groups[6]! >> 8) & 0xff;
    const b = groups[6]! & 0xff;
    const c = (groups[7]! >> 8) & 0xff;
    const d = groups[7]! & 0xff;
    return `${a}.${b}.${c}.${d}`;
  }
  return `${groups[0]!.toString(16)}:${groups[1]!.toString(16)}:${groups[2]!.toString(16)}:${groups[3]!.toString(16)}::/64`;
}

/**
 * Derives a privacy-preserving rate-limit bucket key: `<scope>:<sha256(salt + normalizedIp)>`.
 * Trusts ONLY Cloudflare-supplied `CF-Connecting-IP` (never client-spoofable X-Forwarded-For / X-Real-IP).
 * Self-hosted deployments outside Cloudflare MUST have their trusted edge proxy set `CF-Connecting-IP`.
 */
export async function buildClientRateLimitKey(
  request: Request,
  env: WorkerEnv,
  scope: string,
): Promise<string> {
  const ip = normalizeClientIp(request.headers.get('cf-connecting-ip'));
  const salt = resolveFingerprintSalt(env);
  const digest = await sha256HexAsync(`${salt}|${ip}`);
  return `${scope}:${digest.slice(0, 32)}`;
}

/**
 * Atomic single-statement upsert fixed-window counter in `rate_limits`.
 * Fails closed on unexpected DB errors (emitting redacted structured error JSON)
 * so DB contention cannot bypass rate limiting.
 */
export async function checkRateLimit(
  db: D1LikeDatabase,
  bucketKey: string,
  options: RateLimitOptions = {},
): Promise<RateLimitResult> {
  const limit = Math.max(1, Math.min(options.limit ?? DEFAULT_LIMIT, MAX_SAFE_LIMIT));
  const windowSeconds = Math.max(1, options.windowSeconds ?? DEFAULT_WINDOW_SECONDS);
  const nowSec = Math.floor((options.nowMs ?? Date.now()) / 1000);
  const windowStart = Math.floor(nowSec / windowSeconds) * windowSeconds;
  const resetAt = windowStart + windowSeconds;
  const retryAfterSeconds = Math.max(1, resetAt - nowSec);
  const normalizedKey = bucketKey.slice(0, 256);

  try {
    const row = await db
      .prepare(
        `INSERT INTO rate_limits (bucket_key, window_start, count)
         VALUES (?, ?, 1)
         ON CONFLICT(bucket_key) DO UPDATE SET
           count = CASE
             WHEN rate_limits.window_start = excluded.window_start THEN rate_limits.count + 1
             WHEN rate_limits.window_start > excluded.window_start THEN rate_limits.count + 1
             ELSE 1
           END,
           window_start = MAX(rate_limits.window_start, excluded.window_start)
         RETURNING window_start, count`,
      )
      .bind(normalizedKey, windowStart)
      .first<Record<string, unknown>>();

    const count = Number(row?.count ?? 1);
    const allowed = count <= limit;
    const remaining = Math.max(0, limit - count);

    return {
      allowed,
      limit,
      remaining,
      count,
      resetAt,
      retryAfterSeconds: allowed ? 0 : retryAfterSeconds,
    };
  } catch (err) {
    console.error(
      JSON.stringify({
        level: 'error',
        event: 'rate_limit_db_error',
        scope: normalizedKey.split(':')[0] ?? 'unknown',
        message: redactSecrets(err instanceof Error ? err.message : 'D1 rate limit error').slice(0, 200),
        timestamp: new Date().toISOString(),
      }),
    );
    return {
      allowed: false,
      limit,
      remaining: 0,
      count: limit + 1,
      resetAt,
      retryAfterSeconds,
    };
  }
}

export function buildRateLimitHeaders(result: RateLimitResult): Record<string, string> {
  const headers: Record<string, string> = {
    'X-RateLimit-Limit': String(result.limit),
    'X-RateLimit-Remaining': String(result.remaining),
    'X-RateLimit-Reset': String(result.resetAt),
  };
  if (!result.allowed && result.retryAfterSeconds > 0) {
    headers['Retry-After'] = String(result.retryAfterSeconds);
  }
  return headers;
}

export async function pruneExpiredRateLimits(
  db: D1LikeDatabase,
  cutoffWindowStart: number,
): Promise<number> {
  const res = await db
    .prepare('DELETE FROM rate_limits WHERE window_start < ?')
    .bind(Math.floor(cutoffWindowStart))
    .run();
  return Number(res.meta?.changes ?? 0);
}
