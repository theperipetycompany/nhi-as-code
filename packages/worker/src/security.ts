/**
 * Global Security Headers Middleware, CSP Nonce Generation, HTML/JSON/URL Escaping,
 * and Response Helpers.
 *
 * Enforces INV-6 (Security Headers on EVERY response, including errors) and strict XSS defense.
 */

import { bytesToBase64 } from '../../core/src/crypto.ts';
import { redactSecrets } from '../../core/src/secret-guard.ts';

export type ResponseKind = 'html' | 'api' | 'svg' | 'text';

/**
 * Generates a fresh 128-bit cryptographic nonce per request for CSP `<script nonce="...">`.
 */
export function generateCspNonce(): string {
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  return bytesToBase64(bytes);
}

/**
 * Builds strict Content-Security-Policy header value for a given response class.
 */
export function buildCspHeader(kind: ResponseKind, nonce?: string): string {
  switch (kind) {
    case 'html': {
      const scriptDirective = nonce
        ? `script-src 'nonce-${nonce}' 'strict-dynamic'`
        : `script-src 'none'`;
      return [
        "default-src 'none'",
        scriptDirective,
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data:",
        "connect-src 'self'",
        "font-src 'none'",
        "frame-ancestors 'none'",
        "base-uri 'none'",
        "form-action 'self'",
      ].join('; ');
    }
    case 'svg':
      return "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; sandbox";
    case 'api':
    case 'text':
      return "default-src 'none'; frame-ancestors 'none'; base-uri 'none'";
  }
}

export interface SecurityHeaderOptions {
  readonly kind: ResponseKind;
  readonly nonce?: string;
  readonly noStore?: boolean;
  readonly cacheControl?: string;
  readonly extraHeaders?: Readonly<Record<string, string>>;
}

const RESERVED_EXTRA_HEADERS = new Set<string>([
  'content-type',
  'set-cookie',
  'content-security-policy',
  'strict-transport-security',
  'x-content-type-options',
  'x-frame-options',
  'referrer-policy',
  'permissions-policy',
  'cache-control',
]);

/**
 * Applies mandatory baseline security headers to a Response without mutating global state.
 * Filters reserved headers (`content-type`, `set-cookie`, `cache-control`, and mandatory security
 * headers) from `extraHeaders` so callers can NEVER overwrite them (CR-61, SEC-37).
 */
export function applySecurityHeaders(
  response: Response,
  options: SecurityHeaderOptions,
): Response {
  const headers = new Headers(response.headers);

  if (options.extraHeaders) {
    for (const [k, v] of Object.entries(options.extraHeaders)) {
      if (RESERVED_EXTRA_HEADERS.has(k.trim().toLowerCase())) {
        continue;
      }
      headers.set(k, v);
    }
  }

  headers.set('Content-Security-Policy', buildCspHeader(options.kind, options.nonce));
  headers.set('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('X-Frame-Options', 'DENY');
  headers.set('Referrer-Policy', 'no-referrer');
  headers.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');

  if (options.noStore) {
    headers.set('Cache-Control', 'no-store');
  } else if (options.kind === 'html' && options.nonce) {
    // Never allow shared/edge caching of HTML responses carrying a per-request CSP nonce
    headers.set('Cache-Control', 'private, no-store');
  } else if (options.cacheControl) {
    headers.set('Cache-Control', options.cacheControl);
  } else {
    headers.set('Cache-Control', options.kind === 'api' ? 'no-store' : 'public, max-age=60');
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

export function jsonResponse(
  body: unknown,
  status = 200,
  extraHeaders?: Readonly<Record<string, string>>,
  cacheControl?: string,
): Response {
  const headers = new Headers({
    'Content-Type': 'application/json; charset=utf-8',
  });
  const base = new Response(JSON.stringify(body), { status, headers });
  return applySecurityHeaders(base, {
    kind: 'api',
    noStore: cacheControl === undefined,
    cacheControl,
    extraHeaders,
  });
}

export function errorResponse(
  status: number,
  code: string,
  message: string,
  extra?: Readonly<Record<string, unknown>>,
  extraHeaders?: Readonly<Record<string, string>>,
): Response {
  return jsonResponse(
    {
      ok: false,
      error: {
        code,
        message: redactSecrets(message),
        ...(extra ?? {}),
      },
    },
    status,
    extraHeaders,
  );
}

export function htmlResponse(
  html: string,
  options: {
    readonly status?: number;
    readonly nonce?: string;
    readonly noStore?: boolean;
    readonly cacheControl?: string;
    readonly extraHeaders?: Readonly<Record<string, string>>;
    readonly setCookies?: readonly string[];
  } = {},
): Response {
  const headers = new Headers({
    'Content-Type': 'text/html; charset=utf-8',
  });
  if (options.setCookies) {
    for (const cookie of options.setCookies) {
      headers.append('Set-Cookie', cookie);
    }
  }
  const base = new Response(html, { status: options.status ?? 200, headers });
  return applySecurityHeaders(base, {
    kind: 'html',
    nonce: options.nonce,
    noStore: options.noStore,
    cacheControl: options.cacheControl,
    extraHeaders: options.extraHeaders,
  });
}

export function svgResponse(
  svg: string,
  status = 200,
  cacheControl = 'public, max-age=120, stale-while-revalidate=300',
): Response {
  const base = new Response(svg, {
    status,
    headers: { 'Content-Type': 'image/svg+xml; charset=utf-8' },
  });
  return applySecurityHeaders(base, {
    kind: 'svg',
    cacheControl,
  });
}

export function textResponse(
  text: string,
  status = 200,
  contentType = 'text/plain; charset=utf-8',
  cacheControl = 'public, max-age=3600',
): Response {
  const base = new Response(text, {
    status,
    headers: { 'Content-Type': contentType },
  });
  return applySecurityHeaders(base, {
    kind: 'text',
    cacheControl,
  });
}

/**
 * Strict HTML entity escaper for text nodes and quoted attribute values.
 */
export function escapeHtml(value: unknown): string {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Escapes JSON for safe embedding inside `<script type="application/json">` or inline JS.
 * Neutralizes `</script>`, `<!--`, `<`, `>`, `&`, U+2028, U+2029.
 */
export function safeJsonForScript(value: unknown): string {
  return JSON.stringify(value)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

/**
 * Validates href/src URLs rendered into HTML to prevent `javascript:`, `data:`, `vbscript:`,
 * and HTML attribute breakout injection.
 * Allows safe relative paths starting with `/` (not `//`) and `https://` URLs.
 */
export function safeUrl(raw: string | undefined, fallback = '#'): string {
  if (!raw || typeof raw !== 'string') return fallback;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 2048) return fallback;
  if (/[\u0000-\u0020\u007F"'<>\\]/.test(trimmed)) return fallback;
  if (trimmed.startsWith('/') && !trimmed.startsWith('//')) {
    return trimmed;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'https:' && parsed.username === '' && parsed.password === '') {
      const normalized = parsed.toString();
      if (/[\u0000-\u0020\u007F"'<>]/.test(normalized)) return fallback;
      return normalized;
    }
    return fallback;
  } catch {
    return fallback;
  }
}

/**
 * Returns true if the request originated over HTTPS (direct URL scheme or Cloudflare `CF-Visitor`).
 * Deliberately ignores spoofable `X-Forwarded-Proto`.
 */
export function isHttpsRequest(request: Request): boolean {
  try {
    const url = new URL(request.url);
    if (url.protocol === 'https:') return true;
  } catch {
    // ignore
  }
  const cfVisitor = request.headers.get('cf-visitor');
  if (cfVisitor && cfVisitor.length <= 256) {
    try {
      const parsed = JSON.parse(cfVisitor) as { scheme?: unknown };
      if (parsed && parsed.scheme === 'https') return true;
    } catch {
      // ignore malformed cf-visitor
    }
  }
  return false;
}
