/**
 * Strict Outbound SSRF Guard (INV-6, CR-57, CR-81, L-17).
 *
 * Delegates URL validation to the shared `@nhi-as-code/core` `validateOutboundUrl` primitive
 * (HTTPS-only, FQDN requirement, trailing-dot normalization, private/metadata/tunneling IPv4/IPv6
 * blocklists, userinfo/port/backslash rejection, exact `allowedHosts`) and adds bounded response parsing.
 */

import {
  assertNoPrototypePollution,
  readBoundedStream,
  SsrfBlockedError,
  validateOutboundUrl,
} from '../../core/src/security-utils.ts';

export { SsrfBlockedError };

/**
 * Validates that a URL is safe for server-side outbound HTTP requests.
 * Throws `SsrfBlockedError` on any forbidden scheme, IP range, single-label host, credential, port, or hostname.
 */
export function assertSafeOutboundUrl(
  rawUrl: string,
  options?: { readonly allowedHosts?: readonly string[] },
): URL {
  return validateOutboundUrl(rawUrl, {
    allowInsecureLocalhost: false,
    allowedHosts: options?.allowedHosts,
  });
}

/**
 * SSRF-guarded outbound fetch enforcing HTTPS-only, IP/FQDN blocklists, `redirect: 'error'`,
 * and a bounded timeout (default 10s).
 */
export async function safeFetch(
  rawUrl: string,
  init: RequestInit = {},
  options?: { readonly timeoutMs?: number; readonly allowedHosts?: readonly string[] },
): Promise<Response> {
  const validated = assertSafeOutboundUrl(rawUrl, { allowedHosts: options?.allowedHosts });
  const timeoutMs = Math.max(500, Math.min(options?.timeoutMs ?? 10_000, 30_000));
  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  const signal = init.signal
    ? AbortSignal.any([init.signal, timeoutSignal])
    : timeoutSignal;

  return fetch(validated.toString(), {
    ...init,
    redirect: 'error',
    signal,
  });
}

/**
 * Reads an outbound fetch Response body with a hard streaming byte cap, parses JSON safely,
 * and validates against prototype-polluting keys (`__proto__`, `constructor`, `prototype`).
 */
export async function readBoundedResponseJson<T = unknown>(
  response: Response,
  maxBytes = 524_288,
): Promise<T> {
  if (!response.body) {
    throw new Error('Empty outbound response body');
  }
  const merged = await readBoundedStream(response.body, maxBytes);
  const text = new TextDecoder().decode(merged);
  const parsed: unknown = JSON.parse(text, (key, value) => {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      throw new Error(`Forbidden JSON key "${key}" in outbound response`);
    }
    return value;
  });
  assertNoPrototypePollution(parsed);
  return parsed as T;
}
