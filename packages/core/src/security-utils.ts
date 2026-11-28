/**
 * Shared Zero-Dependency Security Primitives for all NHI-as-Code packages
 * (`cli`, `worker`, `mcp`, `action`).
 *
 * Consolidates (CR-81, CR-50, CR-57, L-04):
 * - `validateOutboundUrl`: Strict SSRF URL validator with trailing-dot stripping,
 *   FQDN enforcement, IPv4/IPv6 private/metadata/tunnel blocking, and optional localhost/host allowlists.
 * - `assertNoPrototypePollution`: Bounded-depth, max-node, cycle-safe prototype pollution guard.
 * - `sanitizeMarkdownInline`: Shared Markdown/HTML/link injection sanitizer.
 * - `readBoundedStream`: Streaming byte-capped ReadableStream reader.
 * - `buildSarifReport`: SARIF 2.1.0 generator with static generic rule catalog,
 *   percent-encoded URIs, line-independent fingerprints, and zero-secret enforcement.
 */

import { sha256Hex } from './crypto.ts';
import { assertZeroRawSecrets, redactObjectSecrets, redactSecrets } from './secret-guard.ts';
import type { BlastRadiusReport, Severity, WorkflowFinding } from './types.ts';

// ---------------------------------------------------------------------------
// 1. Strict Outbound URL / SSRF Validator
// ---------------------------------------------------------------------------

export class SsrfBlockedError extends Error {
  readonly statusCode: number;
  readonly code: string;

  constructor(reason: string) {
    super(`Outbound URL blocked by SSRF policy: ${reason}`);
    this.name = 'SsrfBlockedError';
    this.statusCode = 400;
    this.code = 'SSRF_URL_BLOCKED';
  }
}

export interface OutboundUrlOptions {
  /** Allow `http://localhost`, `http://127.0.0.1`, or `http://[::1]` (for local CLI/dev testing). */
  readonly allowInsecureLocalhost?: boolean;
  /** Optional host allowlist: exact hostnames or explicit `*.domain.tld` suffix patterns. */
  readonly allowedHosts?: readonly string[];
  /** Optional allowed ports (defaults to standard `''` and `'443'` for HTTPS). */
  readonly allowedPorts?: readonly string[];
}

const BLOCKED_HOSTNAMES = new Set<string>([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data',
]);

const BLOCKED_SUFFIXES: readonly string[] = [
  '.localhost',
  '.local',
  '.internal',
  '.localdomain',
  '.home.arpa',
  '.lan',
];

function isBlockedIpv4Int(ip: number): boolean {
  const a = (ip >>> 24) & 0xff;
  const b = (ip >>> 16) & 0xff;
  const c = (ip >>> 8) & 0xff;

  if (a === 0) return true; // 0.0.0.0/8 unspecified
  if (a === 10) return true; // 10.0.0.0/8 RFC 1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC 1918
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 IETF protocol assignments
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true; // 192.88.99.0/24 6to4 relay anycast (SEC-20)
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC 1918
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // Multicast & reserved (>= 224.0.0.0)
  return false;
}

function tryParseNumericIpv4(host: string): { readonly isNumericLike: boolean; readonly ip: number | null } {
  const parts = host.split('.');
  if (parts.length < 1 || parts.length > 4) {
    return { isNumericLike: false, ip: null };
  }

  const parsedParts: number[] = [];
  for (const part of parts) {
    if (part.length === 0) return { isNumericLike: false, ip: null };
    let val: number;
    if (/^0x[0-9a-f]+$/i.test(part)) {
      val = Number.parseInt(part.slice(2), 16);
    } else if (/^0[0-7]+$/.test(part)) {
      val = Number.parseInt(part, 8);
    } else if (/^[0-9]+$/.test(part)) {
      val = Number.parseInt(part, 10);
    } else {
      return { isNumericLike: false, ip: null };
    }
    if (!Number.isFinite(val) || val < 0) {
      return { isNumericLike: true, ip: null };
    }
    parsedParts.push(val);
  }

  if (parts.length === 1) {
    const n = parsedParts[0]!;
    if (n > 0xffffffff) return { isNumericLike: true, ip: null };
    return { isNumericLike: true, ip: n >>> 0 };
  }

  let ip = 0;
  for (let i = 0; i < parsedParts.length - 1; i++) {
    const octet = parsedParts[i]!;
    if (octet > 255) return { isNumericLike: true, ip: null };
    ip = (ip << 8) | octet;
  }
  const last = parsedParts[parsedParts.length - 1]!;
  const remainingOctets = 5 - parsedParts.length;
  const maxLast = remainingOctets === 1 ? 0xff : remainingOctets === 2 ? 0xffff : 0xffffff;
  if (last > maxLast) return { isNumericLike: true, ip: null };

  ip = ((ip << (remainingOctets * 8)) | last) >>> 0;
  return { isNumericLike: true, ip };
}

function expandIpv6Groups(rawHost: string): number[] | null {
  let host = rawHost.toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.slice(1, -1);
  }
  if (host.includes('%') || !host.includes(':')) {
    return null;
  }

  const lastColon = host.lastIndexOf(':');
  const tail = host.slice(lastColon + 1);
  if (tail.includes('.')) {
    const ipv4 = tryParseNumericIpv4(tail);
    if (!ipv4.isNumericLike || ipv4.ip === null) {
      return null;
    }
    const hi = (ipv4.ip >>> 16) & 0xffff;
    const lo = ipv4.ip & 0xffff;
    host = `${host.slice(0, lastColon + 1)}${hi.toString(16)}:${lo.toString(16)}`;
  }

  const halves = host.split('::');
  if (halves.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (side === '') return [];
    const tokens = side.split(':');
    const nums: number[] = [];
    for (const token of tokens) {
      if (!/^[0-9a-f]{1,4}$/.test(token)) return null;
      nums.push(Number.parseInt(token, 16));
    }
    return nums;
  };

  const left = parseSide(halves[0] ?? '');
  const right = halves.length === 2 ? parseSide(halves[1] ?? '') : [];
  if (!left || !right) return null;

  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }

  const missing = 8 - (left.length + right.length);
  if (missing < 0) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function isBlockedIpv6(rawHost: string): boolean {
  if (rawHost.includes('%')) return true;
  const groups = expandIpv6Groups(rawHost);
  if (!groups || groups.length !== 8) {
    return true;
  }

  const [g0, g1, g2] = groups as [
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
  ];

  // Allowlist strictly Global Unicast 2000::/3 (blocks ::, ::1, ::ffff:0:0/96, ISATAP ::5efe:...,
  // 0000::/8, NAT64 64:ff9b::/96, 100::/64, 4000::/2, fc00::/7, fe00::/9, fe80::/10, fec0::/10, ff00::/8 — SEC-20)
  if ((g0 & 0xe000) !== 0x2000) {
    return true;
  }

  // Block special-purpose sub-ranges within 2000::/3 (SEC-20):
  // Teredo tunneling (2001:0000::/32)
  if (g0 === 0x2001 && g1 === 0x0000) return true;
  // Benchmarking (2001:2::/48)
  if (g0 === 0x2001 && g1 === 0x0002 && g2 === 0x0000) return true;
  // ORCHID (2001:10::/28) & ORCHIDv2 (2001:20::/28)
  if (g0 === 0x2001 && ((g1 & 0xfff0) === 0x0010 || (g1 & 0xfff0) === 0x0020)) return true;
  // Documentation (2001:db8::/32)
  if (g0 === 0x2001 && g1 === 0x0db8) return true;
  // 6to4 tunneling (2002::/16)
  if (g0 === 0x2002) return true;
  // Documentation (3fff::/20, RFC 9637)
  if (g0 === 0x3fff && (g1 & 0xf000) === 0x0000) return true;

  return false;
}

function isExactLoopbackHost(normalizedHost: string, rawHostLower: string): boolean {
  return (
    (normalizedHost === 'localhost' && rawHostLower === 'localhost') ||
    (normalizedHost === '127.0.0.1' && rawHostLower === '127.0.0.1') ||
    ((normalizedHost === '[::1]' || normalizedHost === '::1') &&
      (rawHostLower === '[::1]' || rawHostLower === '::1'))
  );
}

/**
 * Validates an outbound URL against SSRF, scheme downgrade, trailing-dot DNS bypass,
 * single-label internal hostname, userinfo, non-canonical IP, and IPv6 tunneling attacks.
 */
export function validateOutboundUrl(
  rawUrl: string,
  options?: OutboundUrlOptions,
): URL {
  if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0) {
    throw new SsrfBlockedError('URL must be a non-empty string');
  }
  const trimmed = rawUrl.trim();
  if (trimmed.length > 2048 || /[\u0000-\u001F\u007F]/.test(trimmed)) {
    throw new SsrfBlockedError('URL contains control characters or exceeds max length');
  }
  if (trimmed.includes('\\')) {
    throw new SsrfBlockedError('URL must not contain backslashes');
  }

  const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/([^/?#\\]+)/.exec(trimmed);
  if (!schemeMatch) {
    throw new SsrfBlockedError('URL must use explicit https:// origin syntax');
  }
  const rawScheme = (schemeMatch[1] ?? '').toLowerCase();
  const rawAuthority = schemeMatch[2] ?? '';

  if (rawAuthority.includes('@')) {
    throw new SsrfBlockedError('URL credentials (userinfo) are forbidden');
  }

  // Strip optional port (including empty trailing `:` such as `example.com:`)
  const rawHostNoPort = rawAuthority.startsWith('[')
    ? rawAuthority.replace(/\]:\d*$/, ']')
    : rawAuthority.replace(/:\d*$/, '');

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new SsrfBlockedError('Malformed URL');
  }

  if (parsed.username !== '' || parsed.password !== '') {
    throw new SsrfBlockedError('URL credentials (userinfo) are forbidden');
  }

  // Strip ALL trailing DNS dots (defeats `metadata.google.internal.` / `foo.local.` bypasses)
  const normalizedHost = parsed.hostname.toLowerCase().replace(/\.+$/, '');
  const rawHostLower = rawHostNoPort.toLowerCase().replace(/\.+$/, '');

  if (normalizedHost.length === 0 || normalizedHost.includes('..') || rawHostLower.includes('..')) {
    throw new SsrfBlockedError('Invalid hostname');
  }

  const allowLoopback =
    options?.allowInsecureLocalhost === true && isExactLoopbackHost(normalizedHost, rawHostLower);

  if (rawScheme === 'http' || parsed.protocol === 'http:') {
    if (!allowLoopback) {
      throw new SsrfBlockedError('scheme "http:" is forbidden (https: required)');
    }
  } else if (rawScheme !== 'https' || parsed.protocol !== 'https:') {
    throw new SsrfBlockedError(`scheme "${rawScheme}:" is forbidden (https: required)`);
  }

  if (!allowLoopback) {
    const allowedPorts = options?.allowedPorts ?? ['', '443'];
    if (!allowedPorts.includes(parsed.port)) {
      throw new SsrfBlockedError(`non-standard port "${parsed.port}" is forbidden`);
    }

    if (BLOCKED_HOSTNAMES.has(normalizedHost) || BLOCKED_HOSTNAMES.has(rawHostLower)) {
      throw new SsrfBlockedError(`hostname "${normalizedHost}" is blocked`);
    }
    for (const suffix of BLOCKED_SUFFIXES) {
      if (normalizedHost.endsWith(suffix) || rawHostLower.endsWith(suffix)) {
        throw new SsrfBlockedError(`internal domain suffix "${suffix}" is blocked`);
      }
    }

    const isIpv6 =
      normalizedHost.includes(':') || rawHostLower.includes(':') || rawHostLower.startsWith('[');
    if (isIpv6) {
      if (isBlockedIpv6(normalizedHost) || isBlockedIpv6(rawHostLower)) {
        throw new SsrfBlockedError(`IPv6 address "${normalizedHost}" is in a blocked range`);
      }
    }

    const rawIpv4 = tryParseNumericIpv4(rawHostLower);
    if (rawIpv4.isNumericLike) {
      const isStandardQuad = /^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(rawHostLower);
      if (!isStandardQuad) {
        throw new SsrfBlockedError(`non-canonical IPv4 encoding "${rawHostLower}" is blocked`);
      }
      if (rawIpv4.ip === null || isBlockedIpv4Int(rawIpv4.ip)) {
        throw new SsrfBlockedError(`IPv4 address "${rawHostLower}" is in a blocked range`);
      }
    }

    const parsedIpv4 = tryParseNumericIpv4(normalizedHost);
    if (parsedIpv4.isNumericLike) {
      if (parsedIpv4.ip === null || isBlockedIpv4Int(parsedIpv4.ip)) {
        throw new SsrfBlockedError(`IPv4 address "${normalizedHost}" is in a blocked range`);
      }
    }

    // Require FQDN (at least one dot) for non-IP hostnames to block single-label internal names (`kubernetes`, `redis`)
    if (!isIpv6 && !rawIpv4.isNumericLike && !parsedIpv4.isNumericLike && !normalizedHost.includes('.')) {
      throw new SsrfBlockedError(`single-label hostname "${normalizedHost}" is forbidden (FQDN required)`);
    }
  }

  if (options?.allowedHosts && options.allowedHosts.length > 0) {
    const allowed = options.allowedHosts.some((rawPattern) => {
      const pattern = rawPattern.trim().toLowerCase().replace(/\.+$/, '');
      if (pattern.startsWith('*.')) {
        const suffix = pattern.slice(1); // ".example.com"
        return normalizedHost.endsWith(suffix) && normalizedHost.length > suffix.length;
      }
      return normalizedHost === pattern;
    });
    if (!allowed) {
      throw new SsrfBlockedError(`host "${normalizedHost}" is not in allowedHosts`);
    }
  }

  // Ensure trailing dots are never left on the returned URL hostname (SEC-20)
  if (parsed.hostname !== normalizedHost && !normalizedHost.includes(':')) {
    parsed.hostname = normalizedHost;
  }

  return parsed;
}

// ---------------------------------------------------------------------------
// 2. Bounded, Cycle-Safe Prototype-Pollution Guard
// ---------------------------------------------------------------------------

export class PrototypePollutionError extends Error {
  readonly statusCode: number;
  readonly code: string;
  readonly path: string;

  constructor(message: string, path: string) {
    super(message);
    this.name = 'PrototypePollutionError';
    this.statusCode = 400;
    this.code = 'PROTOTYPE_POLLUTION_REJECTED';
    this.path = path;
  }
}

export interface ProtoGuardOptions {
  readonly maxDepth?: number;
  readonly maxNodes?: number;
}

const FORBIDDEN_PROTO_KEYS = new Set<string>(['__proto__', 'constructor', 'prototype']);

/**
 * Recursively asserts that an object graph contains no `__proto__`, `constructor`,
 * or `prototype` own keys, with bounded depth, node count, and `WeakSet` cycle protection.
 */
export function assertNoPrototypePollution(
  value: unknown,
  options?: ProtoGuardOptions,
): void {
  const maxDepth = options?.maxDepth ?? 32;
  const maxNodes = options?.maxNodes ?? 50_000;
  const visited = new WeakSet<object>();
  let nodes = 0;

  function walk(val: unknown, path: string, depth: number): void {
    nodes += 1;
    if (nodes > maxNodes) {
      throw new PrototypePollutionError(`Payload exceeded max object node limit (${maxNodes})`, path);
    }
    if (depth > maxDepth) {
      throw new PrototypePollutionError(`Payload exceeded max nesting depth (${maxDepth})`, path);
    }
    if (val === null || typeof val !== 'object') {
      return;
    }
    if (visited.has(val)) {
      return;
    }
    visited.add(val);

    if (Array.isArray(val)) {
      for (let i = 0; i < val.length; i++) {
        walk(val[i], `${path}[${i}]`, depth + 1);
      }
      return;
    }

    const record = val as Record<string, unknown>;
    for (const key of Object.keys(record)) {
      if (FORBIDDEN_PROTO_KEYS.has(key)) {
        throw new PrototypePollutionError(`Forbidden key "${key}" rejected at ${path}`, path);
      }
      walk(record[key], `${path}.${key}`, depth + 1);
    }
  }

  walk(value, '$', 0);
}

// ---------------------------------------------------------------------------
// 3. Shared Markdown Inline Sanitizer (L-04)
// ---------------------------------------------------------------------------

/**
 * Sanitizes untrusted inline text for Markdown headings and table cells:
 * - Strips ASCII control chars (including newlines)
 * - Strips HTML angle brackets (`<`, `>`) and backticks (`` ` ``)
 * - Escapes table pipes (`|`)
 * - Escapes square brackets (`[`, `]`) to neutralize `[link](url)` and `![img](url)` injection
 */
export function sanitizeMarkdownInline(text: string): string {
  return String(text)
    .replace(/[\u0000-\u001F\u007F]/g, ' ')
    .replace(/[`<>]/g, '')
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/\[/g, '\\[')
    .replace(/\]/g, '\\]')
    .trim();
}

// ---------------------------------------------------------------------------
// 4. Bounded Streaming Body Reader (CR-81)
// ---------------------------------------------------------------------------

const MAX_STREAM_CHUNKS = 16_384;

export async function readBoundedStream(
  stream: ReadableStream<Uint8Array>,
  maxBytes = 524_288,
): Promise<Uint8Array<ArrayBuffer>> {
  if (!Number.isInteger(maxBytes) || maxBytes < 0) {
    throw new RangeError('maxBytes must be a non-negative integer');
  }
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let chunkCount = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      chunkCount += 1;
      if (chunkCount > MAX_STREAM_CHUNKS) {
        await reader.cancel('Stream exceeded chunk cap').catch(() => undefined);
        throw new RangeError(`Stream exceeded maximum allowed chunk count of ${MAX_STREAM_CHUNKS}`);
      }
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel('Stream exceeded byte cap').catch(() => undefined);
        throw new RangeError(`Stream exceeded maximum allowed size of ${maxBytes} bytes`);
      }
      // Copy into a freshly allocated buffer so oversized pooled backing buffers are never pinned (SEC-34)
      const copy = new Uint8Array(new ArrayBuffer(value.byteLength));
      copy.set(value);
      chunks.push(copy);
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // ignore
    }
  }

  const merged = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return merged;
}

// ---------------------------------------------------------------------------
// 5. Consolidated SARIF 2.1.0 Generator (CR-50, CR-81)
// ---------------------------------------------------------------------------

export const SARIF_SCHEMA_URL =
  'https://json.schemastore.org/sarif-2.1.0.json';

interface StaticSarifRuleMeta {
  readonly id: string;
  readonly name: string;
  readonly shortDescription: string;
  readonly fullDescription: string;
  readonly helpText: string;
  readonly defaultLevel: 'error' | 'warning' | 'note';
  readonly securitySeverity: string;
  readonly tags: readonly string[];
}

/**
 * Static generic SARIF rule catalog so `tool.driver.rules[]` metadata is NEVER
 * polluted by the first finding's resource label or severity (CR-50).
 */
export const SARIF_RULE_CATALOG: Readonly<Record<string, StaticSarifRuleMeta>> = {
  'NHI-WF-001': {
    id: 'NHI-WF-001',
    name: 'StaticAwsCredentialsInWorkflow',
    shortDescription: 'Static AWS IAM credentials used in CI workflow',
    fullDescription:
      'CI workflow references static long-lived AWS IAM access keys instead of short-lived OIDC role assumption.',
    helpText:
      'Remove static AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY secrets and migrate to SHA-pinned aws-actions/configure-aws-credentials with role-to-assume OIDC federation.',
    defaultLevel: 'error',
    securitySeverity: '9.0',
    tags: ['security', 'nhi', 'aws_iam', 'oidc'],
  },
  'NHI-WF-002A': {
    id: 'NHI-WF-002A',
    name: 'OverlyPermissiveWriteAll',
    shortDescription: 'GitHub Actions workflow grants permissions: write-all',
    fullDescription:
      'Granting write-all gives every workflow step and third-party Action write access to repository contents, packages, deployments, and OIDC tokens.',
    helpText: 'Replace permissions: write-all with explicit least-privilege scopes (e.g., contents: read).',
    defaultLevel: 'error',
    securitySeverity: '9.0',
    tags: ['security', 'nhi', 'github', 'least-privilege'],
  },
  'NHI-WF-002B': {
    id: 'NHI-WF-002B',
    name: 'MissingTopLevelPermissions',
    shortDescription: 'Missing explicit top-level permissions block in workflow',
    fullDescription:
      'Without an explicit top-level permissions block, GITHUB_TOKEN inherits repository or org defaults which may grant unnecessary write privileges.',
    helpText: 'Declare explicit top-level permissions: { contents: read } and elevate only on jobs that require write scopes.',
    defaultLevel: 'warning',
    securitySeverity: '5.5',
    tags: ['security', 'nhi', 'github', 'least-privilege'],
  },
  'NHI-WF-003': {
    id: 'NHI-WF-003',
    name: 'StaticLongLivedTokenInWorkflow',
    shortDescription: 'Static human PAT or long-lived release token used in CI workflow',
    fullDescription:
      'Workflow references a static personal access token or long-lived registry secret that carries broad permissions and outlives employee offboarding.',
    helpText:
      'Replace static GitHub PATs with short-lived repository-scoped tokens from actions/create-github-app-token or OIDC Trusted Publishing.',
    defaultLevel: 'error',
    securitySeverity: '8.0',
    tags: ['security', 'nhi', 'github', 'static-secret'],
  },
  'NHI-WF-004': {
    id: 'NHI-WF-004',
    name: 'UnpinnedGitHubAction',
    shortDescription: 'Unpinned third-party GitHub Action (mutable tag/branch)',
    fullDescription:
      'Action is referenced by mutable tag or branch instead of a full 40-character commit SHA, exposing runners to upstream tag-hijacking attacks (e.g., tj-actions/changed-files CVE-2025-30066).',
    helpText: 'Pin third-party GitHub Actions to immutable 40-character commit SHAs with a version comment.',
    defaultLevel: 'error',
    securitySeverity: '8.0',
    tags: ['security', 'nhi', 'supply-chain', 'ci_workflow'],
  },
  'NHI-WF-005': {
    id: 'NHI-WF-005',
    name: 'DangerousPullRequestTarget',
    shortDescription: 'Dangerous pull_request_target workflow accesses secrets or untrusted PR head',
    fullDescription:
      'Executing untrusted PR code or accessing secrets inside a pull_request_target workflow can expose repository secrets and write tokens to forked PR authors.',
    helpText: 'Switch to pull_request trigger or strictly isolate untrusted builds from secret-bearing jobs.',
    defaultLevel: 'error',
    securitySeverity: '9.5',
    tags: ['security', 'nhi', 'supply-chain', 'ci_workflow'],
  },
  'NHI-WF-006': {
    id: 'NHI-WF-006',
    name: 'UnprotectedStaticSaasSecret',
    shortDescription: 'Static cloud/SaaS/AI secret used without GitHub Environment protection',
    fullDescription:
      'Job exposes static cloud, payment, or AI API credentials without a protected GitHub Environment gate.',
    helpText: 'Scope sensitive static credentials to a dedicated GitHub Environment with required reviewers and branch protection rules.',
    defaultLevel: 'error',
    securitySeverity: '7.8',
    tags: ['security', 'nhi', 'static-secret'],
  },
  'NHI-WF-007': {
    id: 'NHI-WF-007',
    name: 'HardcodedRawCredential',
    shortDescription: 'Hardcoded raw credential literal detected in source',
    fullDescription: 'File contains a hardcoded raw API token, access key, or private key material.',
    helpText: 'Revoke and rotate the exposed credential immediately, remove it from Git, and migrate to OIDC or short-lived tokens.',
    defaultLevel: 'error',
    securitySeverity: '9.8',
    tags: ['security', 'nhi', 'secret-leak'],
  },
  'NHI-WF-008': {
    id: 'NHI-WF-008',
    name: 'WorkflowScriptInjection',
    shortDescription: 'Untrusted GitHub event expression interpolated in shell run block',
    fullDescription:
      'Interpolating attacker-controlled ${{ github.event.* }} values directly in a run block enables command injection and secret exfiltration.',
    helpText: 'Pass untrusted event values through step env: variables and quote them as "$VAR" inside shell commands.',
    defaultLevel: 'error',
    securitySeverity: '8.2',
    tags: ['security', 'nhi', 'injection', 'ci_workflow'],
  },
  'NHI-TF-001': {
    id: 'NHI-TF-001',
    name: 'WildcardOidcTrustPolicy',
    shortDescription: 'Wildcard or StringLike GitHub OIDC subject condition in IAM trust policy',
    fullDescription:
      'AWS IAM OIDC trust policy allows wildcard matching on token.actions.githubusercontent.com:sub, enabling cross-repo or cross-branch confused-deputy role assumption.',
    helpText: 'Enforce StringEquals on an exact sub claim (repo:<org>/<repo>:ref:refs/heads/<branch> or environment:<env>).',
    defaultLevel: 'error',
    securitySeverity: '9.2',
    tags: ['security', 'nhi', 'aws_iam', 'oidc'],
  },
  'NHI-TF-002': {
    id: 'NHI-TF-002',
    name: 'MissingOidcAudienceCondition',
    shortDescription: 'GitHub OIDC IAM trust policy missing sts.amazonaws.com audience condition',
    fullDescription: 'OIDC trust policy for GitHub Actions does not verify token.actions.githubusercontent.com:aud equals sts.amazonaws.com.',
    helpText: 'Add a StringEquals condition asserting token.actions.githubusercontent.com:aud equals sts.amazonaws.com.',
    defaultLevel: 'error',
    securitySeverity: '8.0',
    tags: ['security', 'nhi', 'aws_iam', 'oidc'],
  },
  'NHI-TF-003': {
    id: 'NHI-TF-003',
    name: 'StaticIamKeyInTerraform',
    shortDescription: 'Static IAM access key or hardcoded credential in Terraform',
    fullDescription: 'Terraform provisions a long-lived static aws_iam_access_key or embeds raw credentials in IaC.',
    helpText: 'Replace aws_iam_access_key with an OIDC-federated aws_iam_role and revoke any exposed credentials.',
    defaultLevel: 'error',
    securitySeverity: '8.8',
    tags: ['security', 'nhi', 'aws_iam', 'static-secret'],
  },
  'NHI-DF-001': {
    id: 'NHI-DF-001',
    name: 'StaticCredentialInDockerfile',
    shortDescription: 'Static secret ENV/ARG or raw credential in Dockerfile',
    fullDescription: 'Dockerfile declares sensitive credential variables in ENV/ARG or embeds raw secrets, baking credentials into image layers.',
    helpText: 'Use BuildKit secret mounts (RUN --mount=type=secret,...) or runtime workload identity instead of ENV/ARG.',
    defaultLevel: 'error',
    securitySeverity: '9.0',
    tags: ['security', 'nhi', 'container', 'static-secret'],
  },
  'NHI-POL-001': {
    id: 'NHI-POL-001',
    name: 'StaticLongLivedIdentity',
    shortDescription: 'Active static long-lived Non-Human Identity credential',
    fullDescription: 'Non-Human Identity relies on a long-lived static secret rather than short-lived OIDC or app installation tokens.',
    helpText: 'Migrate to OIDC or short-lived tokens, or enforce <=90-day rotation and least-privilege scoping.',
    defaultLevel: 'error',
    securitySeverity: '8.5',
    tags: ['security', 'nhi', 'static-secret'],
  },
  'NHI-POL-002': {
    id: 'NHI-POL-002',
    name: 'OrphanedNonHumanIdentity',
    shortDescription: 'Active Non-Human Identity owned by offboarded or inactive user',
    fullDescription: 'An active machine credential remains assigned to an offboarded or inactive owner.',
    helpText: 'Generate an offboarding revocation playbook, verify workload dependencies, and reassign or revoke the credential.',
    defaultLevel: 'error',
    securitySeverity: '9.0',
    tags: ['security', 'nhi', 'offboarding'],
  },
  'NHI-POL-003': {
    id: 'NHI-POL-003',
    name: 'ExcessiveNhiPrivilege',
    shortDescription: 'Non-Human Identity holds admin or wildcard privileges',
    fullDescription: 'Machine identity has broad admin or wildcard permissions, amplifying blast radius if compromised.',
    helpText: 'Scope permissions to least privilege and split read/deploy roles per environment.',
    defaultLevel: 'error',
    securitySeverity: '8.8',
    tags: ['security', 'nhi', 'least-privilege'],
  },
  'NHI-POL-004': {
    id: 'NHI-POL-004',
    name: 'StaleNhiCredential',
    shortDescription: 'Static credential exceeds maximum rotation age policy',
    fullDescription: 'Static credential has not been rotated within the organization policy window.',
    helpText: 'Rotate the credential immediately or migrate to ephemeral OIDC credentials.',
    defaultLevel: 'warning',
    securitySeverity: '6.8',
    tags: ['security', 'nhi', 'rotation'],
  },
  'NHI-POL-005': {
    id: 'NHI-POL-005',
    name: 'DormantNhiIdentity',
    shortDescription: 'Dormant Non-Human Identity exceeds unused policy threshold',
    fullDescription: 'Non-Human Identity has no recorded usage beyond the configured dormancy window.',
    helpText: 'Confirm no disaster-recovery dependency exists, then disable and revoke the dormant identity.',
    defaultLevel: 'warning',
    securitySeverity: '6.2',
    tags: ['security', 'nhi', 'hygiene'],
  },
  'NHI-POL-006': {
    id: 'NHI-POL-006',
    name: 'NonExpiringStaticKey',
    shortDescription: 'Static key has no configured expiration date',
    fullDescription: 'Static credential without an expiration timestamp remains valid indefinitely if leaked.',
    helpText: 'Set an explicit expiration date (<=90 days) or migrate to ephemeral credentials.',
    defaultLevel: 'warning',
    securitySeverity: '5.5',
    tags: ['security', 'nhi', 'hygiene'],
  },
  'NHI-POL-007': {
    id: 'NHI-POL-007',
    name: 'MissingRotationProof',
    shortDescription: 'Static credential missing cryptographic rotation proof hash',
    fullDescription: 'Organization policy requires verifiable rotation proof hashes for static credentials.',
    helpText: 'Record a SHA-256 rotation attestation hash in your NHI inventory metadata during credential rotation.',
    defaultLevel: 'warning',
    securitySeverity: '4.5',
    tags: ['security', 'nhi', 'compliance'],
  },
  'NHI-POL-008': {
    id: 'NHI-POL-008',
    name: 'AdminStaticKeyBudgetExceeded',
    shortDescription: 'Organization exceeded maximum allowed admin/wildcard static keys',
    fullDescription: 'Number of active admin/wildcard static keys exceeds the configured organization threshold.',
    helpText: 'Eliminate static admin keys via OIDC roles and scoped GitHub App installations.',
    defaultLevel: 'error',
    securitySeverity: '9.0',
    tags: ['security', 'nhi', 'least-privilege'],
  },
  'NHI-POL-GHOSTACTION': {
    id: 'NHI-POL-GHOSTACTION',
    name: 'CiSecretExfiltrationBlastRadius',
    shortDescription: 'Compound CI supply-chain exfiltration blast radius (unpinned Actions + static secrets)',
    fullDescription:
      'Repository combines unpinned third-party GitHub Actions (tj-actions/changed-files CVE-2025-30066 vector) with long-lived static secrets (GhostAction compromised-PAT exfiltration target).',
    helpText:
      'Pin all GitHub Actions to 40-char commit SHAs and migrate static cloud/GitHub keys to OIDC or GitHub App tokens.',
    defaultLevel: 'error',
    securitySeverity: '9.8',
    tags: ['security', 'nhi', 'supply-chain', 'ghostaction'],
  },
};

function severityToSarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

function severityToSecurityScore(severity: Severity): string {
  switch (severity) {
    case 'critical':
      return '9.5';
    case 'high':
      return '8.0';
    case 'medium':
      return '5.5';
    case 'low':
      return '3.0';
    case 'info':
      return '1.0';
  }
}

const MAX_SARIF_LINE = 1_000_000;

function clampSarifLine(line: number): number {
  if (!Number.isFinite(line) || line < 1) return 1;
  return Math.min(MAX_SARIF_LINE, Math.floor(line));
}

export function encodeSarifArtifactUri(rawPath: string): string {
  const normalized = String(rawPath ?? '').replace(/\\/g, '/').replace(/^\/+/, '');
  const encoded = normalized
    .split('/')
    .filter((seg) => seg.length > 0 && seg !== '.' && seg !== '..')
    .map((seg) => encodeURIComponent(seg))
    .join('/');
  return encoded.length > 0 ? encoded : 'unknown';
}

export interface BuildSarifOptions {
  readonly workflowFindings?: readonly WorkflowFinding[];
  readonly toolVersion?: string;
}

/**
 * Generates a SARIF 2.1.0 compliant JSON object using a static generic rule catalog,
 * percent-encoded artifact URIs, line-independent fingerprints, and zero-secret validation.
 */
export function buildSarifReport(
  report: BlastRadiusReport,
  options?: BuildSarifOptions,
): Record<string, unknown> {
  const usedRuleIds = new Set<string>();
  const results: Array<Record<string, unknown>> = [];

  if (options?.workflowFindings) {
    for (const f of options.workflowFindings) {
      usedRuleIds.add(f.ruleId);
      const uri = encodeSarifArtifactUri(f.filePath);
      const stableKey = `${f.ruleId}:${uri}:${f.actionRef ?? f.secretRefName ?? f.title}`;
      results.push({
        ruleId: f.ruleId,
        level: severityToSarifLevel(f.severity),
        message: {
          text: redactSecrets(`${f.title} — ${f.remediationHint}`),
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri },
              region: { startLine: clampSarifLine(f.line) },
            },
          },
        ],
        partialFingerprints: {
          primaryLocationLineHash: sha256Hex(stableKey).slice(0, 32),
        },
      });
    }
  } else {
    for (const f of report.findings) {
      usedRuleIds.add(f.ruleId);
      const lineMatch = /^(.*):(\d+)$/.exec(f.resourceLabel);
      const rawUri = lineMatch?.[1] ? lineMatch[1] : f.resourceLabel;
      const startLine = lineMatch?.[2] ? clampSarifLine(Number.parseInt(lineMatch[2], 10)) : 1;
      const uri = encodeSarifArtifactUri(rawUri);
      const stableKey = `${f.ruleId}:${uri}:${f.provider}:${f.title}`;
      results.push({
        ruleId: f.ruleId,
        level: severityToSarifLevel(f.severity),
        message: {
          text: redactSecrets(`${f.title} — ${f.remediationHint}`),
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri },
              region: { startLine },
            },
          },
        ],
        partialFingerprints: {
          primaryLocationLineHash: sha256Hex(stableKey).slice(0, 32),
        },
      });
    }
  }

  const rules = [...usedRuleIds].sort().map((ruleId) => {
    const meta = SARIF_RULE_CATALOG[ruleId];
    if (meta) {
      return {
        id: meta.id,
        name: meta.name,
        shortDescription: { text: meta.shortDescription },
        fullDescription: { text: meta.fullDescription },
        help: {
          text: meta.helpText,
          markdown: `${meta.fullDescription}\n\n**Remediation:** ${meta.helpText}`,
        },
        defaultConfiguration: { level: meta.defaultLevel },
        properties: {
          tags: [...meta.tags],
          'security-severity': meta.securitySeverity,
        },
      };
    }
    return {
      id: ruleId,
      name: ruleId.replace(/[^A-Za-z0-9_]/g, '_'),
      shortDescription: { text: `NHI governance rule ${ruleId}` },
      fullDescription: { text: `Automated Non-Human Identity security finding for rule ${ruleId}.` },
      help: {
        text: 'Review the finding message and migrate to least-privilege, short-lived credentials.',
        markdown: 'Review the finding message and migrate to least-privilege, short-lived credentials.',
      },
      defaultConfiguration: { level: 'warning' },
      properties: {
        tags: ['security', 'nhi'],
        'security-severity': severityToSecurityScore('medium'),
      },
    };
  });

  const sarif = redactObjectSecrets({
    $schema: SARIF_SCHEMA_URL,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'NHI-as-Code',
            version: options?.toolVersion ?? '1.0.0',
            informationUri: 'https://nhiascode.dev',
            rules,
          },
        },
        properties: {
          blastRadiusScore: report.blastRadiusScore,
          postureScore: report.postureScore,
          grade: report.grade,
          zeroStaticKeys: report.zeroStaticKeys,
          ghostActionChainDetected: report.ghostActionChainDetected,
        },
        results,
      },
    ],
  });

  assertZeroRawSecrets(sarif, 'buildSarifReport');
  return sarif;
}
