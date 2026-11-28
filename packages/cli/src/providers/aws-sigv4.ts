/**
 * Pure WebCrypto AWS Signature Version 4 (AWS4-HMAC-SHA256) Request Signer.
 *
 * ZERO external dependencies (no `@aws-sdk/*`).
 * Implements canonical URI encoding (RFC 3986), sorted canonical query strings,
 * canonical headers, SHA-256 payload hashing, and HMAC-SHA256 signing key derivation.
 */

import { bytesToHex, sha256HexAsync, utf8ToBytes } from '../../../core/src/index.ts';

export interface AwsSigV4Credentials {
  readonly accessKeyId: string;
  readonly secretAccessKey: string;
  readonly sessionToken?: string;
}

export interface AwsSigV4SignInput {
  readonly method: string;
  readonly url: string;
  readonly region: string;
  readonly service: string;
  readonly credentials: AwsSigV4Credentials;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: string | Uint8Array;
  readonly date?: Date;
  /** Set false for S3 path-style URLs where segments are single-encoded; defaults to true (double-encode) per AWS SigV4 spec. */
  readonly doubleEncodePath?: boolean;
}

export interface AwsSigV4SignedResult {
  readonly headers: Readonly<Record<string, string>>;
  readonly authorization: string;
  readonly amzDate: string;
  readonly dateStamp: string;
  readonly credentialScope: string;
  readonly signedHeaders: string;
  readonly canonicalRequest: string;
  readonly stringToSign: string;
  readonly signature: string;
  readonly payloadHash: string;
}

/**
 * RFC 3986 strict URI encoding (AWS SigV4 specification).
 * Leaves A-Z, a-z, 0-9, '-', '_', '.', '~' unencoded; percent-encodes all other UTF-8 bytes in uppercase hex.
 */
export function encodeRfc3986(value: string): string {
  const bytes = utf8ToBytes(value);
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i]!;
    const isUnreserved =
      (b >= 0x41 && b <= 0x5a) || // A-Z
      (b >= 0x61 && b <= 0x7a) || // a-z
      (b >= 0x30 && b <= 0x39) || // 0-9
      b === 0x2d || // -
      b === 0x5f || // _
      b === 0x2e || // .
      b === 0x7e; // ~
    if (isUnreserved) {
      out += String.fromCharCode(b);
    } else {
      out += `%${b.toString(16).toUpperCase().padStart(2, '0')}`;
    }
  }
  return out;
}

export function formatAmzDate(date: Date): { readonly amzDate: string; readonly dateStamp: string } {
  const iso = date.toISOString(); // YYYY-MM-DDTHH:mm:ss.sssZ
  const dateStamp = `${iso.slice(0, 4)}${iso.slice(5, 7)}${iso.slice(8, 10)}`;
  const timeStamp = `${iso.slice(11, 13)}${iso.slice(14, 16)}${iso.slice(17, 19)}`;
  return {
    amzDate: `${dateStamp}T${timeStamp}Z`,
    dateStamp,
  };
}

export function buildCanonicalUri(pathname: string, doubleEncodePath = true): string {
  if (!pathname || pathname === '/') {
    return '/';
  }
  // Normalize dot segments while preserving trailing slash semantics
  const hasTrailingSlash = pathname.endsWith('/');
  const rawSegments = pathname.split('/');
  const normalized: string[] = [];
  for (const seg of rawSegments) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') {
      normalized.pop();
      continue;
    }
    let decoded = seg;
    try {
      decoded = decodeURIComponent(seg);
    } catch {
      decoded = seg;
    }
    const onceEncoded = encodeRfc3986(decoded);
    // Per AWS SigV4 spec: non-S3 services require double-encoding path segments (slashes remain '/')
    normalized.push(doubleEncodePath ? encodeRfc3986(onceEncoded) : onceEncoded);
  }
  const joined = `/${normalized.join('/')}`;
  if (hasTrailingSlash && !joined.endsWith('/')) {
    return `${joined}/`;
  }
  return joined;
}

export function buildCanonicalQueryString(searchParams: URLSearchParams): string {
  const pairs: Array<readonly [string, string]> = [];
  for (const [k, v] of searchParams.entries()) {
    pairs.push([encodeRfc3986(k), encodeRfc3986(v)]);
  }
  pairs.sort((a, b) => {
    if (a[0] < b[0]) return -1;
    if (a[0] > b[0]) return 1;
    if (a[1] < b[1]) return -1;
    if (a[1] > b[1]) return 1;
    return 0;
  });
  return pairs.map(([k, v]) => `${k}=${v}`).join('&');
}

function normalizeHeaderValue(value: string): string {
  return value.trim().replace(/[ \t]+/g, ' ');
}

function toArrayBufferView(input: Uint8Array | string): Uint8Array<ArrayBuffer> {
  const raw = typeof input === 'string' ? utf8ToBytes(input) : input;
  const copy = new Uint8Array(new ArrayBuffer(raw.byteLength));
  copy.set(raw);
  return copy;
}

async function hmacSha256Bytes(
  key: Uint8Array | string,
  data: Uint8Array | string,
): Promise<Uint8Array> {
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    'raw',
    toArrayBufferView(key),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await globalThis.crypto.subtle.sign('HMAC', cryptoKey, toArrayBufferView(data));
  return new Uint8Array(sig);
}

/**
 * Derives the SigV4 signing key:
 * kDate -> kRegion -> kService -> kSigning
 */
export async function deriveAwsSigV4SigningKey(
  secretAccessKey: string,
  dateStamp: string,
  region: string,
  service: string,
): Promise<Uint8Array> {
  const kDate = await hmacSha256Bytes(`AWS4${secretAccessKey}`, dateStamp);
  const kRegion = await hmacSha256Bytes(kDate, region);
  const kService = await hmacSha256Bytes(kRegion, service);
  return hmacSha256Bytes(kService, 'aws4_request');
}

const SIGV4_ACCESS_KEY_RE = /^[A-Za-z0-9._-]{4,128}$/;
const SIGV4_SCOPE_TOKEN_RE = /^[a-z0-9-]{1,64}$/;

/**
 * Signs an AWS HTTP request using Signature Version 4 (`AWS4-HMAC-SHA256`).
 * NEVER returns or logs `secretAccessKey`.
 */
export async function signAwsSigV4Request(input: AwsSigV4SignInput): Promise<AwsSigV4SignedResult> {
  if (!input.credentials.accessKeyId || !input.credentials.secretAccessKey) {
    throw new TypeError('AWS SigV4 requires non-empty accessKeyId and secretAccessKey');
  }
  if (!SIGV4_ACCESS_KEY_RE.test(input.credentials.accessKeyId)) {
    throw new TypeError('AWS SigV4 accessKeyId contains invalid or control characters');
  }
  if (!SIGV4_SCOPE_TOKEN_RE.test(input.region)) {
    throw new TypeError('AWS SigV4 region contains invalid or control characters');
  }
  if (!SIGV4_SCOPE_TOKEN_RE.test(input.service)) {
    throw new TypeError('AWS SigV4 service contains invalid or control characters');
  }
  if (
    input.credentials.sessionToken !== undefined &&
    /[\r\n\0]/.test(input.credentials.sessionToken)
  ) {
    throw new TypeError('AWS SigV4 sessionToken contains forbidden control characters');
  }

  const parsedUrl = new URL(input.url);
  const method = input.method.toUpperCase();
  const date = input.date ?? new Date();
  const { amzDate, dateStamp } = formatAmzDate(date);

  const payloadBytes =
    input.body === undefined
      ? new Uint8Array(0)
      : typeof input.body === 'string'
        ? utf8ToBytes(input.body)
        : input.body;
  const payloadHash = await sha256HexAsync(payloadBytes);

  // Build normalized lowercase header map
  const headerMap = new Map<string, string>();
  if (input.headers) {
    for (const [rawKey, rawVal] of Object.entries(input.headers)) {
      const lowerKey = rawKey.trim().toLowerCase();
      if (!lowerKey || lowerKey === 'authorization') continue;
      headerMap.set(lowerKey, normalizeHeaderValue(rawVal));
    }
  }

  // Host header must omit default ports (443 for https, 80 for http)
  if (!headerMap.has('host')) {
    const isDefaultPort =
      (parsedUrl.protocol === 'https:' && parsedUrl.port === '443') ||
      (parsedUrl.protocol === 'http:' && parsedUrl.port === '80') ||
      parsedUrl.port === '';
    headerMap.set('host', isDefaultPort ? parsedUrl.hostname : parsedUrl.host);
  }

  headerMap.set('x-amz-date', amzDate);
  if (input.credentials.sessionToken) {
    headerMap.set('x-amz-security-token', normalizeHeaderValue(input.credentials.sessionToken));
  }

  const sortedHeaderNames = [...headerMap.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const canonicalHeaders = sortedHeaderNames.map((k) => `${k}:${headerMap.get(k) ?? ''}\n`).join('');
  const signedHeaders = sortedHeaderNames.join(';');

  const canonicalUri = buildCanonicalUri(parsedUrl.pathname, input.doubleEncodePath ?? true);
  const canonicalQueryString = buildCanonicalQueryString(parsedUrl.searchParams);

  const canonicalRequest = [
    method,
    canonicalUri,
    canonicalQueryString,
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join('\n');

  const credentialScope = `${dateStamp}/${input.region}/${input.service}/aws4_request`;
  const canonicalRequestHash = await sha256HexAsync(canonicalRequest);
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, credentialScope, canonicalRequestHash].join('\n');

  const signingKey = await deriveAwsSigV4SigningKey(
    input.credentials.secretAccessKey,
    dateStamp,
    input.region,
    input.service,
  );
  const signatureBytes = await hmacSha256Bytes(signingKey, stringToSign);
  const signature = bytesToHex(signatureBytes);

  const authorization = `AWS4-HMAC-SHA256 Credential=${input.credentials.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

  const signedHeadersObj: Record<string, string> = {};
  for (const name of sortedHeaderNames) {
    signedHeadersObj[name] = headerMap.get(name)!;
  }
  signedHeadersObj['authorization'] = authorization;

  return {
    headers: signedHeadersObj,
    authorization,
    amzDate,
    dateStamp,
    credentialScope,
    signedHeaders,
    canonicalRequest,
    stringToSign,
    signature,
    payloadHash,
  };
}
