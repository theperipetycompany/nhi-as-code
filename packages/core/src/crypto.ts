/**
 * Zero-dependency Cryptography, RFC-8785 Canonical JSON, Ed25519 Signing,
 * Constant-Time HMAC/API Key Verification, and Hash-Chained Audit Helpers.
 *
 * Runs identically on Node 22 (`--experimental-strip-types`) and Cloudflare Workers
 * via standard WebCrypto (`globalThis.crypto.subtle`).
 */

import {
  assertZeroRawSecrets,
  detectRawSecrets,
  RawSecretDetectedError,
  redactObjectSecrets,
  redactSecrets,
  SecretScanLimitError,
} from './secret-guard.ts';
import type { SecretDetection, SecretScanOptions } from './secret-guard.ts';

export {
  assertZeroRawSecrets,
  detectRawSecrets,
  RawSecretDetectedError,
  redactObjectSecrets,
  redactSecrets,
  SecretScanLimitError,
};
export type { SecretDetection, SecretScanOptions };

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function utf8ToBytes(text: string): Uint8Array<ArrayBuffer> {
  const encoded = textEncoder.encode(text);
  const copy = new Uint8Array(new ArrayBuffer(encoded.byteLength));
  copy.set(encoded);
  return copy;
}

export function bytesToUtf8(bytes: Uint8Array): string {
  return textDecoder.decode(bytes);
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  const normalized = b64.replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '');
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(normalized)) {
    throw new TypeError('Invalid base64 encoding');
  }
  const padLen = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + '='.repeat(padLen);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlToBytes(b64u: string): Uint8Array {
  return base64ToBytes(b64u);
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += (bytes[i] ?? 0).toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new TypeError('Invalid hex string');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function randomHex(byteLength: number): string {
  if (!Number.isInteger(byteLength) || byteLength < 1 || byteLength > 1024) {
    throw new RangeError('byteLength must be an integer between 1 and 1024');
  }
  const buf = new Uint8Array(byteLength);
  globalThis.crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

// ---------------------------------------------------------------------------
// Constant-Time Comparisons
// ---------------------------------------------------------------------------

/**
 * Synchronous constant-time equality comparison using fixed-length 32-byte SHA-256
 * digest XOR combined with strict type guards (eliminates type-confusion and
 * variable-length loop-count timing leaks — SEC-22).
 */
export function constantTimeEqual(a: Uint8Array | string, b: Uint8Array | string): boolean {
  const aValid = typeof a === 'string' || a instanceof Uint8Array;
  const bValid = typeof b === 'string' || b instanceof Uint8Array;
  if (!aValid || !bValid) {
    return false;
  }
  const aBytes = typeof a === 'string' ? utf8ToBytes(a) : a;
  const bBytes = typeof b === 'string' ? utf8ToBytes(b) : b;
  const digestA = sha256Bytes(aBytes);
  const digestB = sha256Bytes(bBytes);
  let diff = aBytes.length ^ bBytes.length;
  for (let i = 0; i < 32; i++) {
    diff |= (digestA[i] ?? 0) ^ (digestB[i] ?? 0);
  }
  return diff === 0;
}

/**
 * Asynchronous constant-time equality via WebCrypto HMAC-SHA256 under a random
 * ephemeral 256-bit key. Eliminates both content and length timing leaks.
 */
export async function constantTimeEqualAsync(
  a: Uint8Array | string,
  b: Uint8Array | string,
): Promise<boolean> {
  const aValid = typeof a === 'string' || a instanceof Uint8Array;
  const bValid = typeof b === 'string' || b instanceof Uint8Array;
  if (!aValid || !bValid) {
    return false;
  }
  const aBytes = toBufferSource(typeof a === 'string' ? utf8ToBytes(a) : a);
  const bBytes = toBufferSource(typeof b === 'string' ? utf8ToBytes(b) : b);
  const ephemeralKey = await globalThis.crypto.subtle.generateKey(
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify'],
  );
  const macA = await globalThis.crypto.subtle.sign('HMAC', ephemeralKey, aBytes);
  const equal = await globalThis.crypto.subtle.verify('HMAC', ephemeralKey, macA, bBytes);
  return equal && aBytes.byteLength === bBytes.byteLength;
}

function toBufferSource(input: Uint8Array | string): Uint8Array<ArrayBuffer> {
  const raw = typeof input === 'string' ? utf8ToBytes(input) : input;
  const copy = new Uint8Array(new ArrayBuffer(raw.byteLength));
  copy.set(raw);
  return copy;
}

// ---------------------------------------------------------------------------
// RFC-8785 (JCS) Deterministic Canonical JSON
// ---------------------------------------------------------------------------

const MAX_CANONICAL_DEPTH = 64;
const MAX_CANONICAL_NODES = 50_000;
const FORBIDDEN_CANONICAL_KEYS = new Set<string>(['__proto__', 'constructor', 'prototype']);

/**
 * Deterministic RFC-8785-style canonical JSON serialization.
 * - Sorts object keys recursively by UTF-16 code unit order (RFC-8785 §3.2.3).
 * - Preserves Unicode strings faithfully.
 * - Normalizes `-0` to `0`.
 * - Rejects `NaN`, `Infinity`, `-Infinity`, `function`, `symbol`, `bigint`,
 *   prototype-pollution keys (`__proto__`, `constructor`, `prototype`),
 *   non-plain objects (e.g. `Map`, `Set`, `RegExp`), plain objects defining `toJSON`,
 *   circular references, excessive nesting depth (> 64), and DAG blowup (> 50,000 nodes).
 */
export function canonicalJson(value: unknown): string {
  const activeAncestors = new WeakSet<object>();
  let visitedNodes = 0;

  function serialize(val: unknown, depth: number): string {
    visitedNodes += 1;
    if (visitedNodes > MAX_CANONICAL_NODES) {
      throw new RangeError(`canonicalJson exceeded max nodes of ${MAX_CANONICAL_NODES}`);
    }
    if (depth > MAX_CANONICAL_DEPTH) {
      throw new RangeError(`canonicalJson exceeded max depth of ${MAX_CANONICAL_DEPTH}`);
    }

    if (val === null) return 'null';

    const t = typeof val;
    if (t === 'boolean') return val ? 'true' : 'false';
    if (t === 'string') return JSON.stringify(val);
    if (t === 'number') {
      if (!Number.isFinite(val as number)) {
        throw new TypeError(`canonicalJson rejects non-finite number: ${String(val)}`);
      }
      return Object.is(val, -0) ? '0' : JSON.stringify(val);
    }
    if (t === 'function' || t === 'symbol' || t === 'bigint') {
      throw new TypeError(`canonicalJson rejects unsupported type: ${t}`);
    }
    if (t === 'undefined') {
      throw new TypeError('canonicalJson cannot serialize top-level undefined');
    }

    const obj = val as object;
    if (activeAncestors.has(obj)) {
      throw new TypeError('Circular reference detected in canonicalJson');
    }

    if (obj instanceof Date) {
      const iso = obj.toISOString();
      return JSON.stringify(iso);
    }

    activeAncestors.add(obj);
    try {
      if (Array.isArray(obj)) {
        const items: string[] = [];
        for (let i = 0; i < obj.length; i++) {
          const elem = obj[i];
          items.push(elem === undefined ? 'null' : serialize(elem, depth + 1));
        }
        return `[${items.join(',')}]`;
      }

      // Reject non-plain objects (Map, Set, RegExp, custom classes) that would silently serialize as {}
      const proto = Object.getPrototypeOf(obj);
      if (proto !== Object.prototype && proto !== null) {
        throw new TypeError(`canonicalJson rejects non-plain object (${obj.constructor?.name ?? 'unknown'})`);
      }

      // Reject plain objects defining a `toJSON` function (enumerable or non-enumerable) to prevent JSON.stringify divergence (SEC-43)
      if (typeof (obj as { toJSON?: unknown }).toJSON === 'function') {
        throw new TypeError('canonicalJson rejects plain object defining a toJSON method');
      }

      const record = obj as Record<string, unknown>;
      // RFC-8785 §3.2.3: sort property names by UTF-16 code units
      const keys = Object.keys(record).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      const pairs: string[] = [];
      for (const key of keys) {
        if (FORBIDDEN_CANONICAL_KEYS.has(key)) {
          throw new TypeError(`canonicalJson rejects forbidden prototype-pollution key: "${key}"`);
        }
        const propVal = record[key];
        if (propVal === undefined) continue;
        pairs.push(`${JSON.stringify(key)}:${serialize(propVal, depth + 1)}`);
      }
      return `{${pairs.join(',')}}`;
    } finally {
      activeAncestors.delete(obj);
    }
  }

  return serialize(value, 0);
}

// ---------------------------------------------------------------------------
// Synchronous FIPS 180-4 SHA-256 + WebCrypto SHA-256
// ---------------------------------------------------------------------------

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

export function sha256Bytes(input: Uint8Array | string): Uint8Array {
  const data = typeof input === 'string' ? utf8ToBytes(input) : input;
  const bitLen = data.length * 8;
  const paddedLen = Math.ceil((data.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(data);
  padded[data.length] = 0x80;

  const view = new DataView(padded.buffer);
  const highBits = Math.floor(bitLen / 0x100000000);
  const lowBits = bitLen >>> 0;
  view.setUint32(paddedLen - 8, highBits, false);
  view.setUint32(paddedLen - 4, lowBits, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const w15 = w[i - 15] ?? 0;
      const w2 = w[i - 2] ?? 0;
      const s0 = rotr(w15, 7) ^ rotr(w15, 18) ^ (w15 >>> 3);
      const s1 = rotr(w2, 17) ^ rotr(w2, 19) ^ (w2 >>> 10);
      w[i] = ((w[i - 16] ?? 0) + s0 + (w[i - 7] ?? 0) + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + (SHA256_K[i] ?? 0) + (w[i] ?? 0)) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, h0, false);
  outView.setUint32(4, h1, false);
  outView.setUint32(8, h2, false);
  outView.setUint32(12, h3, false);
  outView.setUint32(16, h4, false);
  outView.setUint32(20, h5, false);
  outView.setUint32(24, h6, false);
  outView.setUint32(28, h7, false);
  return out;
}

export function sha256Hex(input: Uint8Array | string): string {
  return bytesToHex(sha256Bytes(input));
}

export async function sha256HexAsync(input: Uint8Array | string): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', toBufferSource(input));
  return bytesToHex(new Uint8Array(digest));
}

// ---------------------------------------------------------------------------
// WebCrypto HMAC-SHA256 & Salted Fingerprinting / API Key Hashing
// ---------------------------------------------------------------------------

async function importHmacKey(
  secret: string | Uint8Array,
  usages: readonly ('sign' | 'verify')[],
): Promise<CryptoKey> {
  const keyBytes = toBufferSource(secret);
  if (keyBytes.byteLength === 0) {
    throw new TypeError('HMAC secret must not be empty');
  }
  return globalThis.crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    [...usages],
  );
}

export async function hmacSha256Hex(
  secret: string | Uint8Array,
  message: string | Uint8Array,
): Promise<string> {
  const key = await importHmacKey(secret, ['sign']);
  const sig = await globalThis.crypto.subtle.sign('HMAC', key, toBufferSource(message));
  return bytesToHex(new Uint8Array(sig));
}

/**
 * Constant-time HMAC-SHA256 verification backed directly by WebCrypto `crypto.subtle.verify`.
 * Never uses naive string `===`.
 */
export async function verifyHmacSha256(
  secret: string | Uint8Array,
  message: string | Uint8Array,
  expectedHex: string,
): Promise<boolean> {
  try {
    if (typeof expectedHex !== 'string') {
      return false;
    }
    const trimmed = expectedHex.trim().replace(/^sha256=/i, '');
    if (!/^[0-9a-fA-F]{64}$/.test(trimmed)) {
      return false;
    }
    const key = await importHmacKey(secret, ['verify']);
    const sigBytes = toBufferSource(hexToBytes(trimmed));
    return await globalThis.crypto.subtle.verify('HMAC', key, sigBytes, toBufferSource(message));
  } catch {
    return false;
  }
}

/**
 * Computes an irreversible, org-salted HMAC-SHA256 fingerprint (64 hex chars)
 * for any provider resource identifier or owner email.
 */
export async function fingerprintIdentifier(salt: string, value: string): Promise<string> {
  if (!salt || salt.length < 8) {
    throw new TypeError('fingerprintIdentifier requires a salt of at least 8 characters');
  }
  const normalized = value.trim();
  if (normalized.length === 0) {
    throw new TypeError('fingerprintIdentifier requires a non-empty value');
  }
  return hmacSha256Hex(salt, normalized);
}

export interface HashedApiKey {
  readonly hashHex: string;
  readonly salt: string;
  readonly prefix: string;
}

/**
 * Hashes an API key with a per-key cryptographic salt using SHA-256.
 * Plaintext keys are never stored.
 */
export async function hashApiKey(rawKey: string, salt?: string): Promise<HashedApiKey> {
  if (!rawKey || rawKey.length < 16) {
    throw new TypeError('API key must be at least 16 characters long');
  }
  const effectiveSalt = salt ?? randomHex(16);
  if (effectiveSalt.length < 32 || effectiveSalt.length > 128) {
    throw new TypeError('API key salt must be between 32 and 128 characters long');
  }
  const hashHex = await sha256HexAsync(`${effectiveSalt}:${rawKey}`);
  const prefix = rawKey.slice(0, Math.min(12, rawKey.length));
  return { hashHex, salt: effectiveSalt, prefix };
}

/**
 * Constant-time verification of a candidate API key against its stored salt and hash.
 */
export async function verifyApiKey(
  rawKey: string,
  salt: string,
  expectedHashHex: string,
): Promise<boolean> {
  if (!rawKey || !salt || !/^[0-9a-fA-F]{64}$/.test(expectedHashHex)) {
    return false;
  }
  const computed = await sha256HexAsync(`${salt}:${rawKey}`);
  return constantTimeEqualAsync(computed, expectedHashHex.toLowerCase());
}

// ---------------------------------------------------------------------------
// Hash-Chained Append-Only Audit Log Helpers
// ---------------------------------------------------------------------------

export const AUDIT_GENESIS_HASH = '0'.repeat(64);

export function computeAuditChainHash(
  prevHash: string,
  entryPayload: Record<string, unknown>,
): string {
  if (!/^[0-9a-f]{64}$/.test(prevHash)) {
    throw new TypeError('prevHash must be a 64-character lowercase hex SHA-256 digest');
  }
  return sha256Hex(`${prevHash}\n${canonicalJson(entryPayload)}`);
}

export interface AuditChainRecord {
  readonly prevHash: string;
  readonly entryHash: string;
  readonly payload: Record<string, unknown>;
}

export function verifyAuditChain(
  entries: readonly AuditChainRecord[],
  genesisHash: string = AUDIT_GENESIS_HASH,
): boolean {
  if (typeof genesisHash !== 'string' || !/^[0-9a-f]{64}$/.test(genesisHash) || !Array.isArray(entries)) {
    return false;
  }
  let expectedPrev = genesisHash;
  for (const entry of entries) {
    if (
      entry === null ||
      typeof entry !== 'object' ||
      typeof entry.prevHash !== 'string' ||
      typeof entry.entryHash !== 'string' ||
      entry.payload === null ||
      typeof entry.payload !== 'object' ||
      Array.isArray(entry.payload) ||
      !/^[0-9a-f]{64}$/.test(entry.prevHash) ||
      !/^[0-9a-f]{64}$/.test(entry.entryHash)
    ) {
      return false;
    }
    if (!constantTimeEqual(entry.prevHash, expectedPrev)) {
      return false;
    }
    try {
      const recomputed = computeAuditChainHash(entry.prevHash, entry.payload);
      if (!constantTimeEqual(entry.entryHash, recomputed)) {
        return false;
      }
    } catch {
      return false;
    }
    expectedPrev = entry.entryHash;
  }
  return true;
}

// ---------------------------------------------------------------------------
// Pure WebCrypto Ed25519 Keypair, Canonical Signing & Verification
// ---------------------------------------------------------------------------

export interface Ed25519KeyPairJwk {
  readonly publicKeyJwk: JsonWebKey;
  readonly privateKeyJwk: JsonWebKey;
  readonly keyId: string;
}

export interface SignedCanonicalEnvelope {
  readonly canonicalJson: string;
  readonly digestSha256: string;
  readonly signatureB64Url: string;
  readonly keyId: string;
}

export async function generateEd25519KeyPair(keyIdPrefix = 'nhi-ed25519'): Promise<Ed25519KeyPairJwk> {
  const keyPair = (await globalThis.crypto.subtle.generateKey(
    { name: 'Ed25519' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;

  const publicKeyJwk = await globalThis.crypto.subtle.exportKey('jwk', keyPair.publicKey);
  const privateKeyJwk = await globalThis.crypto.subtle.exportKey('jwk', keyPair.privateKey);
  const thumbprint = sha256Hex(canonicalJson({ crv: publicKeyJwk.crv, kty: publicKeyJwk.kty, x: publicKeyJwk.x }));
  const keyId = `${keyIdPrefix}-${thumbprint.slice(0, 12)}`;

  return { publicKeyJwk, privateKeyJwk, keyId };
}

export async function importEd25519PrivateKey(jwk: JsonWebKey): Promise<CryptoKey> {
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || typeof jwk.d !== 'string') {
    throw new TypeError('Invalid Ed25519 private JWK');
  }
  return globalThis.crypto.subtle.importKey(
    'jwk',
    { kty: 'OKP', crv: 'Ed25519', x: jwk.x, d: jwk.d },
    { name: 'Ed25519' },
    false,
    ['sign'],
  );
}

export async function importEd25519PublicKey(jwk: JsonWebKey): Promise<CryptoKey> {
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || typeof jwk.x !== 'string') {
    throw new TypeError('Invalid Ed25519 public JWK');
  }
  return globalThis.crypto.subtle.importKey(
    'jwk',
    { kty: 'OKP', crv: 'Ed25519', x: jwk.x },
    { name: 'Ed25519' },
    false,
    ['verify'],
  );
}

export async function signCanonicalPayload(
  payload: unknown,
  privateKeyJwk: JsonWebKey,
  keyId = 'nhi-as-code-v1',
): Promise<SignedCanonicalEnvelope> {
  const canonical = canonicalJson(payload);
  const data = toBufferSource(canonical);
  const digestSha256 = sha256Hex(data);
  const privateKey = await importEd25519PrivateKey(privateKeyJwk);
  const sigBuf = await globalThis.crypto.subtle.sign('Ed25519', privateKey, data);
  const signatureB64Url = bytesToBase64Url(new Uint8Array(sigBuf));

  return {
    canonicalJson: canonical,
    digestSha256,
    signatureB64Url,
    keyId,
  };
}

const CANONICAL_ED25519_SIG_B64URL_RE = /^[A-Za-z0-9_-]{85}[AQgw]$/;

export async function verifyCanonicalPayload(
  payload: unknown,
  signatureB64Url: string,
  publicKeyJwk: JsonWebKey,
): Promise<boolean> {
  // Strictly enforce canonical unpadded 86-char Base64URL for 64-byte Ed25519 signatures (RFC 4648 §3.5 — CR-39)
  if (
    typeof signatureB64Url !== 'string' ||
    signatureB64Url.length !== 86 ||
    !CANONICAL_ED25519_SIG_B64URL_RE.test(signatureB64Url)
  ) {
    return false;
  }
  try {
    const canonical = canonicalJson(payload);
    const data = toBufferSource(canonical);
    const sigBytes = toBufferSource(base64UrlToBytes(signatureB64Url));
    if (sigBytes.byteLength !== 64 || bytesToBase64Url(sigBytes) !== signatureB64Url) {
      return false;
    }
    const publicKey = await importEd25519PublicKey(publicKeyJwk);
    return await globalThis.crypto.subtle.verify('Ed25519', publicKey, sigBytes, data);
  } catch {
    return false;
  }
}
