/**
 * Bounded Streaming Request Body Reader & Prototype-Pollution-Safe JSON Parser.
 *
 * SECURITY INVARIANT (INV-6, CR-31, CR-63, CR-81):
 * NEVER calls unbounded `request.text()` or `request.json()`.
 * Streams chunks up to a hard byte cap, immediately cancels the stream and throws
 * `PayloadTooLargeError` (HTTP 413) if exceeded — even when `Content-Length` is omitted or spoofed.
 */

import {
  assertNoPrototypePollution as coreAssertNoProto,
  PrototypePollutionError,
} from '../../core/src/security-utils.ts';
import type { WorkerEnv } from './types.ts';

export const BODY_LIMITS = Object.freeze({
  workflowScanBytes: 131_072, // 128 KiB
  digestIngestBytes: 524_288, // 512 KiB default (scales up to 2 MiB via env.MAX_PAYLOAD_BYTES)
  maxDigestIngestBytes: 2_097_152, // 2 MiB hard ceiling matching secret-guard.ts
  webhookBytes: 262_144, // 256 KiB
  adminFormBytes: 65_536, // 64 KiB
  apiActionBytes: 131_072, // 128 KiB
});

/**
 * Resolves the effective digest ingest byte limit from `env.MAX_PAYLOAD_BYTES`,
 * clamped to `[131_072, 2_097_152]` (CR-31).
 */
export function resolveDigestMaxBytes(env: Pick<WorkerEnv, 'MAX_PAYLOAD_BYTES'>): number {
  if (!env.MAX_PAYLOAD_BYTES) return BODY_LIMITS.digestIngestBytes;
  const parsed = Number.parseInt(env.MAX_PAYLOAD_BYTES, 10);
  if (!Number.isFinite(parsed) || parsed < BODY_LIMITS.workflowScanBytes) {
    return BODY_LIMITS.digestIngestBytes;
  }
  return Math.min(parsed, BODY_LIMITS.maxDigestIngestBytes);
}

export class PayloadTooLargeError extends Error {
  readonly statusCode = 413;
  readonly code = 'PAYLOAD_TOO_LARGE';
  readonly maxBytes: number;

  constructor(maxBytes: number) {
    super(`Request payload exceeds maximum allowed size of ${maxBytes} bytes`);
    this.name = 'PayloadTooLargeError';
    this.maxBytes = maxBytes;
  }
}

export class InvalidBodyError extends Error {
  readonly statusCode = 400;
  readonly code: string;

  constructor(message: string, code = 'INVALID_BODY') {
    super(message);
    this.name = 'InvalidBodyError';
    this.code = code;
  }
}

const FORBIDDEN_PROTO_KEYS = new Set<string>(['__proto__', 'constructor', 'prototype']);

/**
 * Recursively rejects prototype-polluting keys (`__proto__`, `constructor`, `prototype`)
 * and enforces bounded nesting depth / node counts (delegated to `@nhi-as-code/core`).
 */
export function assertNoPrototypePollution(value: unknown, maxDepth = 32): void {
  try {
    coreAssertNoProto(value, { maxDepth, maxNodes: 50_000 });
  } catch (err) {
    if (err instanceof PrototypePollutionError) {
      const code = err.message.toLowerCase().includes('depth')
        ? 'JSON_TOO_DEEP'
        : 'PROTOTYPE_POLLUTION_REJECTED';
      throw new InvalidBodyError(err.message, code);
    }
    throw err;
  }
}

/**
 * Streams a Request body into a `Uint8Array`, aborting immediately if the byte count exceeds `maxBytes`.
 */
export async function readBoundedBytes(request: Request, maxBytes: number): Promise<Uint8Array> {
  if (!Number.isInteger(maxBytes) || maxBytes < 1) {
    throw new RangeError('maxBytes must be a positive integer');
  }

  // Fast-path reject honest oversized Content-Length before reading
  const contentLengthHeader = request.headers.get('content-length');
  if (contentLengthHeader !== null) {
    const declared = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      try {
        await request.body?.cancel();
      } catch {
        // ignore cancel error
      }
      throw new PayloadTooLargeError(maxBytes);
    }
  }

  if (!request.body) {
    return new Uint8Array(0);
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;

      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel('Payload exceeded maximum allowed byte limit').catch(() => undefined);
        throw new PayloadTooLargeError(maxBytes);
      }
      chunks.push(value);
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // ignore if already released
    }
  }

  const merged = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return merged;
}

export async function readBoundedText(request: Request, maxBytes: number): Promise<string> {
  const bytes = await readBoundedBytes(request, maxBytes);
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
}

export async function readBoundedJson<T = unknown>(request: Request, maxBytes: number): Promise<T> {
  const raw = await readBoundedText(request, maxBytes);
  if (raw.trim().length === 0) {
    throw new InvalidBodyError('Request body must not be empty', 'EMPTY_BODY');
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw, (key, value) => {
      if (FORBIDDEN_PROTO_KEYS.has(key)) {
        throw new InvalidBodyError(
          `Forbidden JSON key "${key}" rejected`,
          'PROTOTYPE_POLLUTION_REJECTED',
        );
      }
      return value;
    });
  } catch (err) {
    if (err instanceof InvalidBodyError) {
      throw err;
    }
    throw new InvalidBodyError('Malformed JSON payload', 'MALFORMED_JSON');
  }

  assertNoPrototypePollution(parsed);
  return parsed as T;
}

/**
 * Parses a bounded JSON body and strictly requires a non-null plain JSON object (CR-63).
 * Rejects `null`, arrays, and primitives with HTTP 400 `INVALID_BODY`.
 */
export async function readBoundedJsonObject<T extends object = Record<string, unknown>>(
  request: Request,
  maxBytes: number,
): Promise<T> {
  const parsed = await readBoundedJson<unknown>(request, maxBytes);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new InvalidBodyError('Request body must be a JSON object', 'INVALID_BODY');
  }
  return parsed as T;
}

export async function readBoundedForm(request: Request, maxBytes: number): Promise<URLSearchParams> {
  const raw = await readBoundedText(request, maxBytes);
  return new URLSearchParams(raw);
}
