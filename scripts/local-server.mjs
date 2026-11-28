#!/usr/bin/env node
/**
 * Local development & browser-verification server for NHI-as-Code.
 * Runs the real Cloudflare Worker `fetch` handler on Node 22 `node:http`,
 * backed by `createLocalEnv({ seedDemo: true })` (real `node:sqlite` + in-memory R2 + live Ed25519 keypair).
 *
 * Usage:
 *   npm run dev
 *   PORT=8788 node --experimental-strip-types scripts/local-server.mjs
 */

import crypto from 'node:crypto';
import http from 'node:http';
import { redactSecrets } from '../packages/core/src/index.ts';
import worker from '../packages/worker/src/index.ts';
import { createLocalEnv } from '../packages/worker/src/node-sqlite-adapter.ts';

const RAW_PORT = process.env.PORT ?? '8788';
const PORT = /^\d{1,5}$/.test(RAW_PORT) ? Number.parseInt(RAW_PORT, 10) : NaN;
if (!Number.isInteger(PORT) || PORT < 1 || PORT > 65535) {
  console.error(`Invalid PORT "${RAW_PORT}": must be an integer between 1 and 65535.`);
  process.exit(1);
}

const HOST = (process.env.HOST ?? '127.0.0.1').trim();
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1']);
if (!LOOPBACK_HOSTS.has(HOST.toLowerCase()) && process.env.ALLOW_NON_LOOPBACK !== '1') {
  console.error(
    `Refusing to bind local dev server to non-loopback HOST "${HOST}". Set ALLOW_NON_LOOPBACK=1 to override explicitly.`,
  );
  process.exit(1);
}

const URL_HOST = HOST.includes(':') ? `[${HOST}]` : HOST;
const BASE_URL = (process.env.APP_BASE_URL ?? `http://${URL_HOST}:${PORT}`).replace(/\/+$/, '');
const BASE_ORIGIN = new URL(BASE_URL).origin;
const MAX_LOCAL_REQ_BYTES = 4 * 1024 * 1024; // 4 MiB transport cap (Worker enforces tighter per-route caps)

class LocalBodyTooLargeError extends Error {
  constructor() {
    super(`Request body exceeded local transport limit (${MAX_LOCAL_REQ_BYTES} bytes)`);
    this.name = 'LocalBodyTooLargeError';
  }
}

async function readNodeRequestBody(req) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
    total += buf.byteLength;
    if (total > MAX_LOCAL_REQ_BYTES) {
      req.destroy();
      throw new LocalBodyTooLargeError();
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks);
}

async function main() {
  const hasExternalAdminToken =
    typeof process.env.ADMIN_DASHBOARD_TOKEN === 'string' &&
    process.env.ADMIN_DASHBOARD_TOKEN.length >= 32;
  const ephemeralAdminToken = hasExternalAdminToken
    ? process.env.ADMIN_DASHBOARD_TOKEN
    : `nhi_local_admin_${crypto.randomBytes(24).toString('hex')}`;

  const local = await createLocalEnv({
    seedDemo: true,
    baseUrl: BASE_URL,
    adminToken: ephemeralAdminToken,
  });

  const baseEnv = local?.env ?? local;
  const env = {
    ...baseEnv,
    APP_BASE_URL: BASE_URL,
    ADMIN_DASHBOARD_TOKEN: baseEnv.ADMIN_DASHBOARD_TOKEN || ephemeralAdminToken,
    PUBLIC_SHOWCASE_ORG_SLUG: baseEnv.PUBLIC_SHOWCASE_ORG_SLUG ?? 'acme-saas',
  };

  const demoKey = local?.demoOrgApiKey ?? local?.demoApiKey ?? local?.apiKey ?? null;

  const server = http.createServer(async (req, res) => {
    try {
      const rawReqUrl = req.url ?? '/';
      // Prevent protocol-relative (//evil.example) or absolute URL origin spoofing
      if (!rawReqUrl.startsWith('/') || rawReqUrl.startsWith('//') || rawReqUrl.includes('\0')) {
        res.statusCode = 400;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(JSON.stringify({ error: 'bad_request', message: 'Request path must be an origin-relative path starting with /' }));
        return;
      }

      const reqUrl = new URL(rawReqUrl, BASE_URL);
      if (reqUrl.origin !== BASE_ORIGIN) {
        res.statusCode = 400;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(JSON.stringify({ error: 'bad_request', message: 'Cross-origin request target rejected' }));
        return;
      }

      const method = (req.method ?? 'GET').toUpperCase();
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (Array.isArray(v)) {
          for (const item of v) headers.append(k, item);
        } else if (v !== undefined) {
          headers.set(k, v);
        }
      }

      const hasBody = method !== 'GET' && method !== 'HEAD';
      const bodyBuf = hasBody ? await readNodeRequestBody(req) : undefined;
      const webReq = new Request(reqUrl.toString(), {
        method,
        headers,
        body: bodyBuf && bodyBuf.byteLength > 0 ? bodyBuf : undefined,
      });

      const webRes = await worker.fetch(webReq, env);
      res.statusCode = webRes.status;

      const setCookies =
        typeof webRes.headers.getSetCookie === 'function' ? webRes.headers.getSetCookie() : [];
      webRes.headers.forEach((value, key) => {
        if (key.toLowerCase() === 'set-cookie') return;
        res.setHeader(key, value);
      });
      if (setCookies.length > 0) {
        res.setHeader('set-cookie', setCookies);
      }

      const outBuf = Buffer.from(await webRes.arrayBuffer());
      res.end(outBuf);
    } catch (err) {
      if (err instanceof LocalBodyTooLargeError) {
        res.statusCode = 413;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(JSON.stringify({ error: 'payload_too_large', message: err.message }));
        return;
      }
      res.statusCode = 500;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(
        JSON.stringify({
          error: 'local_server_error',
          message: redactSecrets(err instanceof Error ? err.message : String(err)),
        }),
      );
    }
  });

  server.listen(PORT, HOST, () => {
    console.log(`NHI-as-Code local Worker server listening on ${BASE_URL}`);
    console.log(`  Landing & Scanner:   ${BASE_URL}/`);
    console.log(`  Security Model:      ${BASE_URL}/security`);
    console.log(`  Demo Trust Portal:   ${BASE_URL}/trust/acme-saas`);
    console.log(`  Demo Trust Badge:    ${BASE_URL}/badge/acme-saas.svg`);
    console.log(`  API Health:          ${BASE_URL}/api/health`);
    console.log(`  Public Ed25519 JWKS: ${BASE_URL}/.well-known/nhi-jwks.json`);
    console.log(`  Admin Console:       ${BASE_URL}/admin`);
    if (hasExternalAdminToken) {
      console.log('  Admin Token:         (configured via ADMIN_DASHBOARD_TOKEN env var; not printed)');
    } else {
      console.log(`  Ephemeral Admin Key: ${env.ADMIN_DASHBOARD_TOKEN}`);
    }
    if (demoKey) {
      console.log(`  Demo Org API Key:    ${demoKey}`);
    }
  });

  const shutdown = () => {
    if (typeof server.closeAllConnections === 'function') {
      server.closeAllConnections();
    }
    server.close(() => {
      if (typeof local?.close === 'function') {
        local.close();
      } else if (typeof env.DB?.close === 'function') {
        env.DB.close();
      }
      process.exit(0);
    });
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main().catch((err) => {
  console.error('Failed to start NHI-as-Code local server:', redactSecrets(err instanceof Error ? err.message : String(err)));
  process.exit(1);
});
