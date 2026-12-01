/**
 * Node 22 Built-in `node:sqlite` D1 Adapter, In-Memory R2 Bucket, and Local Seeded Environment.
 *
 * Kept strictly in its own Node-only module (never imported by `packages/worker/src/index.ts`)
 * so `wrangler deploy` never includes `node:sqlite` or `node:fs/promises` in the Worker bundle.
 */

import {
  fingerprintIdentifier,
  generateEd25519KeyPair,
  randomHex,
  sha256Hex,
} from '../../core/src/crypto.ts';
import type { NhiRecord } from '../../core/src/types.ts';
import { scanWorkflowContent } from '../../core/src/workflow-scanner.ts';
import { runScheduled } from './cron.ts';
import {
  createOrgApiKey,
  getOrgById,
  persistInventorySnapshot,
} from './storage.ts';
import type {
  D1LikeDatabase,
  D1PreparedStatementLike,
  D1ResultLike,
  R2LikeBucket,
  R2ListResultLike,
  R2ObjectBodyLike,
  R2PutOptionsLike,
  WorkerEnv,
} from './types.ts';

function normalizeSqlParam(value: unknown): string | number | bigint | Uint8Array | null {
  if (value === undefined || value === null) return null;
  if (typeof value === 'boolean') return value ? 1 : 0;
  if (
    typeof value === 'string' ||
    typeof value === 'number' ||
    typeof value === 'bigint' ||
    value instanceof Uint8Array
  ) {
    return value;
  }
  return String(value);
}

interface SqliteStatementLike {
  get(...params: unknown[]): Record<string, unknown> | undefined;
  all(...params: unknown[]): Array<Record<string, unknown>>;
  run(...params: unknown[]): { changes: number | bigint; lastInsertRowid: number | bigint };
}

interface SqliteDatabaseLike {
  exec(sql: string): void;
  prepare(sql: string): SqliteStatementLike;
  close(): void;
}

class NodeSqlitePreparedStatement implements D1PreparedStatementLike {
  readonly #sqlite: SqliteDatabaseLike;
  readonly #query: string;
  readonly #params: Array<string | number | bigint | Uint8Array | null>;

  constructor(
    sqlite: SqliteDatabaseLike,
    query: string,
    params: Array<string | number | bigint | Uint8Array | null> = [],
  ) {
    this.#sqlite = sqlite;
    this.#query = query;
    this.#params = params;
  }

  bind(...values: unknown[]): D1PreparedStatementLike {
    return new NodeSqlitePreparedStatement(
      this.#sqlite,
      this.#query,
      values.map(normalizeSqlParam),
    );
  }

  async first<T = Record<string, unknown>>(colName?: string): Promise<T | null> {
    const stmt = this.#sqlite.prepare(this.#query);
    const row = stmt.get(...this.#params);
    if (!row) return null;
    if (colName !== undefined) {
      if (!Object.prototype.hasOwnProperty.call(row, colName)) {
        throw new Error(`D1_COLUMN_NOTFOUND: Column "${colName}" not found in result row`);
      }
      return (row[colName] ?? null) as T | null;
    }
    return { ...row } as T;
  }

  async all<T = Record<string, unknown>>(): Promise<D1ResultLike<T>> {
    const start = Date.now();
    const stmt = this.#sqlite.prepare(this.#query);
    const rows = stmt.all(...this.#params).map((r) => ({ ...r }) as T);
    return {
      results: rows,
      success: true,
      meta: { duration: Date.now() - start },
    };
  }

  executeInBatchSync<T = Record<string, unknown>>(): D1ResultLike<T> {
    const start = Date.now();
    const stmt = this.#sqlite.prepare(this.#query);
    const trimmed = this.#query.trim().toUpperCase();
    const returnsRows =
      trimmed.startsWith('SELECT') ||
      trimmed.startsWith('WITH') ||
      trimmed.startsWith('PRAGMA') ||
      /\bRETURNING\b/.test(trimmed);

    if (returnsRows) {
      const rows = stmt.all(...this.#params).map((r) => ({ ...r }) as T);
      return {
        results: rows,
        success: true,
        meta: {
          changes: rows.length,
          duration: Date.now() - start,
        },
      };
    }

    const info = stmt.run(...this.#params);
    return {
      results: [],
      success: true,
      meta: {
        changes: Number(info.changes),
        last_row_id: Number(info.lastInsertRowid),
        duration: Date.now() - start,
      },
    };
  }

  runSync(): D1ResultLike<never> {
    const start = Date.now();
    const stmt = this.#sqlite.prepare(this.#query);
    const info = stmt.run(...this.#params);
    return {
      results: [],
      success: true,
      meta: {
        changes: Number(info.changes),
        last_row_id: Number(info.lastInsertRowid),
        duration: Date.now() - start,
      },
    };
  }

  async run(): Promise<D1ResultLike<never>> {
    return this.runSync();
  }
}

export class NodeSqliteD1Database implements D1LikeDatabase {
  readonly #db: SqliteDatabaseLike;

  constructor(sqliteDb: SqliteDatabaseLike) {
    this.#db = sqliteDb;
    this.#db.exec('PRAGMA foreign_keys = ON;');
  }

  static async open(dbPath = ':memory:'): Promise<NodeSqliteD1Database> {
    const sqliteMod = (await import('node:sqlite')) as unknown as {
      DatabaseSync: new (path: string) => SqliteDatabaseLike;
    };
    return new NodeSqliteD1Database(new sqliteMod.DatabaseSync(dbPath));
  }

  prepare(query: string): D1PreparedStatementLike {
    return new NodeSqlitePreparedStatement(this.#db, query);
  }

  async batch<T = Record<string, unknown>>(
    statements: D1PreparedStatementLike[],
  ): Promise<Array<D1ResultLike<T>>> {
    this.#db.exec('BEGIN');
    try {
      const results: Array<D1ResultLike<T>> = [];
      for (const stmt of statements) {
        const res =
          stmt instanceof NodeSqlitePreparedStatement
            ? stmt.executeInBatchSync<T>()
            : ((await stmt.run()) as unknown as D1ResultLike<T>);
        results.push(res);
      }
      this.#db.exec('COMMIT');
      return results;
    } catch (err) {
      try {
        this.#db.exec('ROLLBACK');
      } catch {
        // ignore
      }
      throw err;
    }
  }

  async exec(query: string): Promise<unknown> {
    this.#db.exec(query);
    return { count: 1 };
  }

  close(): void {
    this.#db.close();
  }
}

interface StoredR2Entry {
  readonly bytes: Uint8Array;
  readonly etag: string;
  readonly httpMetadata?: Readonly<Record<string, string>>;
}

export class MemoryR2Bucket implements R2LikeBucket {
  readonly #store = new Map<string, StoredR2Entry>();

  async put(
    key: string,
    value: string | ArrayBuffer | Uint8Array,
    options?: R2PutOptionsLike,
  ): Promise<unknown> {
    const bytes =
      typeof value === 'string'
        ? new TextEncoder().encode(value)
        : value instanceof Uint8Array
          ? new Uint8Array(value)
          : new Uint8Array(value);
    const etag = sha256Hex(bytes).slice(0, 32);
    this.#store.set(key, { bytes, etag, httpMetadata: options?.httpMetadata });
    return { key, size: bytes.byteLength, etag };
  }

  async get(key: string): Promise<R2ObjectBodyLike | null> {
    const entry = this.#store.get(key);
    if (!entry) return null;
    return {
      key,
      size: entry.bytes.byteLength,
      etag: entry.etag,
      httpMetadata: entry.httpMetadata,
      async text(): Promise<string> {
        return new TextDecoder().decode(entry.bytes);
      },
      async json<T = unknown>(): Promise<T> {
        return JSON.parse(new TextDecoder().decode(entry.bytes)) as T;
      },
      async arrayBuffer(): Promise<ArrayBuffer> {
        const copy = new Uint8Array(new ArrayBuffer(entry.bytes.byteLength));
        copy.set(entry.bytes);
        return copy.buffer;
      },
    };
  }

  async delete(key: string | string[]): Promise<void> {
    const keys = Array.isArray(key) ? key : [key];
    for (const k of keys) {
      this.#store.delete(k);
    }
  }

  async list(options?: { readonly prefix?: string; readonly limit?: number }): Promise<R2ListResultLike> {
    const prefix = options?.prefix ?? '';
    const limit = options?.limit ?? 1000;
    const objects: Array<{ readonly key: string; readonly size: number }> = [];
    for (const [k, v] of this.#store.entries()) {
      if (prefix && !k.startsWith(prefix)) continue;
      objects.push({ key: k, size: v.bytes.byteLength });
      if (objects.length >= limit) break;
    }
    return { objects, truncated: false };
  }
}

export interface CreateLocalEnvOptions {
  readonly dbPath?: string;
  readonly seedDemo?: boolean;
  readonly adminToken?: string;
  readonly baseUrl?: string;
  readonly enableX402?: boolean;
  readonly githubWebhookSecret?: string;
  readonly polarWebhookSecret?: string;
}

export interface LocalEnvHandle {
  readonly env: WorkerEnv;
  readonly db: NodeSqliteD1Database;
  readonly demoOrgApiKey: string;
  readonly close: () => void;
}

export async function createLocalEnv(
  options: CreateLocalEnvOptions = {},
): Promise<LocalEnvHandle> {
  const db = await NodeSqliteD1Database.open(options.dbPath ?? ':memory:');
  const fsMod = await import('node:fs/promises');
  const pathMod = await import('node:path');
  const urlMod = await import('node:url');

  const migrationsDir = pathMod.resolve(
    pathMod.dirname(urlMod.fileURLToPath(import.meta.url)),
    '../../../migrations',
  );
  const migrationFiles = (await fsMod.readdir(migrationsDir))
    .filter((f) => f.endsWith('.sql'))
    .sort();
  for (const file of migrationFiles) {
    const migrationSql = await fsMod.readFile(pathMod.join(migrationsDir, file), 'utf8');
    // Match Cloudflare D1's migration runner, which executes each migration file inside a transaction
    // so `PRAGMA defer_foreign_keys = ON` defers FK checks until commit.
    await db.exec(`BEGIN;\n${migrationSql}\nCOMMIT;`);
  }

  const artifacts = new MemoryR2Bucket();
  const keyPair = await generateEd25519KeyPair('nhi-local');
  const adminToken = options.adminToken ?? `nhi_admin_local_${randomHex(20)}`;
  const salt = `local_salt_${randomHex(16)}`;

  const env: WorkerEnv = {
    DB: db,
    ARTIFACTS: artifacts,
    APP_BASE_URL: options.baseUrl ?? 'http://127.0.0.1:8788',
    PUBLIC_SHOWCASE_ORG_SLUG: options.seedDemo !== false ? 'acme-saas' : '',
    ALERT_FROM_EMAIL: 'alerts@nhiascode.dev',
    OWNER_ALERT_EMAIL: 'security@nhiascode.dev',
    GITHUB_APP_INSTALL_URL: 'https://github.com/apps/nhi-as-code/installations/new',
    POLAR_STARTER_CHECKOUT_URL: 'https://buy.polar.sh/placeholder-starter-49',
    POLAR_TEAM_CHECKOUT_URL: 'https://buy.polar.sh/placeholder-team-249',
    POLAR_GROWTH_CHECKOUT_URL: 'https://buy.polar.sh/placeholder-growth-599',
    POLAR_SCALE_CHECKOUT_URL: 'https://buy.polar.sh/placeholder-scale-1299',
    POLAR_STARTER_PRODUCT_ID: 'prod_local_starter_49',
    POLAR_TEAM_PRODUCT_ID: 'prod_local_team_249',
    POLAR_GROWTH_PRODUCT_ID: 'prod_local_growth_599',
    POLAR_SCALE_PRODUCT_ID: 'prod_local_scale_1299',
    ED25519_KEY_ID: keyPair.keyId,
    ED25519_PRIVATE_KEY_JWK: JSON.stringify(keyPair.privateKeyJwk),
    ED25519_PUBLIC_KEY_JWK: JSON.stringify(keyPair.publicKeyJwk),
    GITHUB_WEBHOOK_SECRET: options.githubWebhookSecret ?? `gh_whsec_${randomHex(16)}`,
    POLAR_WEBHOOK_SECRET: options.polarWebhookSecret ?? `polar_whsec_${randomHex(16)}`,
    ADMIN_DASHBOARD_TOKEN: adminToken,
    ORG_FINGERPRINT_SALT: salt,
    ENABLE_X402: options.enableX402 ? 'true' : 'false',
    RATE_LIMIT_MAX_PER_MIN: '120',
  };

  let demoOrgApiKey = '';

  if (options.seedDemo !== false) {
    const nowIso = new Date().toISOString();
    const recentIso = new Date(Date.now() - 2 * 86_400_000).toISOString();
    const oldIso = new Date(Date.now() - 240 * 86_400_000).toISOString();

    // 1. Seed `acme-saas`: verified clean, OIDC migrated, public trust page enabled
    await db
      .prepare(
        `INSERT INTO orgs (id, slug, name, plan_tier, policy_json, trust_badge_public, security_email, active, created_at, updated_at)
         VALUES (?, ?, ?, ?, '{}', 1, ?, 1, ?, ?)`,
      )
      .bind('org_acme_saas', 'acme-saas', 'Acme SaaS Inc.', 'growth', 'security@acme-saas.example', nowIso, nowIso)
      .run();

    await db
      .prepare(
        `INSERT INTO github_installations (
           id, org_id, external_installation_id, account_login, account_type,
           repository_selection, permissions_json, active, created_at, updated_at
         ) VALUES (?, ?, ?, ?, 'Organization', 'selected', ?, 1, ?, ?)`,
      )
      .bind(
        'ghi_acme_01',
        'org_acme_saas',
        '987654321',
        'acme-saas',
        JSON.stringify({ contents: 'write', pull_requests: 'write' }),
        nowIso,
        nowIso,
      )
      .run();

    const acmeKey = await createOrgApiKey(db, {
      orgId: 'org_acme_saas',
      label: 'Acme CI Production Key',
      createdBy: 'seed',
      pepper: env.API_KEY_PEPPER,
    });
    demoOrgApiKey = acmeKey.rawKey;

    const acmeOrg = (await getOrgById(db, 'org_acme_saas'))!;
    const acmeIdentities: NhiRecord[] = [
      {
        id: 'acme-aws-oidc-prod',
        orgId: acmeOrg.id,
        provider: 'aws_iam',
        kind: 'aws_oidc_role',
        fingerprintHmac: await fingerprintIdentifier(salt, 'aws_iam:role/acme-deploy-oidc'),
        displayLabel: 'role/acme-deploy-oidc',
        repository: 'acme-saas/core-api',
        environment: 'production',
        ownerHandle: 'platform-sec',
        ownerActive: true,
        isStaticKey: false,
        isShortLived: true,
        privilegeLevel: 'write',
        scopes: ['s3:PutObject', 'ecs:UpdateService'],
        createdAt: recentIso,
        lastUsedAt: nowIso,
      },
      {
        id: 'acme-gh-app-release',
        orgId: acmeOrg.id,
        provider: 'github',
        kind: 'github_app_installation',
        fingerprintHmac: await fingerprintIdentifier(salt, 'github:app/acme-release-bot'),
        displayLabel: 'app/acme-release-bot',
        repository: 'acme-saas/core-api',
        ownerHandle: 'release-eng',
        ownerActive: true,
        isStaticKey: false,
        isShortLived: true,
        privilegeLevel: 'write',
        scopes: ['contents:read', 'pull_requests:write'],
        createdAt: recentIso,
        lastUsedAt: nowIso,
      },
    ];

    await persistInventorySnapshot(env, {
      org: acmeOrg,
      source: 'github_action',
      identities: acmeIdentities,
      workflowFindings: [],
      actorType: 'system',
      actorId: 'seed',
      now: nowIso,
    });

    // 2. Seed `legacy-fintech`: GhostAction critical findings, static AWS key + offboarded PAT
    await db
      .prepare(
        `INSERT INTO orgs (id, slug, name, plan_tier, policy_json, trust_badge_public, security_email, active, created_at, updated_at)
         VALUES (?, ?, ?, ?, '{}', 0, ?, 1, ?, ?)`,
      )
      .bind('org_legacy_fintech', 'legacy-fintech', 'Legacy FinTech Corp', 'team', 'secops@legacy-fintech.example', nowIso, nowIso)
      .run();

    const legacyOrg = (await getOrgById(db, 'org_legacy_fintech'))!;
    const legacyIdentities: NhiRecord[] = [
      {
        id: 'legacy-aws-admin-key',
        orgId: legacyOrg.id,
        provider: 'aws_iam',
        kind: 'aws_iam_access_key',
        fingerprintHmac: await fingerprintIdentifier(salt, 'aws_iam:key/legacy-ci-deployer'),
        displayLabel: 'iam-user/legacy-ci-deployer',
        keyPrefix: 'AKIA****',
        repository: 'legacy-fintech/payments-core',
        ownerHandle: 'former-devops',
        ownerEmail: 'former-devops@legacy-fintech.example',
        ownerActive: false,
        isStaticKey: true,
        isShortLived: false,
        privilegeLevel: 'admin',
        scopes: ['AdministratorAccess'],
        createdAt: oldIso,
        lastUsedAt: recentIso,
      },
      {
        id: 'legacy-gh-pat-offboarded',
        orgId: legacyOrg.id,
        provider: 'github',
        kind: 'github_pat_classic',
        fingerprintHmac: await fingerprintIdentifier(salt, 'github:pat/former-devops-release'),
        displayLabel: 'pat/former-devops-release',
        keyPrefix: 'ghp_****',
        repository: 'legacy-fintech/payments-core',
        ownerHandle: 'former-devops',
        ownerEmail: 'former-devops@legacy-fintech.example',
        ownerActive: false,
        isStaticKey: true,
        isShortLived: false,
        privilegeLevel: 'wildcard',
        scopes: ['repo', 'workflow', 'admin:org'],
        createdAt: oldIso,
        lastUsedAt: oldIso,
      },
    ];

    const vulnerableWorkflow = [
      'name: Legacy Payments Deploy',
      'on: push',
      'jobs:',
      '  deploy:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - uses: actions/checkout@v4',
      '      - uses: aws-actions/configure-aws-credentials@v4',
      '        with:',
      '          aws-access-key-id: ${{ secrets.AWS_ACCESS_KEY_ID }}',
      '          aws-secret-access-key: ${{ secrets.AWS_SECRET_ACCESS_KEY }}',
      '          aws-region: us-east-1',
    ].join('\n');
    const legacyWfFindings = scanWorkflowContent('.github/workflows/deploy.yml', vulnerableWorkflow);

    await persistInventorySnapshot(env, {
      org: legacyOrg,
      source: 'cli',
      identities: legacyIdentities,
      workflowFindings: legacyWfFindings,
      actorType: 'system',
      actorId: 'seed',
      now: nowIso,
    });

    // Run initial synthetic canary so /api/health and /admin show live green telemetry
    await runScheduled('0 3 * * *', env);
  }

  return {
    env,
    db,
    demoOrgApiKey,
    close: () => db.close(),
  };
}
