import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  evaluatePolicies,
  generateEd25519KeyPair,
  generateEvidenceBundle,
  signCanonicalPayload,
} from '../../core/src/index.ts';
// @ts-expect-error ESM script module without .d.ts
import { analyzeSourceInvariants } from '../../../scripts/build-worker.mjs';
// @ts-expect-error ESM script module without .d.ts
import { rewriteImportsInJs } from '../../../scripts/build-dist.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '../../..');

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe('SEC-16: Lexer-based build-worker.mjs static invariant gate', () => {
  it('does not desync on regex literals containing quotes (e.g. /[\\s:="\\\']/) and catches subsequent forbidden calls', () => {
    const code = [
      `const re = /(?:aws_secret_access_key)[\\s:="']{1,12}([A-Za-z0-9/+=]{40})/i;`,
      `const x = eval('1 + 1');`,
    ].join('\n');

    const violations: string[] = analyzeSourceInvariants(code, 'packages/core/src/example.ts');
    assert.ok(
      violations.some((v) => v.includes('eval() is forbidden')),
      `Expected eval() detection after quote-containing regex, got: ${JSON.stringify(violations)}`,
    );
  });

  it('preserves and flags executable code inside nested ${...} template expressions while ignoring static template text', () => {
    const clean = [
      'const doc = `Never call eval("x") or new Function("x") or process.getBuiltinModule("fs")`;',
      'const msg = "Also ignore eval() and require() inside strings";',
      '// And ignore eval() and import "evil" in comments',
      '/* block eval() new Function() */',
    ].join('\n');
    assert.deepEqual(analyzeSourceInvariants(clean, 'packages/core/src/clean.ts'), []);

    const evilTemplate = 'const s = `prefix ${`nested ${eval("pwn")} ${new Function("return 1")()}`} suffix`;';
    const violations: string[] = analyzeSourceInvariants(evilTemplate, 'packages/core/src/evil.ts');
    assert.ok(violations.some((v) => v.includes('eval() is forbidden')));
    assert.ok(violations.some((v) => v.includes('Function() constructor is forbidden')));
  });

  it('catches flexible-whitespace/newline/comment imports, process.getBuiltinModule, and non-literal dynamic import()', () => {
    const cases: Array<[string, RegExp]> = [
      [`import*as x from'evil-pkg';`, /external package import "evil-pkg"/],
      [`import x from\n'evil-pkg';`, /external package import "evil-pkg"/],
      [`import /* c */ { a } /* c */ from /* c */ "evil-pkg";`, /external package import "evil-pkg"/],
      [`export*from'evil-pkg';`, /external package import "evil-pkg"/],
      [`import'evil-pkg';`, /external package import "evil-pkg"/],
      [`import 'node:child_process';`, /shell execution module "node:child_process"/],
      [`const cp = process.getBuiltinModule('node:child_process');`, /getBuiltinModule is forbidden/],
      [`const fn = process['getBuiltinModule'];`, /getBuiltinModule is forbidden/],
      [`const m = await import(dynamicName);`, /non-literal dynamic import/],
      ['const m = await import(`./${name}`);', /non-literal dynamic import/],
      [`const x = ev\\u0061l('1');`, /eval\(\) is forbidden/],
    ];

    for (const [snippet, expected] of cases) {
      const violations: string[] = analyzeSourceInvariants(snippet, 'packages/cli/dist/index.mjs');
      assert.ok(
        violations.some((v) => expected.test(v)),
        `Expected ${expected} for snippet ${JSON.stringify(snippet)}, got: ${JSON.stringify(violations)}`,
      );
    }

    // Literal allowed dynamic import('node:fs') must pass
    const allowedDyn = `const fsMod = await import('node:fs/promises');`;
    assert.deepEqual(analyzeSourceInvariants(allowedDyn, 'packages/worker/src/ok.ts'), []);
  });
});

describe('SEC-45: build-dist.mjs lexer rewriter, deploy.sh, push-secrets.sh, wrangler.toml & .env.example', () => {
  it('build-dist.mjs rewrites real ESM imports/exports without corrupting strings, comments, templates, or regexes', () => {
    const input = [
      `import { foo } from '../../core/src/index.ts';`,
      `import './side-effect.ts';`,
      `export * from './helper.ts';`,
      `const mod = await import('../../core/src/crypto.ts');`,
      `// comment: import { x } from '../../core/src/fake.ts';`,
      `const str1 = "example: from '../../core/src/index.ts' and import('./foo.ts')";`,
      `const str2 = 'import "./bar.ts"';`,
      'const tpl = `from \'../../core/src/index.ts\'`;',
      `const re = /from '\\.\\/local\\.ts'/;`,
    ].join('\n');

    const output: string = rewriteImportsInJs(input, 0, false);
    assert.ok(output.includes(`import { foo } from './core/index.mjs';`));
    assert.ok(output.includes(`import './side-effect.mjs';`));
    assert.ok(output.includes(`export * from './helper.mjs';`));
    assert.ok(output.includes(`const mod = await import('./core/crypto.mjs');`));
    // Non-import literals and comments MUST remain untouched
    assert.ok(output.includes(`// comment: import { x } from '../../core/src/fake.ts';`));
    assert.ok(output.includes(`const str1 = "example: from '../../core/src/index.ts' and import('./foo.ts')";`));
    assert.ok(output.includes(`const str2 = 'import "./bar.ts"';`));
    assert.ok(output.includes('const tpl = `from \'../../core/src/index.ts\'`;'));
    assert.ok(output.includes(`const re = /from '\\.\\/local\\.ts'/;`));
  });

  it('deploy.sh ignores comment lines, enforces non-zero UUID database_id, and blocks placeholder-* and replace-with-* Polar URLs', () => {
    const tmpDir = makeTempDir('nhi-deploy-check-');
    const deployScript = path.join(ROOT_DIR, 'scripts', 'deploy.sh');
    const runCheck = (toml: string): { ok: boolean; out: string } => {
      const f = path.join(tmpDir, `wrangler-${Math.random().toString(16).slice(2)}.toml`);
      fs.writeFileSync(f, toml, 'utf8');
      try {
        const out = execFileSync('bash', [deployScript, '--check-config', f], {
          cwd: ROOT_DIR,
          encoding: 'utf8',
          stdio: 'pipe',
        });
        return { ok: true, out };
      } catch (err) {
        const e = err as { stdout?: string; stderr?: string };
        return { ok: false, out: `${e.stdout ?? ''}${e.stderr ?? ''}` };
      }
    };

    try {
      // Valid config WITH comments mentioning placeholder values MUST PASS
      const validWithComments = [
        '# Replace 00000000-0000-0000-0000-000000000000 before deploy',
        'database_id = "12345678-1234-4123-8123-123456789abc"',
        '# Replace placeholder- and replace-with- Polar URLs',
        'POLAR_TEAM_CHECKOUT_URL = "https://buy.polar.sh/live-team-249"',
        'POLAR_GROWTH_CHECKOUT_URL = "https://buy.polar.sh/live-growth-599"',
        'POLAR_SCALE_CHECKOUT_URL = "https://buy.polar.sh/live-scale-1299"',
      ].join('\n');
      const okRes = runCheck(validWithComments);
      assert.equal(okRes.ok, true, `Valid config with comments should pass, got: ${okRes.out}`);

      // Zero UUID MUST FAIL
      assert.equal(
        runCheck(validWithComments.replace('12345678-1234-4123-8123-123456789abc', '00000000-0000-0000-0000-000000000000')).ok,
        false,
      );
      // Empty database_id MUST FAIL
      assert.equal(runCheck(validWithComments.replace('12345678-1234-4123-8123-123456789abc', '')).ok, false);
      // placeholder-* Polar URL MUST FAIL
      assert.equal(
        runCheck(validWithComments.replace('https://buy.polar.sh/live-team-249', 'https://buy.polar.sh/placeholder-team-249')).ok,
        false,
      );
      // replace-with-* Polar URL MUST FAIL
      assert.equal(
        runCheck(validWithComments.replace('https://buy.polar.sh/live-growth-599', 'https://buy.polar.sh/replace-with-growth')).ok,
        false,
      );
      // Plain HTTP Polar URL MUST FAIL
      assert.equal(
        runCheck(validWithComments.replace('https://buy.polar.sh/live-scale-1299', 'http://buy.polar.sh/live-scale-1299')).ok,
        false,
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('push-secrets.sh uses `cat --` and allowlists OAuth & Polar checkout secrets; wrangler.toml & .env.example declare them', () => {
    const pushSecrets = fs.readFileSync(path.join(ROOT_DIR, 'scripts', 'push-secrets.sh'), 'utf8');
    assert.ok(!/cat "\$expanded_path"/.test(pushSecrets), 'push-secrets.sh must use `cat -- "$expanded_path"`');
    assert.ok(pushSecrets.includes('cat -- "$expanded_path"'));
    for (const secret of ['GITHUB_OAUTH_CLIENT_ID', 'GITHUB_OAUTH_CLIENT_SECRET', 'POLAR_CHECKOUT_SIGNING_SECRET']) {
      assert.ok(pushSecrets.includes(`"${secret}"`), `push-secrets.sh SECRETS must include ${secret}`);
    }

    const wranglerToml = fs.readFileSync(path.join(ROOT_DIR, 'wrangler.toml'), 'utf8');
    assert.match(wranglerToml, /SECURITY_TXT_EXPIRES\s*=\s*"2027-11-01T00:00:00Z"/);
    for (const secret of ['GITHUB_OAUTH_CLIENT_ID', 'GITHUB_OAUTH_CLIENT_SECRET', 'POLAR_CHECKOUT_SIGNING_SECRET']) {
      assert.ok(wranglerToml.includes(secret), `wrangler.toml must document ${secret}`);
    }

    const envExample = fs.readFileSync(path.join(ROOT_DIR, '.env.example'), 'utf8');
    assert.ok(envExample.includes('SECURITY_TXT_EXPIRES='));
    for (const secret of ['GITHUB_OAUTH_CLIENT_ID=', 'GITHUB_OAUTH_CLIENT_SECRET=', 'POLAR_CHECKOUT_SIGNING_SECRET=']) {
      assert.ok(envExample.includes(secret), `.env.example must include ${secret}`);
    }
  });
});

describe('SEC-46: SECURITY.md offline verify-evidence.mjs & aligned security docs', () => {
  it('extracted SECURITY.md verify-evidence.mjs passes valid bundles and rejects missing keyId or mismatched report.orgId', async () => {
    const securityMd = fs.readFileSync(path.join(ROOT_DIR, 'SECURITY.md'), 'utf8');
    const codeMatch = /```javascript\n([\s\S]*?)\n```/.exec(securityMd);
    assert.ok(codeMatch, 'Expected verify-evidence.mjs javascript snippet in SECURITY.md');
    const verifierCode = codeMatch[1]!;

    const tmpDir = makeTempDir('nhi-sec46-verify-');
    try {
      const scriptPath = path.join(tmpDir, 'verify-evidence.mjs');
      fs.writeFileSync(scriptPath, verifierCode, 'utf8');

      const kp = await generateEd25519KeyPair('nhi-test-k1');
      const report = evaluatePolicies({ orgId: 'acme-saas', identities: [], filesScanned: 1 });
      const validBundle = await generateEvidenceBundle({
        bundleId: 'ev-sec46-1',
        orgId: 'acme-saas',
        orgName: 'Acme SaaS',
        periodStart: '2026-10-01T00:00:00.000Z',
        periodEnd: '2026-11-27T00:00:00.000Z',
        report,
        privateKeyJwk: kp.privateKeyJwk,
        keyId: kp.keyId,
      });

      const jwksPath = path.join(tmpDir, 'jwks.json');
      const keylessJwkPath = path.join(tmpDir, 'keyless-jwk.json');
      const validBundlePath = path.join(tmpDir, 'valid.json');
      fs.writeFileSync(jwksPath, JSON.stringify({ keys: [{ ...kp.publicKeyJwk, kid: kp.keyId }] }), 'utf8');
      fs.writeFileSync(keylessJwkPath, JSON.stringify({ kty: 'OKP', crv: 'Ed25519', x: kp.publicKeyJwk.x }), 'utf8');
      fs.writeFileSync(validBundlePath, JSON.stringify(validBundle), 'utf8');

      // 1. Valid bundle MUST PASS
      const passOut = execFileSync(process.execPath, [scriptPath, validBundlePath, jwksPath], {
        encoding: 'utf8',
        stdio: 'pipe',
      });
      assert.match(passOut, /^PASS:/);

      // 2. Bundle with missing/undefined keyId against keyless JWK MUST FAIL (SEC-46)
      const noKeyIdBundle = structuredClone(validBundle) as unknown as Record<string, unknown>;
      delete noKeyIdBundle.keyId;
      delete (noKeyIdBundle.payload as Record<string, unknown>).keyId;
      const noKeyIdPath = path.join(tmpDir, 'no-keyid.json');
      fs.writeFileSync(noKeyIdPath, JSON.stringify(noKeyIdBundle), 'utf8');
      assert.throws(
        () => execFileSync(process.execPath, [scriptPath, noKeyIdPath, keylessJwkPath], { encoding: 'utf8', stdio: 'pipe' }),
        /Missing or empty bundle\.keyId/,
      );

      // 3. Signed bundle where payload.report.orgId !== payload.orgId MUST FAIL (SEC-46)
      const mismatchedPayload = structuredClone(validBundle.payload) as unknown as {
        orgId: string;
        report: { orgId: string };
      };
      mismatchedPayload.report.orgId = 'victim-org';
      const resigned = await signCanonicalPayload(mismatchedPayload, kp.privateKeyJwk, kp.keyId);
      const mismatchedBundle = {
        ...validBundle,
        payload: mismatchedPayload,
        digestSha256: resigned.digestSha256,
        signatureB64Url: resigned.signatureB64Url,
      };
      const mismatchedPath = path.join(tmpDir, 'mismatched-org.json');
      fs.writeFileSync(mismatchedPath, JSON.stringify(mismatchedBundle), 'utf8');
      assert.throws(
        () => execFileSync(process.execPath, [scriptPath, mismatchedPath, jwksPath], { encoding: 'utf8', stdio: 'pipe' }),
        /payload\.report\.orgId does not match payload\.orgId/,
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('aligns SECURITY.md, docs/THREAT_MODEL.md, docs/SECURITY_ASSURANCE.md, and HUMAN_LAUNCH_CHECKLIST.md', () => {
    const securityMd = fs.readFileSync(path.join(ROOT_DIR, 'SECURITY.md'), 'utf8');
    const threatModel = fs.readFileSync(path.join(ROOT_DIR, 'docs', 'THREAT_MODEL.md'), 'utf8');
    const assurance = fs.readFileSync(path.join(ROOT_DIR, 'docs', 'SECURITY_ASSURANCE.md'), 'utf8');
    const checklist = fs.readFileSync(path.join(ROOT_DIR, 'HUMAN_LAUNCH_CHECKLIST.md'), 'utf8');

    assert.ok(securityMd.includes('zero disk reads'));
    assert.ok(securityMd.includes('1–10 MiB'));
    assert.ok(threatModel.includes('zero disk reads'));
    assert.ok(threatModel.includes('external CI/dev type-checking tool'));
    assert.ok(assurance.includes('GITHUB_OAUTH_CLIENT_ID'));
    assert.ok(assurance.includes('POLAR_CHECKOUT_SIGNING_SECRET'));
    assert.ok(checklist.includes('GITHUB_OAUTH_CLIENT_ID'));
    assert.ok(checklist.includes('GITHUB_OAUTH_CLIENT_SECRET'));
    assert.ok(checklist.includes('POLAR_CHECKOUT_SIGNING_SECRET'));
  });
});
