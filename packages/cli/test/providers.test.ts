import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import { assertZeroRawSecrets, evaluatePolicies } from '../../core/src/index.ts';
import {
  analyzeAssumeRolePolicy,
  collectAnthropicIdentities,
  collectAwsIamIdentities,
  collectCloudflareIdentities,
  collectGitHubIdentities,
  collectGoogleWorkspaceIdentities,
  collectOpenAiIdentities,
  collectStripeIdentities,
  resolveIamSigningRegion,
  safeProviderFetch,
} from '../src/providers/index.ts';

async function withMockServer(
  handler: (req: http.IncomingMessage, res: http.ServerResponse) => void,
  fn: (baseUrl: string) => Promise<void>,
): Promise<void> {
  const server = http.createServer(handler);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  try {
    await fn(baseUrl);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

test('CR-15 & CR-19: AWS IAM signing region always uses us-east-1 for global IAM and open OIDC trust policies are flagged wildcard', () => {
  // CR-15: Commercial global IAM ignores AWS_REGION=us-west-2
  assert.equal(resolveIamSigningRegion('https://iam.amazonaws.com/', undefined, 'us-west-2'), 'us-east-1');
  assert.equal(resolveIamSigningRegion('https://iam.amazonaws.com/', 'eu-central-1', 'us-west-2'), 'us-east-1');
  assert.equal(resolveIamSigningRegion('https://iam.us-gov.amazonaws.com/', undefined, 'us-gov-east-1'), 'us-gov-west-1');
  assert.equal(resolveIamSigningRegion('https://iam.amazonaws.cn/', undefined, 'cn-northwest-1'), 'cn-north-1');
  assert.equal(resolveIamSigningRegion('http://127.0.0.1:9000/', 'ap-southeast-1', 'us-west-2'), 'ap-southeast-1');

  // CR-19: OIDC role trusting GitHub with NO sub condition at all MUST be flagged wildcard!
  const noSubDoc = encodeURIComponent(
    JSON.stringify({
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { Federated: 'arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com' },
          Action: 'sts:AssumeRoleWithWebIdentity',
          Condition: {
            StringEquals: { 'token.actions.githubusercontent.com:aud': 'sts.amazonaws.com' },
          },
        },
      ],
    }),
  );
  const noSubAnalysis = analyzeAssumeRolePolicy(noSubDoc);
  assert.equal(noSubAnalysis.isGitHubOidc, true);
  assert.equal(noSubAnalysis.hasWildcardSub, true);

  // CR-19: OIDC role missing aud: sts.amazonaws.com MUST be flagged wildcard!
  const noAudDoc = encodeURIComponent(
    JSON.stringify({
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { Federated: 'arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com' },
          Action: 'sts:AssumeRoleWithWebIdentity',
          Condition: {
            StringEquals: { 'token.actions.githubusercontent.com:sub': 'repo:acme/app:ref:refs/heads/main' },
          },
        },
      ],
    }),
  );
  const noAudAnalysis = analyzeAssumeRolePolicy(noAudDoc);
  assert.equal(noAudAnalysis.isGitHubOidc, true);
  assert.equal(noAudAnalysis.hasStsAud, false);
  assert.equal(noAudAnalysis.hasWildcardSub, true);

  // CR-19: Deny statements must NOT be treated as GitHub OIDC Allow trust
  const denyOnlyDoc = encodeURIComponent(
    JSON.stringify({
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Deny',
          Principal: { Federated: 'arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com' },
          Action: 'sts:AssumeRoleWithWebIdentity',
        },
      ],
    }),
  );
  assert.equal(analyzeAssumeRolePolicy(denyOnlyDoc).isGitHubOidc, false);
});

test('AWS IAM collector paginates via Marker, uses POST SigV4, separates credentialStatus, and leaks zero secrets', async () => {
  const syntheticAccessKey = 'AKIAIOSFODNN7EXAMPLE';
  const syntheticSecret = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY';
  const userKey1 = 'AKIA1234567890ABCDEF';
  const userKey2 = 'AKIA9876543210FEDCBA';

  const seenActions: string[] = [];

  await withMockServer(
    (req, res) => {
      assert.equal(req.method, 'POST');
      assert.equal((req.url ?? '').includes('AccessKeyId'), false);
      assert.ok(req.headers['authorization']?.startsWith('AWS4-HMAC-SHA256 '));
      assert.ok(req.headers['x-amz-date']);

      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const form = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
        const action = form.get('Action') ?? '';
        const marker = form.get('Marker');
        seenActions.push(marker ? `${action}:page2` : action);

        res.writeHead(200, { 'content-type': 'text/xml' });
        if (action === 'ListOpenIDConnectProviders') {
          res.end(`<ListOpenIDConnectProvidersResponse><ListOpenIDConnectProvidersResult><OpenIDConnectProviderList>
            <member><Arn>arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com</Arn></member>
          </OpenIDConnectProviderList></ListOpenIDConnectProvidersResult></ListOpenIDConnectProvidersResponse>`);
        } else if (action === 'ListUsers' && !marker) {
          res.end(`<ListUsersResponse><ListUsersResult><Users>
            <member><UserName>ci-admin-bot</UserName><CreateDate>2025-01-10T00:00:00Z</CreateDate></member>
          </Users><IsTruncated>true</IsTruncated><Marker>m-page-2</Marker></ListUsersResult></ListUsersResponse>`);
        } else if (action === 'ListUsers' && marker === 'm-page-2') {
          res.end(`<ListUsersResponse><ListUsersResult><Users>
            <member><UserName>disabled-legacy-bot</UserName><CreateDate>2024-01-10T00:00:00Z</CreateDate></member>
          </Users><IsTruncated>false</IsTruncated></ListUsersResult></ListUsersResponse>`);
        } else if (action === 'ListAccessKeys') {
          const u = form.get('UserName');
          if (u === 'ci-admin-bot') {
            res.end(`<ListAccessKeysResponse><ListAccessKeysResult><AccessKeyMetadata>
              <member><UserName>ci-admin-bot</UserName><AccessKeyId>${userKey1}</AccessKeyId><Status>Active</Status><CreateDate>2025-02-01T00:00:00Z</CreateDate></member>
            </AccessKeyMetadata><IsTruncated>false</IsTruncated></ListAccessKeysResult></ListAccessKeysResponse>`);
          } else {
            res.end(`<ListAccessKeysResponse><ListAccessKeysResult><AccessKeyMetadata>
              <member><UserName>disabled-legacy-bot</UserName><AccessKeyId>${userKey2}</AccessKeyId><Status>Inactive</Status><CreateDate>2024-02-01T00:00:00Z</CreateDate></member>
            </AccessKeyMetadata><IsTruncated>false</IsTruncated></ListAccessKeysResult></ListAccessKeysResponse>`);
          }
        } else if (action === 'GetAccessKeyLastUsed') {
          res.end(`<GetAccessKeyLastUsedResponse><GetAccessKeyLastUsedResult><AccessKeyLastUsed>
            <LastUsedDate>2026-11-20T12:00:00Z</LastUsedDate><ServiceName>s3</ServiceName>
          </AccessKeyLastUsed></GetAccessKeyLastUsedResult></GetAccessKeyLastUsedResponse>`);
        } else if (action === 'ListRoles') {
          const policyDoc = encodeURIComponent(
            JSON.stringify({
              Version: '2012-10-17',
              Statement: [
                {
                  Effect: 'Allow',
                  Principal: { Federated: 'arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com' },
                  Action: 'sts:AssumeRoleWithWebIdentity',
                  Condition: {
                    StringEquals: { 'token.actions.githubusercontent.com:aud': 'sts.amazonaws.com' },
                  },
                },
              ],
            }),
          );
          res.end(`<ListRolesResponse><ListRolesResult><Roles>
            <member>
              <RoleName>github-open-oidc-role</RoleName>
              <Arn>arn:aws:iam::123456789012:role/github-open-oidc-role</Arn>
              <CreateDate>2026-01-01T00:00:00Z</CreateDate>
              <AssumeRolePolicyDocument>${policyDoc}</AssumeRolePolicyDocument>
            </member>
          </Roles><IsTruncated>false</IsTruncated></ListRolesResult></ListRolesResponse>`);
        } else {
          res.writeHead(400);
          res.end('Unknown action');
        }
      });
    },
    async (baseUrl) => {
      const result = await collectAwsIamIdentities({
        orgId: 'acme-test',
        accessKeyId: syntheticAccessKey,
        secretAccessKey: syntheticSecret,
        endpoint: baseUrl,
        allowInsecureLocalhost: true,
      });

      assert.equal(result.skipped, false);
      assert.equal(result.warnings.length, 0);
      assert.ok(seenActions.includes('ListUsers:page2'));
      assert.equal(result.identities.length, 3);

      const disabledRec = result.identities.find((r) => r.ownerHandle === 'disabled-legacy-bot');
      assert.ok(disabledRec);
      // CR-21: Inactive IAM key has credentialStatus='disabled' & ownerActive=true (NOT orphaned!)
      assert.equal(disabledRec.credentialStatus, 'disabled');
      assert.equal(disabledRec.ownerActive, true);

      // Verify scoring excludes disabled key from CRITICAL orphaned-owner penalties!
      const report = evaluatePolicies({ orgId: 'acme-test', identities: [disabledRec] });
      assert.equal(report.findings.length, 0);

      const openOidcRole = result.identities.find((r) => r.kind === 'aws_oidc_role');
      assert.ok(openOidcRole);
      assert.equal(openOidcRole.privilegeLevel, 'wildcard');

      assertZeroRawSecrets(result, 'aws-iam-result');
      const serialized = JSON.stringify(result);
      assert.equal(serialized.includes(syntheticAccessKey), false);
      assert.equal(serialized.includes(syntheticSecret), false);
      assert.equal(serialized.includes(userKey1), false);
      assert.equal(serialized.includes(userKey2), false);
    },
  );
});

test('GitHub collector paginates Link headers, enumerates org repos, handles ghs_ App tokens & 403 PAT diagnostic', async () => {
  // 1. GitHub App installation token (`ghs_...`) in org-mode (enumerates /orgs/acme/repos + paginates)
  const ghsToken = 'ghs_1234567890abcdefghijklmnopqrstuvwxyz1234';

  await withMockServer(
    (req, res) => {
      assert.equal(req.headers['authorization'], `Bearer ${ghsToken}`);
      const base = `http://${req.headers.host}`;
      if (req.url === '/orgs/acme/actions/secrets?per_page=100') {
        res.writeHead(200, {
          'content-type': 'application/json',
          link: `<${base}/orgs/acme/actions/secrets?per_page=100&page=2>; rel="next"`,
        });
        res.end(JSON.stringify({
          secrets: [{ name: 'AWS_SECRET_ACCESS_KEY', created_at: '2025-05-01T00:00:00Z', updated_at: '2026-01-01T00:00:00Z', visibility: 'all' }],
        }));
      } else if (req.url === '/orgs/acme/actions/secrets?per_page=100&page=2') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({
          secrets: [{ name: 'CLOUDFLARE_API_TOKEN', created_at: '2025-06-01T00:00:00Z', updated_at: '2026-02-01T00:00:00Z', visibility: 'private' }],
        }));
      } else if (req.url?.startsWith('/orgs/acme/personal-access-tokens')) {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify([
          {
            id: 901,
            owner: { login: 'dev-alice' },
            repository_selection: 'all',
            permissions: { organization: { administration: 'admin' } },
            created_at: '2025-06-01T00:00:00Z',
            token_last_used_at: '2026-11-01T00:00:00Z',
            token_expires_at: '2025-07-01T00:00:00Z',
            token_expired: true,
          },
        ]));
      } else if (req.url?.startsWith('/orgs/acme/installations')) {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({
          installations: [
            {
              id: 77,
              app_slug: 'nhi-remediator',
              repository_selection: 'selected',
              permissions: { contents: 'read', pull_requests: 'write' },
              created_at: '2026-04-01T00:00:00Z',
              updated_at: '2026-05-01T00:00:00Z',
            },
          ],
        }));
      } else if (req.url?.startsWith('/orgs/acme/repos')) {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify([{ full_name: 'acme/api', archived: false }]));
      } else if (req.url?.startsWith('/repos/acme/api/keys')) {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify([
          { id: 42, title: 'legacy-ci-key', read_only: false, created_at: '2025-03-01T00:00:00Z', verified: true },
        ]));
      } else if (req.url?.startsWith('/repos/acme/api/actions/secrets')) {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({
          secrets: [{ name: 'GH_PAT', created_at: '2025-02-01T00:00:00Z', updated_at: '2025-02-01T00:00:00Z' }],
        }));
      } else {
        res.writeHead(404);
        res.end('{}');
      }
    },
    async (baseUrl) => {
      const result = await collectGitHubIdentities({
        orgId: 'acme',
        token: ghsToken,
        githubOrg: 'acme',
        endpoint: baseUrl,
        allowInsecureLocalhost: true,
      });

      assert.equal(result.skipped, false);
      // 2 paginated org secrets + 1 expired PAT + 1 app installation + 1 repo deploy key + 1 repo secret = 6!
      assert.equal(result.identities.length, 6);
      const expiredPat = result.identities.find((r) => r.kind === 'github_pat_fine_grained');
      assert.equal(expiredPat?.credentialStatus, 'expired');
      assert.equal(expiredPat?.ownerActive, true);
      // CR-53: GitHub App installation must NOT map updated_at -> lastUsedAt!
      const appInst = result.identities.find((r) => r.kind === 'github_app_installation');
      assert.equal(appInst?.lastUsedAt, undefined);
      assertZeroRawSecrets(result, 'github-ghs-result');
      assert.equal(JSON.stringify(result).includes(ghsToken), false);
    },
  );

  // 2. CR-18: ghs_ token with no org/repo uses /installation/repositories (NOT /user/repos),
  //    and classic PAT getting 403 on /orgs/{org}/personal-access-tokens gets actionable diagnostic
  const ghpToken = 'ghp_1234567890abcdefghijklmnopqrstuvwxyz1234';
  let sawInstallationRepos = false;
  await withMockServer(
    (req, res) => {
      if (req.url?.startsWith('/installation/repositories')) {
        sawInstallationRepos = true;
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ repositories: [] }));
      } else if (req.url?.startsWith('/orgs/acme/personal-access-tokens')) {
        res.writeHead(403, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ message: 'Resource not accessible by personal access token' }));
      } else {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(req.url?.includes('secrets') ? JSON.stringify({ secrets: [] }) : JSON.stringify([]));
      }
    },
    async (baseUrl) => {
      await collectGitHubIdentities({
        orgId: 'acme',
        token: ghsToken,
        endpoint: baseUrl,
        allowInsecureLocalhost: true,
      });
      assert.equal(sawInstallationRepos, true);

      const patRes = await collectGitHubIdentities({
        orgId: 'acme',
        token: ghpToken,
        githubOrg: 'acme',
        endpoint: baseUrl,
        allowInsecureLocalhost: true,
      });
      assert.ok(patRes.warnings.some((w) => w.includes('GitHub App installation tokens')));
    },
  );
});

test('Cloudflare collector paginates per_page=100, detects nested/account-wide wildcards, and preserves lastRotatedAt', async () => {
  const cfToken = 'cf_secret_token_0123456789abcdef0123456789abcdef';

  await withMockServer(
    (req, res) => {
      assert.equal(req.headers['authorization'], `Bearer ${cfToken}`);
      const u = new URL(req.url ?? '/', 'http://127.0.0.1');
      assert.equal(u.searchParams.get('per_page'), '100');
      const page = u.searchParams.get('page');
      res.writeHead(200, { 'content-type': 'application/json' });
      if (page === '1') {
        res.end(JSON.stringify({
          success: true,
          result_info: { page: 1, per_page: 100, total_pages: 2 },
          result: [
            {
              id: 'tok-acct-wide',
              name: 'prod-account-wide',
              status: 'active',
              issued_on: '2025-08-01T00:00:00Z',
              modified_on: '2026-11-26T00:00:00Z',
              last_used_on: '2026-11-26T00:00:00Z',
              expires_on: null,
              policies: [
                {
                  effect: 'allow',
                  // CR-52: Real Cloudflare account-wide resource format
                  resources: { 'com.cloudflare.api.account.a1b2c3d4': '*' },
                  permission_groups: [{ id: 'pg1', name: 'Workers Scripts Edit' }],
                },
              ],
            },
          ],
        }));
      } else {
        res.end(JSON.stringify({
          success: true,
          result_info: { page: 2, per_page: 100, total_pages: 2 },
          result: [
            {
              id: 'tok-nested-disabled',
              name: 'nested-zone-wildcard',
              status: 'disabled',
              issued_on: '2025-01-01T00:00:00Z',
              policies: [
                {
                  effect: 'allow',
                  resources: { 'com.cloudflare.api.account.a1b2c3d4': { 'com.cloudflare.api.account.zone.*': '*' } },
                  permission_groups: [{ id: 'pg2', name: 'DNS Write' }],
                },
              ],
            },
          ],
        }));
      }
    },
    async (baseUrl) => {
      const result = await collectCloudflareIdentities({
        orgId: 'acme',
        apiToken: cfToken,
        endpoint: baseUrl,
        allowInsecureLocalhost: true,
      });

      assert.equal(result.skipped, false);
      assert.equal(result.identities.length, 2);
      const t1 = result.identities[0]!;
      const t2 = result.identities[1]!;
      assert.equal(t1.privilegeLevel, 'wildcard');
      // CR-52: modified_on must NOT be mapped to lastRotatedAt!
      assert.equal(t1.lastRotatedAt, undefined);
      assert.equal(t2.privilegeLevel, 'wildcard');
      // CR-21: disabled token has credentialStatus='disabled' & ownerActive=true
      assert.equal(t2.credentialStatus, 'disabled');
      assert.equal(t2.ownerActive, true);
      assertZeroRawSecrets(result, 'cloudflare-result');
      assert.equal(JSON.stringify(result).includes(cfToken), false);
    },
  );
});

test('Stripe collector verifies auth, paginates webhooks, avoids fabricated timestamps, and handles 401 cleanly', async () => {
  const stripeKey = 'sk_' + 'live_1234567890abcdefghijklmnop';
  const rawWhSecret = 'whsec_9999999999abcdefghijklmnop';

  await withMockServer(
    (req, res) => {
      assert.equal(req.headers['authorization'], `Bearer ${stripeKey}`);
      const u = new URL(req.url ?? '/', 'http://127.0.0.1');
      const after = u.searchParams.get('starting_after');
      res.writeHead(200, { 'content-type': 'application/json' });
      if (!after) {
        res.end(JSON.stringify({
          has_more: true,
          data: [
            {
              id: 'we_1',
              url: 'https://api.acme.example/webhooks/stripe?token=ignoreme',
              status: 'enabled',
              enabled_events: ['*'],
              created: 1735689600,
              livemode: true,
              secret: rawWhSecret,
            },
          ],
        }));
      } else {
        res.end(JSON.stringify({
          has_more: false,
          data: [
            {
              id: 'we_2',
              url: 'https://api.acme.example/webhooks/disabled',
              status: 'disabled',
              enabled_events: ['invoice.paid'],
              created: 1735689600,
              livemode: true,
            },
          ],
        }));
      }
    },
    async (baseUrl) => {
      const result = await collectStripeIdentities({
        orgId: 'acme',
        apiKey: stripeKey,
        endpoint: baseUrl,
        allowInsecureLocalhost: true,
      });

      assert.equal(result.skipped, false);
      assert.equal(result.identities.length, 3);
      const apiKeyRec = result.identities.find((r) => r.kind === 'stripe_api_key');
      assert.ok(apiKeyRec);
      assert.equal(apiKeyRec.keyPrefix, 'sk_live_****');
      assert.equal(apiKeyRec.credentialStatus, 'active');
      // CR-53: Must NOT fabricate createdAt/lastUsedAt as nowIso
      assert.equal(apiKeyRec.createdAt, '');
      assert.equal(apiKeyRec.lastUsedAt, undefined);

      const disabledWh = result.identities.find((r) => r.displayLabel.includes('disabled'));
      assert.equal(disabledWh?.credentialStatus, 'disabled');
      assert.equal(disabledWh?.ownerActive, true);

      assertZeroRawSecrets(result, 'stripe-result');
      const serialized = JSON.stringify(result);
      assert.equal(serialized.includes(stripeKey), false);
      assert.equal(serialized.includes(rawWhSecret), false);
    },
  );

  // CR-53: Revoked/401 Stripe key must be marked credentialStatus='disabled'
  await withMockServer(
    (_req, res) => {
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: { message: 'Invalid API Key' } }));
    },
    async (baseUrl) => {
      const unauth = await collectStripeIdentities({
        orgId: 'acme',
        apiKey: stripeKey,
        endpoint: baseUrl,
        allowInsecureLocalhost: true,
      });
      assert.equal(unauth.identities[0]?.credentialStatus, 'disabled');
      assert.ok(unauth.warnings.some((w) => w.includes('HTTP 401')));
    },
  );
});

test('OpenAI deduplicates service accounts + checks user owner role; Anthropic filters active + parses scope.workspace_id & expires_at', async () => {
  const openaiAdminKey = 'sk-admin-1234567890abcdefghijklmnopqrstuvwxyz';
  const anthropicAdminKey = 'sk-ant-admin01-1234567890abcdefghijklmnopqrstuvwxyz';
  let sawAnthropicActiveFilter = false;

  await withMockServer(
    (req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      const u = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (u.pathname === '/v1/organization/admin_api_keys') {
        assert.equal(req.headers['authorization'], `Bearer ${openaiAdminKey}`);
        res.end(JSON.stringify({
          has_more: false,
          data: [
            {
              id: 'key_admin_01',
              name: 'ops-master-admin',
              created_at: 1740000000,
              last_used_at: 1764000000,
              expires_at: 1800000000,
              owner: { id: 'u1', name: 'alice', email: 'alice@acme.example', role: 'owner' },
            },
          ],
        }));
      } else if (u.pathname === '/v1/organization/projects') {
        res.end(JSON.stringify({ has_more: false, data: [{ id: 'proj_1', name: 'prod-agents', status: 'active' }] }));
      } else if (u.pathname === '/v1/organization/projects/proj_1/api_keys') {
        res.end(JSON.stringify({
          has_more: false,
          data: [
            {
              id: 'key_proj_sa',
              name: 'triage-bot',
              created_at: 1750000000,
              owner: { type: 'service_account', service_account: { id: 'sa_1', name: 'triage-sa', role: 'member' } },
            },
            {
              id: 'key_proj_owner',
              name: 'owner-user-key',
              created_at: 1750000000,
              owner: { type: 'user', user: { id: 'u2', name: 'bob', email: 'bob@acme.example', role: 'owner' } },
            },
          ],
        }));
      } else if (u.pathname === '/v1/organization/projects/proj_1/service_accounts') {
        // Contains sa_1 (already seen via api_keys — MUST be deduplicated!) AND sa_2 (no key yet)
        res.end(JSON.stringify({
          has_more: false,
          data: [
            { id: 'sa_1', name: 'triage-sa', role: 'member', created_at: 1750000000 },
            { id: 'sa_2', name: 'idle-sa', role: 'member', created_at: 1750000000 },
          ],
        }));
      } else if (u.pathname === '/v1/organizations/api_keys') {
        assert.equal(req.headers['x-api-key'], anthropicAdminKey);
        assert.equal(req.headers['anthropic-version'], '2023-06-01');
        if (u.searchParams.get('status') === 'active') {
          sawAnthropicActiveFilter = true;
        }
        res.end(JSON.stringify({
          has_more: false,
          data: [
            {
              id: 'apikey_01',
              name: 'claude-prod-review',
              status: 'active',
              created_at: '2026-05-01T00:00:00Z',
              expires_at: '2027-01-01T00:00:00Z',
              created_by: { id: 'user_abc', type: 'user' },
              scope: { workspace_id: 'wrkspc_prod' },
            },
            {
              id: 'apikey_archived',
              name: 'old-archived-key',
              status: 'archived',
              created_at: '2025-01-01T00:00:00Z',
            },
          ],
        }));
      } else {
        res.writeHead(404);
        res.end('{}');
      }
    },
    async (baseUrl) => {
      const openaiRes = await collectOpenAiIdentities({
        orgId: 'acme',
        adminKey: openaiAdminKey,
        endpoint: baseUrl,
        allowInsecureLocalhost: true,
      });
      const anthropicRes = await collectAnthropicIdentities({
        orgId: 'acme',
        adminKey: anthropicAdminKey,
        endpoint: baseUrl,
        allowInsecureLocalhost: true,
      });

      // CR-20: 1 admin key + 2 project keys + 1 deduplicated sa_2 = 4 (NOT 5!)
      assert.equal(openaiRes.identities.length, 4);
      const ownerUserKey = openaiRes.identities.find((r) => r.displayLabel.includes('owner-user-key'));
      assert.equal(ownerUserKey?.privilegeLevel, 'admin');

      assert.equal(sawAnthropicActiveFilter, true);
      const activeAnth = anthropicRes.identities.find((r) => r.displayLabel.includes('claude-prod-review'));
      assert.equal(activeAnth?.privilegeLevel, 'write'); // workspace_id parsed from scope.workspace_id
      assert.equal(activeAnth?.expiresAt, '2027-01-01T00:00:00.000Z');
      const archivedAnth = anthropicRes.identities.find((r) => r.displayLabel.includes('old-archived-key'));
      assert.equal(archivedAnth?.credentialStatus, 'archived');
      assert.equal(archivedAnth?.ownerActive, true);

      assertZeroRawSecrets(openaiRes, 'openai-result');
      assertZeroRawSecrets(anthropicRes, 'anthropic-result');
      assert.equal(JSON.stringify(openaiRes).includes(openaiAdminKey), false);
      assert.equal(JSON.stringify(anthropicRes).includes(anthropicAdminKey), false);
    },
  );
});

test('CR-14 & CR-53: Google Workspace enumerates Directory users for customerId, emits google_oauth_grant, and avoids fabricated timestamps', async () => {
  const gcpToken = 'ya29.synthetic_access_token_never_leak_0123456789';
  let sawCustomerUsersList = false;

  await withMockServer(
    (req, res) => {
      assert.equal(req.headers['authorization'], `Bearer ${gcpToken}`);
      const u = new URL(req.url ?? '/', 'http://127.0.0.1');
      res.writeHead(200, { 'content-type': 'application/json' });
      if (u.pathname.endsWith('/serviceAccounts')) {
        res.end(JSON.stringify({
          accounts: [
            {
              name: 'projects/acme-prod/serviceAccounts/terraform-admin@acme-prod.iam.gserviceaccount.com',
              email: 'terraform-admin@acme-prod.iam.gserviceaccount.com',
              disabled: false,
            },
          ],
        }));
      } else if (u.pathname.endsWith('/keys')) {
        res.end(JSON.stringify({
          keys: [
            {
              name: 'projects/acme-prod/serviceAccounts/terraform-admin@acme-prod.iam.gserviceaccount.com/keys/abc123',
              keyAlgorithm: 'KEY_ALG_RSA_2048',
              keyType: 'USER_MANAGED',
              validAfterTime: '2025-01-01T00:00:00Z',
              validBeforeTime: '9999-12-31T23:59:59Z',
            },
          ],
        }));
      } else if (u.pathname === '/admin/directory/v1/users' && u.searchParams.get('customer') === 'C012345') {
        sawCustomerUsersList = true;
        res.end(JSON.stringify({
          users: [{ id: '1001', primaryEmail: 'admin@acme.example', suspended: false }],
        }));
      } else if (u.pathname === '/admin/directory/v1/users/admin%40acme.example/tokens') {
        res.end(JSON.stringify({
          items: [
            {
              clientId: '123456.apps.googleusercontent.com',
              displayText: 'Legacy Sync App',
              scopes: ['https://www.googleapis.com/auth/admin.directory.user'],
              userKey: 'admin@acme.example',
            },
          ],
        }));
      } else {
        // Real Directory API returns 404 if customerId is passed directly as {userKey}!
        res.writeHead(404);
        res.end(JSON.stringify({ error: { code: 404, message: 'Resource Not Found: userKey' } }));
      }
    },
    async (baseUrl) => {
      const result = await collectGoogleWorkspaceIdentities({
        orgId: 'acme',
        accessToken: gcpToken,
        projectId: 'acme-prod',
        customerId: 'C012345',
        iamEndpoint: baseUrl,
        adminEndpoint: baseUrl,
        allowInsecureLocalhost: true,
      });

      assert.equal(result.skipped, false);
      assert.equal(sawCustomerUsersList, true);
      assert.equal(result.warnings.length, 0);
      assert.equal(result.identities.length, 3);
      const sa = result.identities.find((r) => r.kind === 'google_service_account');
      assert.equal(sa?.createdAt, '');
      const oauth = result.identities.find((r) => r.kind === 'google_oauth_grant');
      assert.ok(oauth);
      assert.equal(oauth.privilegeLevel, 'admin');
      assert.equal(oauth.createdAt, '');
      assertZeroRawSecrets(result, 'google-result');
      assert.equal(JSON.stringify(result).includes(gcpToken), false);
    },
  );
});

test('CR-81 & L-05: Provider collectors use core SSRF validation (trailing-dot bypass blocked) and scrub opaque tokens on network error', async () => {
  const skipped = await collectCloudflareIdentities({ orgId: 'acme' }, {});
  assert.equal(skipped.skipped, true);
  assert.equal(skipped.identities.length, 0);

  // Refuses external plaintext http:// and trailing-dot metadata SSRF bypasses!
  for (const blockedUrl of [
    'http://evil.example.com',
    'https://169.254.169.254',
    'https://[::ffff:169.254.169.254]',
    'https://metadata.google.internal.',
    'https://foo.local.',
    'https://[fd00:ec2::254]',
  ]) {
    const ssrfRes = await collectGitHubIdentities({
      orgId: 'acme',
      token: 'ghp_1234567890abcdefghijklmnopqrstuvwxyz1234',
      githubOrg: 'acme',
      endpoint: blockedUrl,
    });
    assert.equal(ssrfRes.identities.length, 0);
    assert.ok(ssrfRes.warnings.some((w) => w.includes('SSRF') || w.includes('forbidden') || w.includes('blocked')));
  }

  // L-05: Opaque Bearer token MUST be scrubbed from network errors in safeProviderFetch
  const opaqueToken = 'opaque_cf_custom_bearer_secret_9876543210';
  await assert.rejects(
    () =>
      safeProviderFetch({
        provider: 'cloudflare',
        url: 'https://api.cloudflare.com/client/v4/user/tokens',
        headers: { authorization: `Bearer ${opaqueToken}` },
        fetchImpl: async () => {
          throw new Error(`network failure while sending Bearer ${opaqueToken}`);
        },
      }),
    (err: unknown) =>
      err instanceof Error &&
      !err.message.includes(opaqueToken) &&
      err.message.includes('[REDACTED:credential]'),
  );

  // Rejects CRLF injection in token headers cleanly without leaking token
  const crlfToken = 'ghp_1234567890abcdefghijklmnopqrstuvwxyz1234\r\nX-Evil: 1';
  const crlfRes = await collectGitHubIdentities({
    orgId: 'acme',
    token: crlfToken,
    githubOrg: 'acme',
    endpoint: 'https://api.github.com',
  });
  assert.equal(crlfRes.identities.length, 0);
  assert.ok(crlfRes.warnings.some((w) => w.includes('forbidden control characters')));
  assertZeroRawSecrets(crlfRes, 'crlf-token-warning');

  // Timeout handling
  await withMockServer(
    (_req, res) => {
      setTimeout(() => {
        res.writeHead(500);
        res.end('fail');
      }, 250);
    },
    async (baseUrl) => {
      const timeoutRes = await collectAnthropicIdentities({
        orgId: 'acme',
        adminKey: 'sk-ant-api03-1234567890abcdefghijklmnopqrstuvwxyz',
        endpoint: baseUrl,
        allowInsecureLocalhost: true,
        timeoutMs: 30,
      });
      assert.equal(timeoutRes.identities.length, 0);
      assert.ok(timeoutRes.warnings.length > 0);
      assertZeroRawSecrets(timeoutRes, 'timeout-warning');
    },
  );
});
