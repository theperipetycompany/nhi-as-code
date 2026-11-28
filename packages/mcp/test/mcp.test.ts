import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  evaluatePolicies,
  generateEd25519KeyPair,
  generateEvidenceBundle,
} from '../../core/src/index.ts';
import type { NhiRecord } from '../../core/src/index.ts';
import {
  handleJsonRpcMessage,
  handleRawJsonRpcLine,
  MAX_RPC_MESSAGE_BYTES,
  MCP_TOOLS,
  startStdioServer,
} from '../src/server.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function parseToolText(response: { result?: unknown } | null): Record<string, unknown> {
  assert.ok(response && response.result && typeof response.result === 'object');
  const res = response.result as { content: Array<{ type: string; text: string }>; isError?: boolean };
  assert.ok(Array.isArray(res.content) && res.content.length === 1);
  assert.equal(res.content[0]?.type, 'text');
  return JSON.parse(res.content[0]!.text) as Record<string, unknown>;
}

describe('@nhiascode/mcp-server JSON-RPC 2.0 protocol', () => {
  it('handles initialize (version negotiation), ping, notifications/initialized, and rich tools/list schemas', async () => {
    const init = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1.0' } },
    });
    assert.equal(init?.id, 1);
    const initResult = init?.result as {
      protocolVersion: string;
      serverInfo: { name: string };
      capabilities: { tools: object };
    };
    assert.equal(initResult.protocolVersion, '2025-06-18');
    assert.equal(initResult.serverInfo.name, 'nhi-as-code-mcp');
    assert.ok(initResult.capabilities.tools);

    const notif = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      method: 'notifications/initialized',
    });
    assert.equal(notif, null);

    // CR-73: notifications/initialized carrying an `id` MUST return -32600
    const badNotifWithId = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 99,
      method: 'notifications/initialized',
    });
    assert.equal(badNotifWithId?.error?.code, -32600);

    const ping = await handleJsonRpcMessage({ jsonrpc: '2.0', id: 2, method: 'ping' });
    assert.deepEqual(ping?.result, {});

    const list = await handleJsonRpcMessage({ jsonrpc: '2.0', id: 3, method: 'tools/list' });
    const tools = (list?.result as { tools: typeof MCP_TOOLS }).tools;
    assert.equal(tools.length, 5);
    assert.deepEqual(
      tools.map((t) => t.name),
      [
        'nhi_scan_workflow',
        'nhi_generate_oidc_migration',
        'nhi_generate_app_token_migration',
        'nhi_verify_evidence',
        'nhi_offboarding_playbook',
      ],
    );

    // CR-74: Verify nested schemas & numeric bounds exist in tools/list
    const oidcSchema = tools[1]!.inputSchema as { properties: { sessionDurationSeconds: { minimum: number; maximum: number } } };
    assert.equal(oidcSchema.properties.sessionDurationSeconds.minimum, 900);
    assert.equal(oidcSchema.properties.sessionDurationSeconds.maximum, 43200);

    const offboardSchema = tools[4]!.inputSchema as {
      properties: { identities: { items: { required: string[]; properties: Record<string, unknown> } } };
    };
    assert.ok(offboardSchema.properties.identities.items.required.includes('fingerprintHmac'));
    assert.ok('provider' in offboardSchema.properties.identities.items.properties);

    const appSchema = tools[2]!.inputSchema as {
      properties: { permissions: { additionalProperties: { enum: string[] } } };
    };
    assert.deepEqual(appSchema.properties.permissions.additionalProperties.enum, ['read', 'write']);
  });

  it('rejects malformed JSON, unknown methods, oversized frames, and prototype pollution', async () => {
    const badJson = await handleRawJsonRpcLine('{not-json');
    assert.ok(badJson);
    assert.equal(JSON.parse(badJson).error.code, -32700);

    const unknownMethod = await handleJsonRpcMessage({ jsonrpc: '2.0', id: 9, method: 'shell/exec' });
    assert.equal(unknownMethod?.error?.code, -32601);

    const huge = 'x'.repeat(MAX_RPC_MESSAGE_BYTES + 16);
    const oversized = await handleRawJsonRpcLine(huge);
    assert.ok(oversized);
    assert.equal(JSON.parse(oversized).error.code, -32600);

    const protoPayload = JSON.parse(
      '{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"nhi_scan_workflow","arguments":{"__proto__":{"isAdmin":true},"workflowYaml":"name: test"}}}',
    );
    const protoRes = await handleJsonRpcMessage(protoPayload);
    assert.equal(protoRes?.error?.code, -32600);

    for (const badId of [{}, true, Number.NaN, 'a'.repeat(300), 'bad\0id']) {
      const badIdRes = await handleJsonRpcMessage({
        jsonrpc: '2.0',
        id: badId as unknown as string,
        method: 'ping',
      });
      assert.equal(badIdRes?.error?.code, -32600);
    }

    const noIdNotif = await handleJsonRpcMessage({ jsonrpc: '2.0', method: 'ping' });
    assert.equal(noIdNotif, null);
  });

  it('streams newline-delimited, Content-Length, EOF trailing line & pipelined burst safely without setTimeout (CR-73, CR-75, CR-84)', async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    const chunks: string[] = [];
    output.on('data', (c) => chunks.push(c.toString('utf8')));

    const handle = startStdioServer({ input, output });
    input.write(`${JSON.stringify({ jsonrpc: '2.0', id: 'p1', method: 'ping' })}\n`);
    const framedBody = JSON.stringify({ jsonrpc: '2.0', id: 'p2', method: 'ping' });
    input.write(
      `Content-Type: application/vscode-jsonrpc; charset=utf-8\r\nContent-Length: ${Buffer.byteLength(framedBody, 'utf8')}\r\n\r\n${framedBody}`,
    );
    input.write(`Content-Length: 10\r\nContent-Length: 20\r\n\r\n1234567890`);
    // CR-73: Trailing frame with NO trailing newline must be flushed on EOF!
    input.end(JSON.stringify({ jsonrpc: '2.0', id: 'eof-frame', method: 'ping' }));

    await handle.done;
    const combined = chunks.join('');
    assert.ok(combined.includes('"id":"p1"'));
    assert.ok(combined.includes('Content-Length:'));
    assert.ok(combined.includes('"id":"p2"'));
    assert.ok(combined.includes('-32600'));
    assert.ok(combined.includes('"id":"eof-frame"'), 'Trailing frame without newline must be flushed on EOF');

    assert.doesNotThrow(() => {
      output.emit('error', Object.assign(new Error('write EPIPE'), { code: 'EPIPE' }));
    });
  });

  it('drains pipelined bursts exceeding 1 MiB without dropping valid frames (CR-75)', async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    const chunks: string[] = [];
    output.on('data', (c) => chunks.push(c.toString('utf8')));

    const handle = startStdioServer({ input, output });
    // Send 4 valid 300 KB lines (~1.2 MiB total > MAX_RPC_MESSAGE_BYTES * 2) in one write
    const padding = 'a'.repeat(300_000);
    const burst = [1, 2, 3, 4]
      .map((i) =>
        JSON.stringify({
          jsonrpc: '2.0',
          id: `burst-${i}`,
          method: 'tools/call',
          params: {
            name: 'nhi_scan_workflow',
            arguments: { workflowYaml: `name: b${i}\n# ${padding.slice(0, 100)}` },
          },
        }),
      )
      .join('\n') + '\n';

    // Pad with benign valid pings to exceed 1 MiB total in one chunk
    const fillerPing = `${JSON.stringify({ jsonrpc: '2.0', id: 'pad', method: 'ping', params: { pad: padding } })}\n`;
    input.end(fillerPing.repeat(4) + burst);
    await handle.done;

    const combined = chunks.join('');
    for (const i of [1, 2, 3, 4]) {
      assert.ok(combined.includes(`"id":"burst-${i}"`), `Burst frame burst-${i} must not be dropped`);
    }
  });

  it('SEC-15: drains 4,000-frame burst in linear time with at most ONE coalesced busy error and bounded queue', async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    const chunks: string[] = [];
    output.on('data', (c) => chunks.push(c.toString('utf8')));

    const handle = startStdioServer({ input, output });
    const startMs = performance.now();
    // Exact SEC-15 PoC: 4,000 small frames in one chunk (12 KiB)
    input.end('{}\n'.repeat(4_000));
    await handle.done;
    const elapsedMs = performance.now() - startMs;

    const lines = chunks
      .join('')
      .trim()
      .split('\n')
      .map((l) => JSON.parse(l) as { error?: { code: number; message: string } });

    const busyErrors = lines.filter((l) => l.error?.code === -32000);
    const invalidReqs = lines.filter((l) => l.error?.code === -32600);
    assert.equal(busyErrors.length, 1, `Expected exactly 1 coalesced -32000 busy error, got ${busyErrors.length}`);
    assert.equal(invalidReqs.length, 4_000, 'All 4,000 buffered frames should drain cleanly as backpressure clears');
    assert.ok(elapsedMs < 6_000, `Expected linear-time drain (<6000ms), took ${elapsedMs.toFixed(1)}ms`);
  });

  it('SEC-15: rejects oversized newline-terminated lines before UTF-8 decode and preserves subsequent frames', async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    const chunks: string[] = [];
    output.on('data', (c) => chunks.push(c.toString('utf8')));

    const handle = startStdioServer({ input, output });
    // Complete newline-terminated line > MAX_RPC_MESSAGE_BYTES (512 KiB), under 4 MiB chunk cap
    const oversizedLine = `${'a'.repeat(MAX_RPC_MESSAGE_BYTES + 4_096)}\n`;
    const validAfter = `${JSON.stringify({ jsonrpc: '2.0', id: 'after-oversized', method: 'ping' })}\n`;
    input.end(oversizedLine + validAfter);
    await handle.done;

    const lines = chunks
      .join('')
      .trim()
      .split('\n')
      .map((l) => JSON.parse(l) as { id?: string | null; error?: { code: number; message: string }; result?: unknown });

    assert.equal(lines.length, 2);
    assert.equal(lines[0]?.error?.code, -32600);
    assert.match(lines[0]?.error?.message ?? '', /exceeded maximum frame size/i);
    assert.equal(lines[1]?.id, 'after-oversized');
    assert.deepEqual(lines[1]?.result, {});
  });

  it('SEC-15: preserves all frames + EOF trailing frame across backpressure pauses', async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    const chunks: string[] = [];
    output.on('data', (c) => chunks.push(c.toString('utf8')));

    const handle = startStdioServer({ input, output });
    const frames = Array.from({ length: 150 }, (_, idx) =>
      JSON.stringify({ jsonrpc: '2.0', id: `bp-${idx}`, method: 'ping' }),
    );
    // 150 newline-terminated pings + 1 trailing EOF ping without newline
    input.end(`${frames.join('\n')}\n${JSON.stringify({ jsonrpc: '2.0', id: 'bp-eof', method: 'ping' })}`);
    await handle.done;

    const lines = chunks
      .join('')
      .trim()
      .split('\n')
      .map((l) => JSON.parse(l) as { id?: string | null; error?: { code: number } });

    const busyCount = lines.filter((l) => l.error?.code === -32000).length;
    assert.equal(busyCount, 1, 'At most one coalesced busy error per burst');
    const seenIds = new Set(lines.filter((l) => typeof l.id === 'string').map((l) => l.id));
    assert.equal(seenIds.size, 151);
    assert.ok(seenIds.has('bp-0') && seenIds.has('bp-149') && seenIds.has('bp-eof'));
  });

  it('starts stdio server when invoked via symlink (CR-02)', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nhi-mcp-sym-'));
    try {
      const target = path.resolve(__dirname, '../src/index.ts');
      const linkPath = path.join(tmpDir, 'nhiascode-mcp-symlink.ts');
      fs.symlinkSync(target, linkPath);
      const out = execFileSync(
        process.execPath,
        ['--experimental-strip-types', linkPath],
        {
          input: `${JSON.stringify({ jsonrpc: '2.0', id: 'sym-1', method: 'ping' })}\n`,
          encoding: 'utf8',
          timeout: 5_000,
        },
      );
      assert.ok(out.includes('"id":"sym-1"'), `Expected ping response via symlink, got: ${out}`);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe('MCP Tool: nhi_scan_workflow', () => {
  it('detects CI supply-chain blast-radius risks in vulnerable workflow YAML', async () => {
    const workflowYaml = [
      'name: Deploy',
      'on: push',
      'permissions: write-all',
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

    const res = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 100,
      method: 'tools/call',
      params: {
        name: 'nhi_scan_workflow',
        arguments: { workflowYaml, filePath: '.github/workflows/deploy.yml' },
      },
    });

    const data = parseToolText(res);
    assert.equal(data.ghostActionChainDetected, true);
    assert.equal(data.zeroStaticKeys, false);
    assert.ok((data.blastRadiusScore as number) >= 50);
    assert.ok((data.findingCount as number) >= 3);
  });

  it('hard-rejects raw secret literals without echoing them (INV-2)', async () => {
    const fakePat = 'ghp_1234567890abcdef1234567890abcdef1234';
    const workflowYaml = `name: Leaky\nenv:\n  TOKEN: ${fakePat}\n`;

    const res = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 101,
      method: 'tools/call',
      params: {
        name: 'nhi_scan_workflow',
        arguments: { workflowYaml },
      },
    });

    const rawSerialized = JSON.stringify(res);
    assert.ok(!rawSerialized.includes(fakePat), 'Raw secret must NEVER be echoed in MCP output');
    const resultObj = res?.result as { isError?: boolean };
    assert.equal(resultObj.isError, true);
    const data = parseToolText(res);
    assert.equal(data.error, 'RAW_SECRET_REJECTED');
    assert.equal(data.statusCode, 422);
  });

  it('enforces 256 KiB cap and validates filePath before size check', async () => {
    const oversizedYaml = `name: Huge\n# ${'a'.repeat(270_000)}`;
    const resHuge = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 102,
      method: 'tools/call',
      params: { name: 'nhi_scan_workflow', arguments: { workflowYaml: oversizedYaml } },
    });
    assert.equal((resHuge?.result as { isError?: boolean }).isError, true);
    assert.equal(parseToolText(resHuge).error, 'PAYLOAD_TOO_LARGE');

    const resTraversal = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 103,
      method: 'tools/call',
      params: {
        name: 'nhi_scan_workflow',
        arguments: { workflowYaml: oversizedYaml, filePath: '../../etc/passwd' },
      },
    });
    assert.equal((resTraversal?.result as { isError?: boolean }).isError, true);
    assert.equal(parseToolText(resTraversal).error, 'INVALID_TOOL_INPUT');
  });
});

describe('MCP Tools: OIDC & GitHub App Migration Generators (INV-4, INV-5)', () => {
  it('generates strict zero-wildcard Terraform OIDC + SHA-pinned workflow', async () => {
    const res = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 200,
      method: 'tools/call',
      params: {
        name: 'nhi_generate_oidc_migration',
        arguments: {
          org: 'acme-corp',
          repo: 'billing-api',
          branch: 'main',
          awsAccountId: '123456789012',
          awsRegion: 'us-east-1',
          roleName: 'gha-billing-deploy',
        },
      },
    });

    assert.notEqual((res?.result as { isError?: boolean }).isError, true);
    const patch = parseToolText(res) as { files: Array<{ language: string; content: string }> };
    const tf = patch.files.find((f) => f.language === 'hcl');
    const yml = patch.files.find((f) => f.language === 'yaml');
    assert.ok(tf && yml);
    assert.ok(tf.content.includes('test     = "StringEquals"'));
    assert.ok(!tf.content.includes('StringLike'));
    assert.ok(tf.content.includes('repo:acme-corp/billing-api:ref:refs/heads/main'));
    assert.ok(tf.content.includes('sts.amazonaws.com'));
    assert.match(yml.content, /aws-actions\/configure-aws-credentials@[0-9a-f]{40}\b/);
    assert.ok(yml.content.includes('id-token: write'));
  });

  it('rejects wildcard org/branch, HCL injection, and ambiguous scope', async () => {
    const wildcardRes = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 201,
      method: 'tools/call',
      params: {
        name: 'nhi_generate_oidc_migration',
        arguments: {
          org: 'acme/*',
          repo: 'billing-api',
          branch: 'main',
          awsAccountId: '123456789012',
          awsRegion: 'us-east-1',
          roleName: 'deploy-role',
        },
      },
    });
    assert.equal((wildcardRes?.result as { isError?: boolean }).isError, true);

    const hclInjectRes = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 202,
      method: 'tools/call',
      params: {
        name: 'nhi_generate_oidc_migration',
        arguments: {
          org: 'acme-corp',
          repo: 'billing-api',
          branch: 'main"\n}\nresource "aws_iam_user" "pwn" {}',
          awsAccountId: '123456789012',
          awsRegion: 'us-east-1',
          roleName: 'deploy-role',
        },
      },
    });
    assert.equal((hclInjectRes?.result as { isError?: boolean }).isError, true);

    const bothScopeRes = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 203,
      method: 'tools/call',
      params: {
        name: 'nhi_generate_oidc_migration',
        arguments: {
          org: 'acme-corp',
          repo: 'billing-api',
          branch: 'main',
          environment: 'production',
          awsAccountId: '123456789012',
          awsRegion: 'us-east-1',
          roleName: 'deploy-role',
        },
      },
    });
    assert.equal((bothScopeRes?.result as { isError?: boolean }).isError, true);
  });

  it('generates SHA-pinned actions/create-github-app-token replacement and rejects "none" permission', async () => {
    const res = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 204,
      method: 'tools/call',
      params: {
        name: 'nhi_generate_app_token_migration',
        arguments: {
          org: 'acme-corp',
          repo: 'web-app',
          replacedSecretName: 'RELEASE_PAT',
          permissions: { contents: 'read', 'pull-requests': 'write' },
        },
      },
    });
    assert.notEqual((res?.result as { isError?: boolean }).isError, true);
    const patch = parseToolText(res) as { files: Array<{ content: string }> };
    assert.match(patch.files[0]!.content, /actions\/create-github-app-token@[0-9a-f]{40}\b/);
    assert.match(patch.files[0]!.content, /repositories:\s*"?web-app"?/);

    const nonePermRes = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 205,
      method: 'tools/call',
      params: {
        name: 'nhi_generate_app_token_migration',
        arguments: {
          org: 'acme-corp',
          repo: 'web-app',
          permissions: { contents: 'none' },
        },
      },
    });
    assert.equal((nonePermRes?.result as { isError?: boolean }).isError, true);
  });
});

describe('MCP Tools: Evidence Verification & Offboarding Playbook', () => {
  it('verifies valid Ed25519 evidence bundle (direct, { bundle } wrapper & JWKS), catches tampering, and refuses private JWKs', async () => {
    const kp = await generateEd25519KeyPair();
    const report = evaluatePolicies({ orgId: 'acme-saas', identities: [] });
    const bundle = await generateEvidenceBundle({
      bundleId: 'ev-mcp-001',
      orgId: 'acme-saas',
      orgName: 'Acme SaaS',
      periodStart: '2026-10-01T00:00:00.000Z',
      periodEnd: '2026-11-27T00:00:00.000Z',
      report,
      privateKeyJwk: kp.privateKeyJwk,
      keyId: kp.keyId,
    });

    const validRes = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 300,
      method: 'tools/call',
      params: {
        name: 'nhi_verify_evidence',
        arguments: { bundle, publicKeyJwk: kp.publicKeyJwk },
      },
    });
    assert.equal(parseToolText(validRes).valid, true);

    // CR-80: Accept `{ bundle }` API wrapper AND JWKS `{ keys: [...] }`
    const jwksRes = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 3001,
      method: 'tools/call',
      params: {
        name: 'nhi_verify_evidence',
        arguments: {
          bundle: { ok: true, bundle },
          publicKeyJwk: { keys: [{ ...kp.publicKeyJwk, kid: kp.keyId }] },
        },
      },
    });
    assert.equal(parseToolText(jwksRes).valid, true);

    // Tamper with payload
    const tampered = structuredClone(bundle) as unknown as { payload: { orgName: string } };
    tampered.payload.orgName = 'Evil Corp';
    const tamperedRes = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 301,
      method: 'tools/call',
      params: {
        name: 'nhi_verify_evidence',
        arguments: { bundle: tampered, publicKeyJwk: kp.publicKeyJwk },
      },
    });
    assert.equal(parseToolText(tamperedRes).valid, false);

    // Reject accidental private JWK (single or inside JWKS)
    const privRes = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 302,
      method: 'tools/call',
      params: {
        name: 'nhi_verify_evidence',
        arguments: { bundle, publicKeyJwk: kp.privateKeyJwk },
      },
    });
    assert.equal((privRes?.result as { isError?: boolean }).isError, true);
    assert.equal(parseToolText(privRes).error, 'PRIVATE_KEY_REJECTED');

    const privJwksRes = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 3021,
      method: 'tools/call',
      params: {
        name: 'nhi_verify_evidence',
        arguments: { bundle, publicKeyJwk: { keys: [kp.privateKeyJwk] } },
      },
    });
    assert.equal((privJwksRes?.result as { isError?: boolean }).isError, true);
    assert.equal(parseToolText(privJwksRes).error, 'PRIVATE_KEY_REJECTED');

    // Reject malformed publicKeyJwk.x
    const badXRes = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 304,
      method: 'tools/call',
      params: {
        name: 'nhi_verify_evidence',
        arguments: { bundle, publicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: 'not-valid-base64url!' } },
      },
    });
    assert.equal((badXRes?.result as { isError?: boolean }).isError, true);

    // Reject kid mismatch between bundle.keyId and publicKeyJwk.kid
    const kidMismatchRes = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 305,
      method: 'tools/call',
      params: {
        name: 'nhi_verify_evidence',
        arguments: { bundle, publicKeyJwk: { ...kp.publicKeyJwk, kid: 'different-key-id' } },
      },
    });
    assert.equal(parseToolText(kidMismatchRes).valid, false);
    assert.match(String(parseToolText(kidMismatchRes).reason), /key ID mismatch/i);

    // Reject envelope keyId tampering vs payload.keyId
    const forgedKeyId = { ...bundle, keyId: 'tampered-key-id' };
    const forgedKeyIdRes = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 3051,
      method: 'tools/call',
      params: {
        name: 'nhi_verify_evidence',
        arguments: { bundle: forgedKeyId, publicKeyJwk: kp.publicKeyJwk },
      },
    });
    assert.equal(parseToolText(forgedKeyIdRes).valid, false);

    // Source returned orgId/bundleId from payload, NOT unverified top-level envelope
    const forgedEnvelope = { ...bundle, orgId: 'forged-top-level-org', bundleId: 'forged-bundle-id' };
    const forgedRes = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 306,
      method: 'tools/call',
      params: {
        name: 'nhi_verify_evidence',
        arguments: { bundle: forgedEnvelope, publicKeyJwk: kp.publicKeyJwk },
      },
    });
    const forgedParsed = parseToolText(forgedRes);
    assert.equal(forgedParsed.valid, false);
    assert.equal(forgedParsed.orgId, 'acme-saas');
    assert.equal(forgedParsed.bundleId, 'ev-mcp-001');

    // Reject raw secrets smuggled inside bundle before verifying
    const leakyBundle = structuredClone(bundle) as unknown as { orgName: string };
    leakyBundle.orgName = 'ghp_1234567890abcdef1234567890abcdef1234';
    const leakyBundleRes = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 307,
      method: 'tools/call',
      params: {
        name: 'nhi_verify_evidence',
        arguments: { bundle: leakyBundle, publicKeyJwk: kp.publicKeyJwk },
      },
    });
    assert.equal((leakyBundleRes?.result as { isError?: boolean }).isError, true);
    assert.equal(parseToolText(leakyBundleRes).error, 'RAW_SECRET_REJECTED');
    assert.ok(!JSON.stringify(leakyBundleRes).includes('ghp_1234567890abcdef1234567890abcdef1234'));

    // Reject raw secrets passed into migration tools (defense-in-depth)
    const leakyOidcRes = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 308,
      method: 'tools/call',
      params: {
        name: 'nhi_generate_oidc_migration',
        arguments: {
          org: 'acme-corp',
          repo: 'ghp_1234567890abcdef1234567890abcdef1234',
          branch: 'main',
          awsAccountId: '123456789012',
          awsRegion: 'us-east-1',
          roleName: 'deploy-role',
        },
      },
    });
    assert.equal((leakyOidcRes?.result as { isError?: boolean }).isError, true);
    assert.equal(parseToolText(leakyOidcRes).error, 'RAW_SECRET_REJECTED');

    const leakyAppRes = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 309,
      method: 'tools/call',
      params: {
        name: 'nhi_generate_app_token_migration',
        arguments: {
          org: 'acme-corp',
          repo: 'AKIAIOSFODNN7EXAMPLE',
        },
      },
    });
    assert.equal((leakyAppRes?.result as { isError?: boolean }).isError, true);
    assert.equal(parseToolText(leakyAppRes).error, 'RAW_SECRET_REJECTED');

    // Top-level assertNoPrototypePollution node limit (>50k nodes) rejects at JSON-RPC ingress (-32600)
    const giantBundle = { ...bundle, extra: new Array(50_010).fill('ok') };
    const limitRes = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 310,
      method: 'tools/call',
      params: {
        name: 'nhi_verify_evidence',
        arguments: { bundle: giantBundle, publicKeyJwk: kp.publicKeyJwk },
      },
    });
    assert.equal(limitRes?.error?.code, -32600);
    assert.match(limitRes?.error?.message ?? '', /node limit/i);

    // SecretScanLimitError (>2 MiB single string in bundle) returns structured 413 tool error
    const giantStrBundle = { ...bundle, note: 'a'.repeat(2_100_000) };
    const strLimitRes = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 311,
      method: 'tools/call',
      params: {
        name: 'nhi_verify_evidence',
        arguments: { bundle: giantStrBundle, publicKeyJwk: kp.publicKeyJwk },
      },
    });
    assert.equal((strLimitRes?.result as { isError?: boolean }).isError, true);
    assert.equal(parseToolText(strLimitRes).error, 'SECRET_SCAN_LIMIT_EXCEEDED');
    assert.equal(parseToolText(strLimitRes).statusCode, 413);
  });

  it('generates prioritized offboarding playbook and rejects raw secrets in inventory JSON', async () => {
    const identities: NhiRecord[] = [
      {
        id: 'nhi-1',
        orgId: 'acme-saas',
        provider: 'aws_iam',
        kind: 'aws_iam_access_key',
        fingerprintHmac: 'a'.repeat(64),
        displayLabel: 'ci-deployer-key',
        ownerHandle: 'alice-dev',
        ownerActive: false,
        isStaticKey: true,
        isShortLived: false,
        privilegeLevel: 'admin',
        scopes: ['AdministratorAccess'],
        createdAt: '2025-01-01T00:00:00.000Z',
      },
    ];

    const okRes = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 400,
      method: 'tools/call',
      params: {
        name: 'nhi_offboarding_playbook',
        arguments: {
          orgId: 'acme-saas',
          employeeHandle: 'alice-dev',
          identities,
        },
      },
    });
    assert.notEqual((okRes?.result as { isError?: boolean }).isError, true);
    const playbook = parseToolText(okRes) as { files: Array<{ content: string }> };
    assert.ok(playbook.files[0]!.content.includes('P0-CRITICAL'));
    assert.ok(playbook.files[0]!.content.includes('Human-in-the-loop required'));

    const leakyIdentities = [
      {
        ...identities[0],
        displayLabel: 'AKIAIOSFODNN7EXAMPLE',
      },
    ];
    const leakRes = await handleJsonRpcMessage({
      jsonrpc: '2.0',
      id: 401,
      method: 'tools/call',
      params: {
        name: 'nhi_offboarding_playbook',
        arguments: {
          orgId: 'acme-saas',
          employeeHandle: 'alice-dev',
          identities: leakyIdentities,
        },
      },
    });
    assert.equal((leakRes?.result as { isError?: boolean }).isError, true);
    assert.equal(parseToolText(leakRes).error, 'RAW_SECRET_REJECTED');
    assert.ok(!JSON.stringify(leakRes).includes('AKIAIOSFODNN7EXAMPLE'));
  });
});

describe('MCP Security Containment & Server Manifest Checks (INV-7, CR-35)', () => {
  it('contains zero shell execution, eval, arbitrary fs reads in server.ts, or network fetch in packages/mcp/src', () => {
    const srcDir = path.resolve(__dirname, '../src');
    for (const file of fs.readdirSync(srcDir)) {
      const content = fs.readFileSync(path.join(srcDir, file), 'utf8');
      assert.ok(!content.includes('child_process'), `${file} must not import child_process`);
      if (file === 'server.ts') {
        assert.ok(!content.includes('node:fs'), 'server.ts must not perform filesystem reads');
      }
      assert.ok(!/\beval\s*\(/.test(content), `${file} must not call eval`);
      assert.ok(!/new\s+Function\s*\(/.test(content), `${file} must not use new Function`);
      assert.ok(!/\bfetch\s*\(/.test(content), `${file} must not perform network egress`);
    }
  });

  it('has MCP Registry schema-compliant server.json (description <= 100 chars, no top-level tools)', () => {
    const manifest = JSON.parse(
      fs.readFileSync(path.resolve(__dirname, '../server.json'), 'utf8'),
    ) as Record<string, unknown>;
    assert.equal(typeof manifest.description, 'string');
    assert.ok((manifest.description as string).length <= 100, 'server.json description must be <= 100 chars');
    assert.equal('tools' in manifest, false, 'server.json must not declare invalid top-level tools array');
  });
});
