/**
 * `/trust/:org` — Public Cryptographic Trust Portal (Opt-In Only: `trust_badge_public === 1`).
 * Includes live browser-side WebCrypto Ed25519 signature verification using a per-request CSP nonce,
 * keyId claim binding (CR-10), truthful zero_static_keys (CR-27), and resilient UX fallbacks (L-10).
 */

import { canonicalJson } from '../../../core/src/crypto.ts';
import { escapeHtml, safeJsonForScript } from '../security.ts';
import type { OrgRow, SnapshotRow } from '../types.ts';
import { renderLayout } from './layout.ts';

export interface TrustPortalViewModel {
  readonly org: OrgRow;
  readonly snapshot: SnapshotRow | null;
  readonly signedAttestation?: {
    readonly canonicalPayload: string;
    readonly digestSha256: string;
    readonly signatureB64Url: string;
    readonly keyId: string;
  };
  readonly nonce: string;
  readonly appBaseUrl?: string;
  readonly showcaseOrgSlug?: string;
}

function gradeBadgeClass(grade: string): string {
  switch (grade) {
    case 'low':
      return 'badge-emerald';
    case 'medium':
      return 'badge-amber';
    case 'high':
      return 'badge-orange';
    default:
      return 'badge-crimson';
  }
}

export function renderTrustPortalHtml(vm: TrustPortalViewModel): string {
  const { org, snapshot, signedAttestation, nonce } = vm;
  // CR-27: Use persisted truthful zero_static_keys (accounts for CI static-secret findings too)
  const zeroStatic = snapshot ? snapshot.zero_static_keys === 1 : false;
  const badgePath = `/badge/${encodeURIComponent(org.slug)}.svg`;
  const baseUrl = (vm.appBaseUrl || 'https://nhiascode.dev').replace(/\/+$/, '');

  const verifyStatusHtml = signedAttestation
    ? `<span id="verify-status" class="badge" aria-live="polite">Verifying Ed25519 signature in browser...</span>
       <noscript><div class="muted" style="margin-top:8px;">JavaScript is disabled. Verify offline with <code>npx @nhiascode/cli verify</code> against <code>/.well-known/nhi-jwks.json</code>.</div></noscript>`
    : `<span id="verify-status" class="badge badge-amber">Signing key unavailable for live browser verification</span>`;

  const bodyHtml = `
<section class="card">
  <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:16px;flex-wrap:wrap;">
    <div>
      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:8px;">
        <span class="badge badge-emerald">Public Trust Portal</span>
        ${snapshot ? `<span class="badge ${gradeBadgeClass(snapshot.grade)}">Risk Grade: <span data-claim="grade">${escapeHtml(snapshot.grade)}</span></span>` : '<span class="badge">Awaiting Snapshot</span>'}
      </div>
      <h1 data-claim="orgName">${escapeHtml(org.name)}</h1>
      <p class="muted" style="margin:0;">Organization Slug: <code data-claim="orgSlug">${escapeHtml(org.slug)}</code> · Zero-Secret Metadata-Only Posture Attestation</p>
    </div>
    <div>
      <img src="${badgePath}" alt="NHI-as-Code Trust Badge for ${escapeHtml(org.name)}" width="210" height="20">
    </div>
  </div>
</section>

${
  snapshot
    ? `
<section class="grid grid-4">
  <div class="card">
    <div class="muted" style="font-size:0.82rem;">Posture Score</div>
    <div class="metric" style="color:${snapshot.posture_score >= 85 ? '#6ee7b7' : '#fcd34d'};"><span data-claim="postureScore">${snapshot.posture_score}</span>/100</div>
  </div>
  <div class="card">
    <div class="muted" style="font-size:0.82rem;">GhostAction Blast Radius</div>
    <div class="metric"><span data-claim="blastRadiusScore">${snapshot.blast_radius_score}</span>/100</div>
  </div>
  <div class="card">
    <div class="muted" style="font-size:0.82rem;">Static Long-Lived Keys</div>
    <div class="metric" style="color:${zeroStatic ? '#6ee7b7' : '#fca5a5'};"><span data-claim="staticKeyCount">${snapshot.static_key_count}</span></div>
  </div>
  <div class="card">
    <div class="muted" style="font-size:0.82rem;">Monitored NHIs</div>
    <div class="metric"><span data-claim="identityCount">${snapshot.identity_count}</span></div>
  </div>
</section>

<section class="card">
  <h2>Live Browser WebCrypto Ed25519 Signature Verification</h2>
  <p class="muted">Your browser independently fetches <code>/.well-known/nhi-jwks.json</code> and verifies the Ed25519 signature over the RFC-8785 canonical JSON attestation below using native <code>window.crypto.subtle.verify</code>.</p>
  <div id="verify-box" class="card" style="background:#050811;padding:14px;">
    ${verifyStatusHtml}
    <div id="verify-detail" class="muted" aria-live="polite" style="margin-top:8px;font-family:var(--mono);font-size:0.84rem;"></div>
  </div>
  <div class="table-wrap">
    <table>
      <tbody>
        <tr><th scope="row">Attestation Schema</th><td><code data-claim="schemaVersion">nhi.trust-attestation.v1</code></td></tr>
        <tr><th scope="row">Snapshot ID</th><td><code data-claim="snapshotId">${escapeHtml(snapshot.id)}</code></td></tr>
        <tr><th scope="row">Observed At (UTC)</th><td><code data-claim="observedAt">${escapeHtml(snapshot.created_at)}</code></td></tr>
        <tr><th scope="row">Zero Static Keys Verified</th><td><code data-claim="zeroStaticKeys">${zeroStatic ? 'true' : 'false'}</code></td></tr>
        <tr><th scope="row">Signing Key ID</th><td><code data-claim="keyId">${escapeHtml(signedAttestation?.keyId ?? snapshot.key_id)}</code></td></tr>
        <tr><th scope="row">Snapshot SHA-256</th><td><code data-claim="snapshotDigestSha256">${escapeHtml(snapshot.digest_sha256)}</code></td></tr>
        <tr><th scope="row">Attestation SHA-256</th><td><code>${escapeHtml(signedAttestation?.digestSha256 ?? snapshot.digest_sha256)}</code></td></tr>
        <tr><th scope="row">Ed25519 Signature</th><td><code style="word-break:break-all;">${escapeHtml(signedAttestation?.signatureB64Url ?? snapshot.ed25519_signature)}</code></td></tr>
      </tbody>
    </table>
  </div>
  <h3 style="margin-top:16px;">README Badge Embed</h3>
  <pre><code>[![NHI-Verified](${escapeHtml(baseUrl)}${escapeHtml(badgePath)})](${escapeHtml(baseUrl)}/trust/${escapeHtml(org.slug)})</code></pre>
</section>
`
    : `<section class="card"><p class="muted">No signed inventory snapshot has been published for this organization yet.</p></section>`
}
`;

  // All 13 signed claims verified against BOTH inline expected object AND rendered DOM data-claim nodes (SEC-21)
  const expectedClaims = snapshot
    ? {
        schemaVersion: 'nhi.trust-attestation.v1',
        keyId: signedAttestation?.keyId ?? snapshot.key_id,
        orgSlug: org.slug,
        orgName: org.name,
        snapshotId: snapshot.id,
        snapshotDigestSha256: snapshot.digest_sha256,
        postureScore: snapshot.posture_score,
        blastRadiusScore: snapshot.blast_radius_score,
        grade: snapshot.grade,
        staticKeyCount: snapshot.static_key_count,
        zeroStaticKeys: zeroStatic,
        identityCount: snapshot.identity_count,
        observedAt: snapshot.created_at,
      }
    : null;

  const scriptJs =
    signedAttestation && expectedClaims && nonce
      ? `
(async function() {
  const statusEl = document.getElementById('verify-status');
  const detailEl = document.getElementById('verify-detail');
  const att = ${safeJsonForScript(signedAttestation)};
  const expected = ${safeJsonForScript(expectedClaims)};
  const CANONICAL_SIG_RE = /^[A-Za-z0-9_-]{85}[AQgw]$/;

  function b64uToBytes(b64u) {
    if (typeof b64u !== 'string' || !CANONICAL_SIG_RE.test(b64u)) {
      throw new Error('Ed25519 signature is not canonical 86-char unpadded Base64URL');
    }
    const norm = b64u.replace(/-/g, '+').replace(/_/g, '/');
    const pad = '='.repeat((4 - (norm.length % 4)) % 4);
    const bin = atob(norm + pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bytesToHex(bytes) {
    let hex = '';
    for (let i = 0; i < bytes.length; i++) {
      hex += bytes[i].toString(16).padStart(2, '0');
    }
    return hex;
  }

  function readDomClaim(name) {
    const el = document.querySelector('[data-claim="' + name + '"]');
    if (!el) throw new Error('Rendered DOM missing claim element: ' + name);
    return (el.textContent || '').trim();
  }

  try {
    if (typeof att.keyId !== 'string' || att.keyId.trim().length === 0) {
      throw new Error('Signed attestation missing non-empty keyId');
    }
    const jwksRes = await fetch('/.well-known/nhi-jwks.json');
    if (!jwksRes.ok) {
      throw new Error('JWKS endpoint returned HTTP ' + jwksRes.status);
    }
    const jwks = await jwksRes.json();
    if (!jwks || !Array.isArray(jwks.keys)) {
      throw new Error('Published JWKS response is missing a valid keys array');
    }
    const key = jwks.keys.find(function(k) { return k && typeof k.kid === 'string' && k.kid === att.keyId; });
    if (!key) throw new Error('Signing key kid=' + att.keyId + ' not found in published JWKS');
    if (key.d !== undefined || key.kty !== 'OKP' || key.crv !== 'Ed25519' || typeof key.x !== 'string') {
      throw new Error('Published JWK failed public Ed25519 validation');
    }
    const sig = b64uToBytes(att.signatureB64Url);
    if (sig.byteLength !== 64) {
      throw new Error('Invalid Ed25519 signature byte length');
    }
    const data = new TextEncoder().encode(att.canonicalPayload);
    const digestBuf = await crypto.subtle.digest('SHA-256', data);
    const computedDigest = bytesToHex(new Uint8Array(digestBuf));
    if (computedDigest !== att.digestSha256) {
      throw new Error('Canonical attestation SHA-256 digest mismatch');
    }
    const parsed = JSON.parse(att.canonicalPayload);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Canonical attestation payload is not a JSON object');
    }
    if (parsed.schemaVersion !== 'nhi.trust-attestation.v1') {
      throw new Error('Unexpected trust attestation schemaVersion');
    }
    const claimKeys = [
      'schemaVersion',
      'keyId',
      'orgSlug',
      'orgName',
      'snapshotId',
      'snapshotDigestSha256',
      'postureScore',
      'blastRadiusScore',
      'grade',
      'staticKeyCount',
      'zeroStaticKeys',
      'identityCount',
      'observedAt'
    ];
    for (let i = 0; i < claimKeys.length; i++) {
      const k = claimKeys[i];
      if (parsed[k] !== expected[k]) {
        throw new Error('Signed attestation claim mismatch for ' + k);
      }
      if (readDomClaim(k) !== String(parsed[k])) {
        throw new Error('Rendered DOM does not match signed claim ' + k);
      }
    }
    if (parsed.keyId !== att.keyId) {
      throw new Error('Signed attestation keyId does not match envelope keyId');
    }
    const pubKey = await crypto.subtle.importKey(
      'jwk',
      { kty: 'OKP', crv: 'Ed25519', x: key.x },
      { name: 'Ed25519' },
      false,
      ['verify']
    );
    const ok = await crypto.subtle.verify('Ed25519', pubKey, sig, data);
    if (ok) {
      statusEl.className = 'badge badge-emerald';
      statusEl.textContent = 'CRYPTOGRAPHICALLY VERIFIED (Ed25519)';
      detailEl.textContent = 'Browser WebCrypto verified SHA-256 digest, all 13 DOM-bound claims, keyId, and Ed25519 signature against JWKS kid=' + key.kid + '.';
    } else {
      statusEl.className = 'badge badge-crimson';
      statusEl.textContent = 'SIGNATURE VERIFICATION FAILED';
      detailEl.textContent = 'Ed25519 signature did not match published JWKS key.';
    }
  } catch (err) {
    statusEl.className = 'badge badge-amber';
    statusEl.textContent = 'VERIFICATION ERROR';
    detailEl.textContent = err && err.message ? err.message : 'Browser WebCrypto Ed25519 unavailable';
  }
})();
`
      : undefined;

  return renderLayout({
    title: `${org.name} Trust Portal`,
    description: `Cryptographically verifiable NHI security posture for ${org.name}.`,
    activePath: `/trust/${org.slug}`,
    bodyHtml,
    nonce: nonce || undefined,
    scriptJs,
    showcaseOrgSlug: vm.showcaseOrgSlug,
  });
}

export function buildTrustAttestationPayload(
  org: OrgRow,
  snapshot: SnapshotRow,
  keyId: string,
): Record<string, unknown> {
  return {
    schemaVersion: 'nhi.trust-attestation.v1',
    keyId,
    orgSlug: org.slug,
    orgName: org.name,
    snapshotId: snapshot.id,
    snapshotDigestSha256: snapshot.digest_sha256,
    postureScore: snapshot.posture_score,
    blastRadiusScore: snapshot.blast_radius_score,
    grade: snapshot.grade,
    staticKeyCount: snapshot.static_key_count,
    zeroStaticKeys: snapshot.zero_static_keys === 1,
    identityCount: snapshot.identity_count,
    observedAt: snapshot.created_at,
  };
}

export { canonicalJson };
