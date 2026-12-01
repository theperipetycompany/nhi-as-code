/**
 * Shared Dark-Mode Developer-Security SSR Layout & Design System.
 * Zero external assets/fonts/CDNs (INV-1, INV-6 strict CSP).
 * Accessible skip-link, WCAG AA contrast, focus-visible outlines, responsive tables (L-13).
 */

import { escapeHtml, safeUrl } from '../security.ts';

const SHOWCASE_SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;

export interface LayoutOptions {
  readonly title: string;
  readonly description?: string;
  readonly activePath?: string;
  readonly bodyHtml: string;
  readonly nonce?: string;
  readonly scriptJs?: string;
  readonly showcaseOrgSlug?: string;
}

const BASE_CSS = `
:root {
  --bg: #070b14;
  --bg-card: #0f172a;
  --bg-elev: #111c33;
  --border: #1e293b;
  --border-hi: #334155;
  --text: #e2e8f0;
  --muted: #94a3b8;
  --accent: #38bdf8;
  --emerald: #10b981;
  --amber: #f59e0b;
  --orange: #f97316;
  --crimson: #ef4444;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}
* { box-sizing: border-box; }
html, body {
  margin: 0; padding: 0;
  background: var(--bg); color: var(--text);
  font-family: var(--sans); line-height: 1.55;
  -webkit-font-smoothing: antialiased;
}
.skip-link {
  position: absolute; left: -9999px; top: 8px; z-index: 100;
  background: #0369a1; color: #ffffff; padding: 8px 14px;
  border-radius: 6px; font-weight: 600;
}
.skip-link:focus { left: 12px; }
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
a:focus-visible, button:focus-visible, input:focus-visible, textarea:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: 2px;
}
code, pre, textarea.code {
  font-family: var(--mono); font-size: 0.875rem;
}
pre {
  background: #050811; border: 1px solid var(--border);
  border-radius: 8px; padding: 14px 16px;
  overflow-x: auto; margin: 12px 0; color: #cbd5e1;
}
.container { max-width: 1120px; margin: 0 auto; padding: 0 20px; }
header.topbar {
  border-bottom: 1px solid var(--border);
  background: rgba(7, 11, 20, 0.92);
  position: sticky; top: 0; z-index: 20;
}
.topbar-inner {
  display: flex; align-items: center; justify-content: space-between;
  padding: 14px 20px; max-width: 1120px; margin: 0 auto; gap: 16px;
  flex-wrap: wrap;
}
.brand {
  display: flex; align-items: center; gap: 10px;
  font-weight: 700; font-size: 1.05rem; color: #f8fafc;
}
.brand-dot {
  width: 10px; height: 10px; border-radius: 50%;
  background: var(--emerald); box-shadow: 0 0 10px var(--emerald);
}
nav.nav-links { display: flex; gap: 18px; align-items: center; flex-wrap: wrap; }
nav.nav-links a { color: var(--muted); font-size: 0.92rem; font-weight: 500; }
nav.nav-links a.active, nav.nav-links a:hover { color: #f8fafc; text-decoration: none; }
main { padding: 36px 0 72px; }
.card {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: 12px; padding: 22px; margin-bottom: 20px;
}
.grid { display: grid; gap: 18px; }
.grid-2 { grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); }
.grid-3 { grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); }
.grid-4 { grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); }
.badge {
  display: inline-flex; align-items: center; gap: 6px;
  padding: 3px 10px; border-radius: 999px; font-size: 0.78rem;
  font-weight: 600; letter-spacing: 0.02em; text-transform: uppercase;
  border: 1px solid var(--border-hi); background: var(--bg-elev); color: var(--text);
}
.badge-emerald { background: rgba(16,185,129,0.14); border-color: rgba(16,185,129,0.45); color: #6ee7b7; }
.badge-amber { background: rgba(245,158,11,0.14); border-color: rgba(245,158,11,0.45); color: #fcd34d; }
.badge-orange { background: rgba(249,115,22,0.14); border-color: rgba(249,115,22,0.45); color: #fdba74; }
.badge-crimson { background: rgba(239,68,68,0.15); border-color: rgba(239,68,68,0.5); color: #fca5a5; }
.btn {
  display: inline-flex; align-items: center; justify-content: center; gap: 8px;
  padding: 10px 16px; border-radius: 8px; font-weight: 600; font-size: 0.92rem;
  border: 1px solid var(--border-hi); background: var(--bg-elev); color: #f8fafc;
  cursor: pointer; text-decoration: none;
}
.btn:hover { border-color: var(--accent); text-decoration: none; }
.btn-primary {
  background: #0369a1; border-color: #38bdf8; color: #ffffff;
}
.btn-primary:hover { background: #075985; }
.btn-sm { padding: 6px 11px; font-size: 0.82rem; }
.muted { color: var(--muted); }
h1 { font-size: 2.2rem; line-height: 1.2; margin: 0 0 12px; color: #f8fafc; }
h2 { font-size: 1.45rem; margin: 0 0 12px; color: #f8fafc; }
h3 { font-size: 1.1rem; margin: 0 0 8px; color: #f8fafc; }
.table-wrap { overflow-x: auto; -webkit-overflow-scrolling: touch; }
table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { color: var(--muted); font-weight: 600; font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.04em; }
textarea, input[type="text"], input[type="password"] {
  width: 100%; background: #050811; color: #e2e8f0;
  border: 1px solid var(--border-hi); border-radius: 8px; padding: 10px 12px;
  font-family: var(--mono); font-size: 0.86rem;
}
.metric { font-size: 1.9rem; font-weight: 700; color: #f8fafc; font-family: var(--mono); }
footer.site-footer {
  border-top: 1px solid var(--border); padding: 28px 0; color: var(--muted); font-size: 0.86rem;
}
.footer-inner {
  display: flex; justify-content: space-between; align-items: center; gap: 16px; flex-wrap: wrap;
}
`;

export function normalizeShowcaseOrgSlug(raw: string | undefined): string | null {
  const candidate = (raw ?? '').trim().toLowerCase();
  if (!candidate || !SHOWCASE_SLUG_RE.test(candidate)) {
    return null;
  }
  return candidate;
}

export function renderLayout(options: LayoutOptions): string {
  const active = options.activePath ?? '';
  const showcaseSlug = normalizeShowcaseOrgSlug(options.showcaseOrgSlug);

  // Omit `/admin` from public marketing navbar (L-11) and omit `/trust/...` unless showcase slug configured (CR-33)
  const navItems: Array<{ readonly href: string; readonly label: string }> = [
    { href: '/', label: 'Scanner' },
    { href: '/security', label: 'Security' },
  ];
  if (showcaseSlug) {
    navItems.push({ href: `/trust/${showcaseSlug}`, label: 'Live Trust Portal' });
  }
  navItems.push({ href: '/docs', label: 'Docs & CLI' });

  const navHtml = navItems
    .map((item) => {
      const isCurrent = active === item.href;
      return `<a href="${escapeHtml(safeUrl(item.href))}"${
        isCurrent ? ' class="active" aria-current="page"' : ''
      }>${escapeHtml(item.label)}</a>`;
    })
    .join('');

  const scriptBlock =
    options.scriptJs && options.nonce
      ? `<script nonce="${escapeHtml(options.nonce)}">${options.scriptJs}</script>`
      : '';

  return [
    '<!DOCTYPE html>',
    '<html lang="en">',
    '<head>',
    '<meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    `<title>${escapeHtml(options.title)} — NHI-as-Code</title>`,
    options.description
      ? `<meta name="description" content="${escapeHtml(options.description)}">`
      : '',
    `<style>${BASE_CSS}</style>`,
    '</head>',
    '<body>',
    '<a class="skip-link" href="#main-content">Skip to content</a>',
    '<header class="topbar">',
    '  <div class="topbar-inner">',
    '    <a class="brand" href="/"><span class="brand-dot" aria-hidden="true"></span>NHI-as-Code</a>',
    `    <nav class="nav-links" aria-label="Primary">${navHtml}</nav>`,
    '  </div>',
    '</header>',
    '<main id="main-content" class="container">',
    options.bodyHtml,
    '</main>',
    '<footer class="site-footer">',
    '  <div class="container footer-inner">',
    '    <div><strong>NHI-as-Code</strong> · Free Frozen Open-Source Artifact (MIT) · The Peripety Company, LLC (Maine)</div>',
    '    <div style="display:flex;gap:14px;flex-wrap:wrap;">',
    '      <a href="/security">Zero-Secret Architecture</a>',
    '      <a href="/llms.txt">llms.txt</a>',
    '      <a href="/.well-known/nhi-jwks.json">Ed25519 JWKS</a>',
    '      <a href="/legal/terms">Terms</a>',
    '      <a href="/legal/privacy">Privacy</a>',
    '      <a href="/legal/security">Disclosure Policy</a>',
    '    </div>',
    '  </div>',
    '  <div class="container" style="margin-top:10px;font-size:0.78rem;color:var(--muted);">',
    '    Independent open-source software by The Peripety Company, LLC. Not affiliated with, endorsed by, or sponsored by GitHub, Anthropic, OpenAI, Google, or Amazon Web Services (AWS). Provided "AS IS" under the MIT License with zero commercial SLAs.',
    '  </div>',
    '</footer>',
    scriptBlock,
    '</body>',
    '</html>',
  ].join('\n');
}
