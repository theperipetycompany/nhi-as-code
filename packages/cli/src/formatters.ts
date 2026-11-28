/**
 * Output formatters for NHI-as-Code CLI:
 * - Terminal ANSI/ASCII report (with ANSI/OSC stripping on dynamic strings)
 * - Canonical JSON report (`redactObjectSecrets` before canonicalization)
 * - SARIF 2.1.0 (delegates to shared `buildSarifReport` from `@nhi-as-code/core`, CR-50/CR-81)
 * - GitHub-Flavored Markdown summary (using shared `sanitizeMarkdownInline`, including Low/Info counts)
 * - Terminal-formatted offboarding playbook (distinct from Markdown, CR-54)
 *
 * CRITICAL INVARIANT (INV-7):
 * Every formatter runs its final output through `redactSecrets()` BEFORE returning,
 * guaranteeing zero raw credentials can ever be printed to stdout or written to disk.
 */

import {
  buildSarifReport,
  canonicalJson,
  redactObjectSecrets,
  redactSecrets,
  sanitizeMarkdownInline,
} from '../../core/src/index.ts';
import type {
  BlastRadiusReport,
  MigrationPatch,
  NhiRecord,
  Severity,
  WorkflowFinding,
} from '../../core/src/index.ts';

export type OutputFormat = 'terminal' | 'json' | 'sarif' | 'markdown';

export interface FormatReportOptions {
  readonly noColor?: boolean;
  readonly workflowFindings?: readonly WorkflowFinding[];
  readonly identities?: readonly NhiRecord[];
  readonly warnings?: readonly string[];
  readonly filesScanned?: number;
}

const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  magenta: '\x1b[35m',
  cyan: '\x1b[36m',
} as const;

function colorize(text: string, code: string, enabled: boolean): string {
  return enabled ? `${code}${text}${ANSI.reset}` : text;
}

function severityColor(sev: Severity): string {
  switch (sev) {
    case 'critical':
      return ANSI.red;
    case 'high':
      return ANSI.magenta;
    case 'medium':
      return ANSI.yellow;
    case 'low':
      return ANSI.cyan;
    case 'info':
      return ANSI.dim;
  }
}

function gradeColor(grade: BlastRadiusReport['grade']): string {
  switch (grade) {
    case 'critical':
      return ANSI.red;
    case 'high':
      return ANSI.magenta;
    case 'medium':
      return ANSI.yellow;
    case 'low':
      return ANSI.green;
  }
}

/**
 * Strips ANSI/OSC escape sequences and ASCII/C1 control characters from untrusted
 * dynamic strings before printing to terminal (prevents terminal spoofing / log injection).
 */
export function sanitizeTerminalText(text: string): string {
  const withoutAnsi = String(text)
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?/g, '')
    .replace(/\x9d[^\x07\x9c]*(?:\x07|\x9c)?/g, '')
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '')
    .replace(/\x9b[0-9;?]*[ -/]*[@-~]/g, '')
    .replace(/\x1b[@-Z\\-_]/g, '');
  return withoutAnsi.replace(/[\u0000-\u001F\u007F-\u009F]/g, ' ');
}

export function formatTerminalReport(
  report: BlastRadiusReport,
  options?: FormatReportOptions,
): string {
  const useColor = !(options?.noColor ?? Boolean(process.env['NO_COLOR']));
  const lines: string[] = [];

  lines.push(colorize('========================================================================', ANSI.cyan, useColor));
  lines.push(colorize('  NHI-as-Code  |  GhostAction Blast-Radius & Non-Human Identity Audit', ANSI.bold, useColor));
  lines.push(colorize('========================================================================', ANSI.cyan, useColor));
  lines.push(`  Org:                ${sanitizeTerminalText(report.orgId)}`);
  lines.push(`  Generated At:       ${sanitizeTerminalText(report.generatedAt)}`);
  const scannedFiles = options?.filesScanned ?? report.filesScanned;
  if (scannedFiles !== undefined) {
    lines.push(`  Repo Files Scanned: ${scannedFiles}`);
  }
  lines.push(
    `  Blast-Radius Score: ${colorize(`${report.blastRadiusScore}/100 (${report.grade.toUpperCase()})`, gradeColor(report.grade), useColor)}   |   Posture Score: ${colorize(`${report.postureScore}/100`, ANSI.bold, useColor)}`,
  );
  lines.push(
    `  Identities:         ${report.totalIdentities} total (${report.staticKeyCount} static, ${report.shortLivedCount} short-lived/OIDC, ${report.orphanedCount} orphaned)`,
  );
  lines.push(
    `  Zero Static Keys:   ${report.zeroStaticKeys ? colorize('YES', ANSI.green, useColor) : colorize('NO', ANSI.red, useColor)}   |   Unpinned Actions: ${report.unpinnedActionCount}`,
  );
  lines.push(
    `  Severity Counts:    CRITICAL=${report.severityCounts.critical}  HIGH=${report.severityCounts.high}  MEDIUM=${report.severityCounts.medium}  LOW=${report.severityCounts.low}  INFO=${report.severityCounts.info}`,
  );

  if (report.ghostActionChainDetected) {
    lines.push('');
    lines.push(
      colorize(
        '  [!] GHOSTACTION CHAIN DETECTED: Unpinned GitHub Actions + static long-lived secrets create a critical exfiltration blast radius!',
        ANSI.red,
        useColor,
      ),
    );
  }

  const activeProviders = report.providerBreakdown.filter(
    (p) => p.totalIdentities > 0 || p.findingCount > 0,
  );
  if (activeProviders.length > 0) {
    lines.push('');
    lines.push(colorize('Provider Breakdown', ANSI.bold, useColor));
    lines.push('  PROVIDER           IDENTITIES   STATIC   ORPHANED   FINDINGS   CRITICAL');
    lines.push('  -----------------------------------------------------------------------');
    for (const p of activeProviders) {
      const prov = sanitizeTerminalText(p.provider).padEnd(18);
      const tot = String(p.totalIdentities).padStart(10);
      const stat = String(p.staticKeyCount).padStart(8);
      const orph = String(p.orphanedCount).padStart(10);
      const fnd = String(p.findingCount).padStart(10);
      const crit = String(p.criticalFindingCount).padStart(10);
      lines.push(`  ${prov}${tot}${stat}${orph}${fnd}${crit}`);
    }
  }

  lines.push('');
  lines.push(colorize(`Findings (${report.findings.length})`, ANSI.bold, useColor));
  if (report.findings.length === 0) {
    lines.push(colorize('  Zero open NHI or CI/CD supply-chain findings.', ANSI.green, useColor));
  } else {
    for (const f of report.findings) {
      const tag = colorize(`[${f.severity.toUpperCase().padEnd(8)}]`, severityColor(f.severity), useColor);
      lines.push(
        `  ${tag} ${sanitizeTerminalText(f.ruleId)} (${sanitizeTerminalText(f.provider)}) ${sanitizeTerminalText(f.resourceLabel)}`,
      );
      lines.push(`             ${sanitizeTerminalText(f.title)}`);
      lines.push(`             Fix: ${sanitizeTerminalText(f.remediationHint)}`);
    }
  }

  if (options?.warnings && options.warnings.length > 0) {
    lines.push('');
    lines.push(colorize('Collector Notices', ANSI.yellow, useColor));
    for (const w of options.warnings) {
      lines.push(`  - ${sanitizeTerminalText(w)}`);
    }
  }

  lines.push('');
  return redactSecrets(lines.join('\n'));
}

export function formatJsonReport(
  report: BlastRadiusReport,
  options?: FormatReportOptions,
): string {
  const envelope: Record<string, unknown> = {
    report,
    ...(options?.identities ? { identities: options.identities } : {}),
    ...(options?.workflowFindings ? { workflowFindings: options.workflowFindings } : {}),
    ...(options?.warnings && options.warnings.length > 0 ? { warnings: options.warnings } : {}),
    ...(options?.filesScanned !== undefined ? { filesScanned: options.filesScanned } : {}),
  };
  const scrubbedEnvelope = redactObjectSecrets(envelope);
  const canonical = JSON.parse(canonicalJson(scrubbedEnvelope)) as unknown;
  return redactSecrets(JSON.stringify(canonical, null, 2) + '\n');
}

/**
 * Generates a valid SARIF 2.1.0 JSON document using the shared `@nhi-as-code/core`
 * `buildSarifReport()` static rule catalog (CR-50, CR-81).
 */
export function formatSarifReport(
  report: BlastRadiusReport,
  _options?: FormatReportOptions,
): string {
  // Pass `report` directly (without `workflowFindings` override) so BOTH cloud NHI
  // findings AND static workflow findings in `report.findings` are emitted using the
  // static generic SARIF_RULE_CATALOG, percent-encoded URIs, and line-independent fingerprints.
  const sarif = buildSarifReport(report, { toolVersion: '1.0.0' });
  return redactSecrets(JSON.stringify(sarif, null, 2) + '\n');
}

function escapeMdCell(text: string): string {
  return sanitizeMarkdownInline(sanitizeTerminalText(text));
}

export function formatMarkdownReport(
  report: BlastRadiusReport,
  options?: FormatReportOptions,
): string {
  const lines: string[] = [
    `# NHI-as-Code Audit Report — \`${escapeMdCell(report.orgId)}\``,
    '',
    `- **Generated At**: \`${escapeMdCell(report.generatedAt)}\``,
    `- **GhostAction Blast-Radius Score**: **${report.blastRadiusScore}/100** (${report.grade.toUpperCase()})`,
    `- **NHI Posture Score**: **${report.postureScore}/100**`,
    `- **Zero Static Keys**: ${report.zeroStaticKeys ? 'YES' : 'NO'}`,
    `- **GhostAction Exfiltration Chain**: ${report.ghostActionChainDetected ? 'DETECTED (CRITICAL)' : 'None'}`,
    '',
    '## Summary Metrics',
    '',
    '| Metric | Count |',
    '| --- | ---: |',
    `| Total Monitored NHIs | ${report.totalIdentities} |`,
    `| Static Long-Lived Keys | ${report.staticKeyCount} |`,
    `| Short-Lived / OIDC Identities | ${report.shortLivedCount} |`,
    `| Orphaned / Offboarded Identities | ${report.orphanedCount} |`,
    `| Unpinned GitHub Actions | ${report.unpinnedActionCount} |`,
    `| Critical Findings | ${report.severityCounts.critical} |`,
    `| High Findings | ${report.severityCounts.high} |`,
    `| Medium Findings | ${report.severityCounts.medium} |`,
    `| Low Findings | ${report.severityCounts.low} |`,
    `| Info Findings | ${report.severityCounts.info} |`,
    '',
    '## Findings',
    '',
  ];

  if (report.findings.length === 0) {
    lines.push('Zero open NHI or CI supply-chain findings.');
  } else {
    lines.push('| Severity | Rule | Provider | Resource | Title | Remediation |');
    lines.push('| --- | --- | --- | --- | --- | --- |');
    for (const f of report.findings) {
      lines.push(
        `| **${f.severity.toUpperCase()}** | \`${escapeMdCell(f.ruleId)}\` | \`${escapeMdCell(f.provider)}\` | \`${escapeMdCell(f.resourceLabel)}\` | ${escapeMdCell(f.title)} | ${escapeMdCell(f.remediationHint)} |`,
      );
    }
  }

  if (options?.warnings && options.warnings.length > 0) {
    lines.push('', '## Collector Notices', '');
    for (const w of options.warnings) {
      lines.push(`- ${escapeMdCell(w)}`);
    }
  }

  return redactSecrets(lines.join('\n') + '\n');
}

export function formatReport(
  format: OutputFormat,
  report: BlastRadiusReport,
  options?: FormatReportOptions,
): string {
  switch (format) {
    case 'json':
      return formatJsonReport(report, options);
    case 'sarif':
      return formatSarifReport(report, options);
    case 'markdown':
      return formatMarkdownReport(report, options);
    case 'terminal':
      return formatTerminalReport(report, options);
  }
}

/**
 * Computes a Markdown fenced-code-block delimiter guaranteed to be strictly longer
 * than any backtick run present inside `content` (SEC-29).
 */
function computeSafeBacktickFence(content: string): string {
  let maxRun = 0;
  let currentRun = 0;
  for (let i = 0; i < content.length; i++) {
    if (content.charCodeAt(i) === 96) {
      currentRun += 1;
      if (currentRun > maxRun) maxRun = currentRun;
    } else {
      currentRun = 0;
    }
  }
  return '`'.repeat(Math.max(3, maxRun + 1));
}

export function formatPatchesPreview(
  patches: readonly MigrationPatch[],
  format: 'terminal' | 'json' | 'markdown',
  noColor = false,
): string {
  if (format === 'json') {
    const scrubbed = redactObjectSecrets({ patches });
    return redactSecrets(JSON.stringify(scrubbed, null, 2) + '\n');
  }

  if (format === 'markdown') {
    const md: string[] = ['# NHI-as-Code Remediation Previews (Non-Destructive)', ''];
    for (const patch of patches) {
      md.push(
        `## ${sanitizeMarkdownInline(sanitizeTerminalText(patch.title))}`,
        '',
        sanitizeMarkdownInline(sanitizeTerminalText(patch.summary)),
        '',
      );
      for (const file of patch.files) {
        const body = file.content.trimEnd();
        const fence = computeSafeBacktickFence(body);
        const safeLang = String(file.language ?? '').replace(/[^a-zA-Z0-9_-]/g, '');
        md.push(
          `### \`${sanitizeMarkdownInline(sanitizeTerminalText(file.path))}\``,
          '',
          sanitizeMarkdownInline(sanitizeTerminalText(file.description)),
          '',
          `${fence}${safeLang}`,
          body,
          fence,
          '',
        );
      }
      if (patch.warnings.length > 0) {
        md.push('**Warnings:**');
        for (const w of patch.warnings) {
          md.push(`- ${sanitizeMarkdownInline(sanitizeTerminalText(w))}`);
        }
        md.push('');
      }
    }
    return redactSecrets(md.join('\n') + '\n');
  }

  const useColor = !(noColor || Boolean(process.env['NO_COLOR']));
  const out: string[] = [
    colorize('========================================================================', ANSI.cyan, useColor),
    colorize('  NHI-as-Code  |  Deterministic Remediation Preview (Read-Only)', ANSI.bold, useColor),
    colorize('========================================================================', ANSI.cyan, useColor),
  ];

  for (const patch of patches) {
    out.push('');
    out.push(colorize(`[${sanitizeTerminalText(patch.kind)}] ${sanitizeTerminalText(patch.title)}`, ANSI.bold, useColor));
    out.push(`  ${sanitizeTerminalText(patch.summary)}`);
    for (const file of patch.files) {
      out.push('');
      out.push(colorize(`--- PREVIEW FILE: ${sanitizeTerminalText(file.path)} (${sanitizeTerminalText(file.language)}) ---`, ANSI.yellow, useColor));
      const safeLines = file.content
        .trimEnd()
        .split(/\r?\n/)
        .map((l) => sanitizeTerminalText(l))
        .join('\n');
      out.push(safeLines);
    }
    if (patch.warnings.length > 0) {
      out.push('');
      out.push(colorize('  Warnings:', ANSI.yellow, useColor));
      for (const w of patch.warnings) {
        out.push(`   - ${sanitizeTerminalText(w)}`);
      }
    }
  }
  out.push('');
  return redactSecrets(out.join('\n'));
}

interface ParsedOffboardJson {
  readonly orgId?: string;
  readonly subject?: string;
  readonly generatedAt?: string;
  readonly affectedCount?: number;
  readonly affectedProviders?: readonly string[];
  readonly items?: ReadonlyArray<{
    readonly priority: string;
    readonly provider: string;
    readonly identityId: string;
    readonly displayLabel: string;
    readonly kind: string;
    readonly privilegeLevel: string;
    readonly isStaticKey: boolean;
    readonly preCheckStep: string;
    readonly cliRevocationCommand: string;
  }>;
}

/**
 * Renders a human-readable ANSI/ASCII terminal offboarding playbook (CR-54, distinct from Markdown).
 */
export function formatOffboardTerminal(patch: MigrationPatch, noColor = false): string {
  const useColor = !(noColor || Boolean(process.env['NO_COLOR']));
  const jsonFile = patch.files.find((f) => f.language === 'json');
  let parsed: ParsedOffboardJson | undefined;
  if (jsonFile) {
    try {
      parsed = JSON.parse(jsonFile.content) as ParsedOffboardJson;
    } catch {
      parsed = undefined;
    }
  }

  const lines: string[] = [
    colorize('========================================================================', ANSI.cyan, useColor),
    colorize('  NHI-as-Code  |  Offboarding Revocation Playbook (Human-Reviewed)', ANSI.bold, useColor),
    colorize('========================================================================', ANSI.cyan, useColor),
    `  Subject:            ${sanitizeTerminalText(parsed?.subject ?? patch.metadata['subject'] ?? 'unknown')}`,
    `  Organization:       ${sanitizeTerminalText(parsed?.orgId ?? patch.metadata['orgId'] ?? 'local-org')}`,
    `  Generated At:       ${sanitizeTerminalText(parsed?.generatedAt ?? '')}`,
    `  Affected NHIs:      ${parsed?.affectedCount ?? 0}`,
    `  Affected Providers: ${(parsed?.affectedProviders?.length ?? 0) > 0 ? parsed!.affectedProviders!.map(sanitizeTerminalText).join(', ') : 'none'}`,
    `  Safety Policy:      ${colorize('Human-in-the-loop required (auto-delete disabled)', ANSI.yellow, useColor)}`,
    '',
  ];

  const items = parsed?.items ?? [];
  if (items.length === 0) {
    lines.push(colorize('  No Non-Human Identities matched this employee in the inventory.', ANSI.green, useColor));
  } else {
    lines.push(colorize('Prioritized Revocation Queue', ANSI.bold, useColor));
    for (let i = 0; i < items.length; i++) {
      const item = items[i]!;
      const prioColor =
        item.priority === 'P0-CRITICAL'
          ? ANSI.red
          : item.priority === 'P1-HIGH'
            ? ANSI.magenta
            : ANSI.yellow;
      lines.push('');
      lines.push(
        `  ${i + 1}. ${colorize(`[${sanitizeTerminalText(item.priority)}]`, prioColor, useColor)} ${sanitizeTerminalText(item.provider)} — ${sanitizeTerminalText(item.displayLabel)}`,
      );
      lines.push(
        `     ID: ${sanitizeTerminalText(item.identityId)}  |  Kind: ${sanitizeTerminalText(item.kind)}  |  Privilege: ${sanitizeTerminalText(item.privilegeLevel)}  |  Static: ${item.isStaticKey ? 'yes' : 'no'}`,
      );
      lines.push(`     1) Pre-Check:  ${sanitizeTerminalText(item.preCheckStep)}`);
      lines.push(`     2) Command:    ${sanitizeTerminalText(item.cliRevocationCommand)}`);
    }
  }

  lines.push('');
  return redactSecrets(lines.join('\n'));
}
