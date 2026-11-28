/**
 * Zero-dependency, bounded-size (max 256 KB & 8,000 lines/file), ReDoS-proof static scanner for:
 * - GitHub Actions workflows (`.github/workflows/*.yml`, `*.yaml`)
 * - Terraform IAM / OIDC configs (`*.tf`)
 * - Dockerfiles (`Dockerfile`, `*.dockerfile`)
 *
 * SECURITY GUARANTEES:
 * 1. Fail-closed size & line limits prevent silent truncation bypasses and DoS.
 * 2. Strictly linear-time regexes and line-by-line parsing prevent ReDoS.
 * 3. Every `evidenceSnippet` is redacted via `redactSecrets` so raw credentials
 *    can NEVER leak into findings, logs, D1, or R2.
 */

import { detectRawSecrets, redactSecrets } from './secret-guard.ts';
import type { ProviderId, RemediationType, Severity, WorkflowFinding } from './types.ts';

export const MAX_WORKFLOW_FILE_BYTES = 262_144; // 256 KB
export const MAX_WORKFLOW_LINES = 8_000;
const MAX_SNIPPET_LENGTH = 160;

export class WorkflowFileTooLargeError extends Error {
  readonly filePath: string;
  readonly byteLength: number;
  readonly maxBytes: number;
  readonly lineCount?: number;
  readonly maxLines?: number;

  constructor(
    filePath: string,
    byteLength: number,
    maxBytes: number,
    lineCount?: number,
    maxLines?: number,
  ) {
    const effectiveMaxLines = maxLines ?? MAX_WORKFLOW_LINES;
    const detail =
      lineCount !== undefined
        ? `${lineCount} lines > ${effectiveMaxLines} max lines`
        : `${byteLength} > ${maxBytes} bytes`;
    super(`File "${filePath}" exceeds maximum scannable size (${detail})`);
    this.name = 'WorkflowFileTooLargeError';
    this.filePath = filePath;
    this.byteLength = byteLength;
    this.maxBytes = maxBytes;
    this.lineCount = lineCount;
    this.maxLines = maxLines;
  }
}

export interface ScanFileOptions {
  readonly maxFileBytes?: number;
  readonly maxLines?: number;
}

export interface ScannableFile {
  readonly filePath: string;
  readonly content: string;
}

export interface RepositoryScanResult {
  readonly filesScanned: number;
  readonly skippedOversized: readonly string[];
  readonly findings: readonly WorkflowFinding[];
}

const utf8Encoder = new TextEncoder();

function splitBoundedLines(filePath: string, content: string, options?: ScanFileOptions): string[] {
  const maxBytes = options?.maxFileBytes ?? MAX_WORKFLOW_FILE_BYTES;
  const maxLines = options?.maxLines ?? MAX_WORKFLOW_LINES;
  const byteLength = utf8Encoder.encode(content).byteLength;
  if (byteLength > maxBytes) {
    throw new WorkflowFileTooLargeError(filePath, byteLength, maxBytes);
  }
  const lines = content.split(/\r?\n/);
  if (lines.length > maxLines) {
    throw new WorkflowFileTooLargeError(filePath, byteLength, maxBytes, lines.length, maxLines);
  }
  return lines;
}

function safeSnippet(line: string): string {
  const redacted = redactSecrets(line.trim());
  if (redacted.length <= MAX_SNIPPET_LENGTH) {
    return redacted;
  }
  return `${redacted.slice(0, MAX_SNIPPET_LENGTH - 3)}...`;
}

function makeFindingId(ruleId: string, filePath: string, line: number, index: number): string {
  const cleanPath = filePath.replace(/[^A-Za-z0-9._/-]/g, '_');
  return `${ruleId}:${cleanPath}:L${line}:${index}`;
}

function stripYamlComment(line: string): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble) {
      if (i === 0 || line[i - 1] === ' ' || line[i - 1] === '\t') {
        return line.slice(0, i);
      }
    }
  }
  return line;
}

/**
 * Strips `#`, `//`, and multi-line `/* ... *\/` HCL comments while respecting double-quoted strings (CR-47).
 */
function stripHclComments(line: string, inBlockComment: boolean): { readonly code: string; readonly inBlockComment: boolean } {
  let out = '';
  let inDouble = false;
  let block = inBlockComment;

  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    const next = line[i + 1];

    if (block) {
      if (ch === '*' && next === '/') {
        block = false;
        i += 1;
      }
      continue;
    }

    if (inDouble) {
      out += ch;
      if (ch === '\\' && next !== undefined) {
        out += next;
        i += 1;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }

    if (ch === '"') {
      inDouble = true;
      out += ch;
      continue;
    }
    if (ch === '#') {
      break;
    }
    if (ch === '/' && next === '/') {
      break;
    }
    if (ch === '/' && next === '*') {
      block = true;
      i += 1;
      continue;
    }
    out += ch;
  }

  return { code: out, inBlockComment: block };
}

function countIndent(line: string): number {
  let indent = 0;
  while (indent < line.length && line[indent] === ' ') {
    indent += 1;
  }
  return indent;
}

const STATIC_PAT_SECRET_NAMES = new Set<string>([
  'GH_PAT',
  'GITHUB_PAT',
  'PERSONAL_ACCESS_TOKEN',
  'GH_PERSONAL_ACCESS_TOKEN',
  'PAT',
  'PAT_TOKEN',
  'GH_TOKEN',
  'GH_ADMIN_TOKEN',
  'ADMIN_TOKEN',
  'RELEASE_TOKEN',
  'BOT_PAT',
  'NPM_TOKEN',
  'NODE_AUTH_TOKEN',
  'PYPI_TOKEN',
  'DOCKER_PASSWORD',
  'DOCKERHUB_TOKEN',
]);

const STATIC_CLOUD_OR_SAAS_SECRETS: ReadonlyArray<{
  readonly match: (upperName: string) => boolean;
  readonly provider: ProviderId;
  readonly label: string;
}> = [
  {
    match: (n) => n.includes('STRIPE_') && (n.includes('KEY') || n.includes('SECRET') || n.includes('TOKEN')),
    provider: 'stripe',
    label: 'Stripe API/webhook secret',
  },
  {
    match: (n) => n.includes('OPENAI_') && (n.includes('KEY') || n.includes('TOKEN')),
    provider: 'openai',
    label: 'OpenAI API key',
  },
  {
    match: (n) => n.includes('ANTHROPIC_') && (n.includes('KEY') || n.includes('TOKEN')),
    provider: 'anthropic',
    label: 'Anthropic API key',
  },
  {
    match: (n) => (n.includes('CLOUDFLARE_') || n.startsWith('CF_')) && (n.includes('TOKEN') || n.includes('KEY')),
    provider: 'cloudflare',
    label: 'Cloudflare API token/key',
  },
  {
    match: (n) =>
      (n.includes('GCP_') || n.includes('GOOGLE_')) &&
      (n.includes('KEY') || n.includes('CREDENTIALS') || n.includes('SA_JSON')),
    provider: 'google_workspace',
    label: 'Google Cloud / Workspace service account credential',
  },
];

// Strictly linear-time regexes (disjoint character classes, bounded quantifiers, zero backtracking)
const USES_LINE_RE = /^[ \t]*(?:-[ \t]+)?["']?uses["']?:[ \t]*["']?([A-Za-z0-9._/@:-]+)["']?[ \t]*$/;
const USES_FLOW_LINE_RE =
  /^[ \t]*-[ \t]*\{(?:[^}\n]{0,300},)?[ \t]*["']?uses["']?:[ \t]*["']?([A-Za-z0-9._/@:-]+)["']?[ \t]*(?:,|})/;
const FULL_SHA_RE = /^[0-9a-f]{40}$/;
const DOCKER_DIGEST_RE = /@sha256:[0-9a-f]{64}$/;
const SECRET_EXPR_RE = /\$\{\{[ \t]*secrets\.([A-Za-z0-9_]{1,80})[ \t]*\}\}/g;
const YAML_BLOCK_SCALAR_RE = /^[|>](?:[+-]\d*|\d+[+-]?)?$/;
const WRITE_ALL_PERM_RE = /^["']?permissions["']?:[ \t]*["']?write-all["']?[ \t]*$/;
const PULL_REQUEST_TARGET_RE = /(?:^|[\s\[{,"'])pull_request_target(?:$|[\s\]},"':])/;
const AWS_ENV_VAR_KEY_RE = /^["']?([A-Z0-9_]*AWS_(?:ACCESS_KEY_ID|SECRET_ACCESS_KEY))["']?:/;
const AWS_SECRET_NAME_RE = /(?:^|_)AWS_(?:ACCESS_KEY_ID|SECRET_ACCESS_KEY)$/;
// Allows single `}` inside format('{"t":"{0}"}', ...) without stopping prematurely (CR-46)
const UNTRUSTED_EVENT_EXPR_RE =
  /\$\{\{(?:[^}\n]|}(?!\})){0,200}\bgithub\.(?:event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.(?:ref|label|repo\.default_branch))|comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)|pages\[\d+\]\.page_name|commits\[\d+\]\.(?:message|author\.(?:name|email))|head_commit\.(?:message|author\.(?:name|email)))|head_ref)\b(?:[^}\n]|}(?!\})){0,200}\}\}/;

interface DeferredEnvSecretCandidate {
  readonly line: number;
  readonly rawLine: string;
  readonly secretName: string;
  readonly provider: ProviderId;
  readonly label: string;
}

interface JobSpan {
  readonly name: string;
  readonly startLine: number;
  propIndent: number;
  endLine: number;
  hasEnvironmentProtection: boolean;
  usesSecrets: boolean;
  secretLines: number[];
  deferredSaasSecrets: DeferredEnvSecretCandidate[];
}

interface StepState {
  readonly stepIndent: number;
  isAwsCredentialsAction: boolean;
  isCheckoutAction: boolean;
  usesLine: string;
  usesLineNum: number;
  hasRoleToAssume: boolean;
  hasStaticAwsKeys: boolean;
  awsStaticKeyLines: Array<{ readonly line: number; readonly rawLine: string; readonly keyName: string }>;
  prHeadRefLines: Array<{ readonly line: number; readonly rawLine: string }>;
}

/**
 * Scans a GitHub Actions workflow YAML file for NHI and CI supply-chain risks.
 */
export function scanWorkflowContent(
  filePath: string,
  content: string,
  options?: ScanFileOptions,
): WorkflowFinding[] {
  const lines = splitBoundedLines(filePath, content, options);

  const findings: WorkflowFinding[] = [];
  let seq = 0;

  function addFinding(f: Omit<WorkflowFinding, 'id'>): void {
    seq += 1;
    findings.push({
      id: makeFindingId(f.ruleId, filePath, f.line, seq),
      ...f,
    });
  }

  let hasTopLevelPermissions = false;
  let hasPullRequestTarget = false;
  let pullRequestTargetLine = 0;
  let inOnSection = false;
  let inJobsSection = false;
  let jobsBaseIndent: number | null = null;
  let inRunBlock = false;
  let runBlockIndent = -1;
  let workflowUsesSecrets = false;
  let workflowSecretLine = 0;

  const jobs: JobSpan[] = [];
  let currentJob: JobSpan | null = null;
  let activeStep: StepState | null = null;
  const completedSteps: StepState[] = [];

  function flushStep(): void {
    if (!activeStep) return;
    completedSteps.push(activeStep);
    activeStep = null;
  }

  function flushJob(): void {
    flushStep();
    if (!currentJob) return;
    // Emit deferred NHI-WF-006 only if job lacked `environment:` anywhere in the job (even after `steps:`) (CR-46)
    if (!currentJob.hasEnvironmentProtection) {
      for (const cand of currentJob.deferredSaasSecrets) {
        addFinding({
          ruleId: 'NHI-WF-006',
          severity: 'high',
          provider: cand.provider,
          filePath,
          line: cand.line,
          title: `${cand.label} (secrets.${cand.secretName}) used without GitHub Environment protection`,
          description: `Job exposes static credential \`secrets.${cand.secretName}\` without a protected GitHub \`environment:\` gate, allowing any workflow run or compromised dependency to read it.`,
          evidenceSnippet: safeSnippet(cand.rawLine),
          remediationHint:
            'Scope this secret to a dedicated GitHub Environment with required reviewers/branch policies and rotate on a <=90-day schedule.',
          remediationType: 'manual_rotation',
          secretRefName: cand.secretName,
        });
      }
    }
    currentJob = null;
  }

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const rawLine = lines[i] ?? '';
    const rawTrimmed = rawLine.trim();
    const rawIndent = countIndent(rawLine);

    // Cache per-line safeSnippet so even a 100 KB line with 100 findings is redacted at most once (SEC-05)
    let cachedLineSnippet: string | undefined;
    const getLineSnippet = (): string => {
      if (cachedLineSnippet === undefined) {
        cachedLineSnippet = safeSnippet(rawLine);
      }
      return cachedLineSnippet;
    };

    // Check raw secrets even in comments!
    const rawSecrets = detectRawSecrets(rawLine);
    if (rawSecrets.length > 0) {
      const snippet = getLineSnippet();
      for (const det of rawSecrets) {
        addFinding({
          ruleId: 'NHI-WF-007',
          severity: 'critical',
          provider: det.provider === 'generic' ? 'ci_workflow' : det.provider,
          filePath,
          line: lineNum,
          title: `Hardcoded raw credential literal (${det.ruleId})`,
          description: `Workflow file contains a raw credential matching "${det.ruleId}". Hardcoded secrets in Git are immediately compromised.`,
          evidenceSnippet: snippet,
          remediationHint: 'Revoke and rotate the exposed credential immediately, purge it from workflow files, and migrate to OIDC or short-lived tokens.',
          remediationType: det.provider === 'aws_iam' ? 'aws_oidc' : 'manual_rotation',
        });
      }
    }

    if (rawTrimmed.length === 0) {
      continue;
    }

    // Track multi-line `run:` block scalars BEFORE YAML `#` comment stripping so `# ${{ ... }}`
    // inside shell scripts is ALWAYS evaluated (GitHub Actions evaluates expressions before shell — SEC-08)
    if (inRunBlock) {
      if (rawIndent <= runBlockIndent) {
        inRunBlock = false;
        runBlockIndent = -1;
      } else if (UNTRUSTED_EVENT_EXPR_RE.test(rawLine)) {
        addFinding({
          ruleId: 'NHI-WF-008',
          severity: 'high',
          provider: 'ci_workflow',
          filePath,
          line: lineNum,
          title: 'Untrusted GitHub event expression interpolated in shell run block',
          description:
            'Interpolating attacker-controlled `${{ github.event.* }}` directly inside `run:` enables arbitrary command execution and secret exfiltration.',
          evidenceSnippet: getLineSnippet(),
          remediationHint: 'Pass untrusted event values via step `env:` variables and quote them as `"$VAR"` in shell commands.',
          remediationType: 'manual_rotation',
        });
      }
    }

    const line = inRunBlock ? rawLine : stripYamlComment(rawLine);
    const trimmed = line.trim();

    if (trimmed.length === 0) {
      continue;
    }

    const indent = countIndent(line);

    // Track top-level YAML sections
    if (indent === 0) {
      if (/^["']?permissions["']?:/.test(trimmed)) {
        hasTopLevelPermissions = true;
      }
      if (/^["']?on["']?:/.test(trimmed)) {
        inOnSection = true;
        inJobsSection = false;
        flushJob();
      } else if (/^["']?jobs["']?:/.test(trimmed)) {
        inJobsSection = true;
        inOnSection = false;
        jobsBaseIndent = null;
      } else if (/^["']?[A-Za-z0-9_-]+["']?:/.test(trimmed)) {
        inOnSection = false;
        inJobsSection = false;
        flushJob();
      }
    }

    // Detect `pull_request_target` trigger (inline, array syntax, multiline, or quoted)
    if (inOnSection && PULL_REQUEST_TARGET_RE.test(line)) {
      hasPullRequestTarget = true;
      if (pullRequestTargetLine === 0) pullRequestTargetLine = lineNum;
    }

    // Detect `permissions: write-all` (unquoted or quoted key/value) anywhere (CR-46)
    if (!inRunBlock && WRITE_ALL_PERM_RE.test(trimmed)) {
      addFinding({
        ruleId: 'NHI-WF-002A',
        severity: 'critical',
        provider: 'github',
        filePath,
        line: lineNum,
        title: 'Overly permissive `permissions: write-all` token grant',
        description:
          'Granting `write-all` gives every step (and any compromised third-party Action) write access to repository contents, packages, deployments, and OIDC tokens.',
        evidenceSnippet: getLineSnippet(),
        remediationHint: 'Replace `permissions: write-all` with explicit least-privilege scopes (e.g., `contents: read`).',
        remediationType: 'action_pinning',
      });
    }

    // Track job boundaries dynamically (supports 2-space, 4-space, or custom indentation)
    if (inJobsSection && indent > 0 && !inRunBlock) {
      if (jobsBaseIndent === null && /^["']?[A-Za-z0-9_-]+["']?:[ \t]*$/.test(trimmed)) {
        jobsBaseIndent = indent;
      }

      if (jobsBaseIndent !== null && indent === jobsBaseIndent && /^["']?[A-Za-z0-9_-]+["']?:[ \t]*$/.test(trimmed)) {
        flushJob();
        const cleanJobName = trimmed.slice(0, -1).replace(/^["']|["']$/g, '');
        currentJob = {
          name: cleanJobName,
          startLine: lineNum,
          propIndent: -1,
          endLine: lines.length,
          hasEnvironmentProtection: false,
          usesSecrets: false,
          secretLines: [],
          deferredSaasSecrets: [],
        };
        jobs.push(currentJob);
      } else if (currentJob && jobsBaseIndent !== null && indent > jobsBaseIndent) {
        if (currentJob.propIndent === -1) {
          currentJob.propIndent = indent;
        }
        if (indent === currentJob.propIndent && /^["']?environment["']?:/.test(trimmed)) {
          currentJob.hasEnvironmentProtection = true;
          flushStep();
        } else if (indent === currentJob.propIndent && !trimmed.startsWith('-')) {
          // Sibling job property (e.g., `outputs:`, `env:` after `steps:`) closes active step
          flushStep();
        }
      }
    }

    // Track step boundaries inside a job (supports `with:` before `uses:` — CR-46)
    if (currentJob && !inRunBlock) {
      if (
        activeStep &&
        (indent < activeStep.stepIndent || (indent === activeStep.stepIndent && trimmed.startsWith('-')))
      ) {
        flushStep();
      }
      if (!activeStep && trimmed.startsWith('-') && currentJob.propIndent !== -1 && indent > currentJob.propIndent) {
        activeStep = {
          stepIndent: indent,
          isAwsCredentialsAction: false,
          isCheckoutAction: false,
          usesLine: '',
          usesLineNum: lineNum,
          hasRoleToAssume: false,
          hasStaticAwsKeys: false,
          awsStaticKeyLines: [],
          prHeadRefLines: [],
        };
      }
    }

    // Detect single-line or multi-line `run:` (including |+, >+, |2, |-2, >+2 and quoted `"run": |` — SEC-08)
    if (!inRunBlock) {
      const runMatch = /^(?:-[ \t]+)?["']?run["']?:[ \t]*(.*)$/.exec(trimmed);
      if (runMatch) {
        const rest = (runMatch[1] ?? '').trim();
        if (YAML_BLOCK_SCALAR_RE.test(rest)) {
          inRunBlock = true;
          // Use the column of `run:` (handling quoted `"run":` / `'run':`) so sibling step keys close the block (CR-46, SEC-08)
          const runColMatch = /["']?run["']?:/.exec(line);
          runBlockIndent = runColMatch ? runColMatch.index : indent;
        } else if (UNTRUSTED_EVENT_EXPR_RE.test(rest)) {
          addFinding({
            ruleId: 'NHI-WF-008',
            severity: 'high',
            provider: 'ci_workflow',
            filePath,
            line: lineNum,
            title: 'Untrusted GitHub event expression interpolated in shell run command',
            description:
              'Interpolating attacker-controlled `${{ github.event.* }}` directly inside `run:` enables command injection and secret exfiltration.',
            evidenceSnippet: getLineSnippet(),
            remediationHint: 'Bind event metadata to an `env:` variable and reference it safely inside the shell script.',
            remediationType: 'manual_rotation',
          });
        }
      }
    }

    // Detect `uses:` GitHub Actions pinning (block & flow-style `- { uses: ... }`), AWS credentials action, and checkout action (SEC-08)
    const usesMatch = !inRunBlock ? (USES_LINE_RE.exec(line) ?? USES_FLOW_LINE_RE.exec(line)) : null;
    if (usesMatch) {
      const actionRef = usesMatch[1] ?? '';
      const actionRefLower = actionRef.toLowerCase();
      const isLocal = actionRef.startsWith('./') || actionRef.startsWith('../');
      const isDocker = actionRefLower.startsWith('docker://');

      if (!isLocal) {
        const atIdx = actionRef.lastIndexOf('@');
        const refPart = atIdx >= 0 ? actionRef.slice(atIdx + 1) : '';
        const isPinned = isDocker
          ? DOCKER_DIGEST_RE.test(actionRef)
          : FULL_SHA_RE.test(refPart);

        if (!isPinned) {
          addFinding({
            ruleId: 'NHI-WF-004',
            severity: 'high',
            provider: 'ci_workflow',
            filePath,
            line: lineNum,
            title: `Unpinned GitHub Action "${actionRef}" (mutable-tag hijack vector)`,
            description: `Action "${actionRef}" is referenced by mutable tag or branch instead of a full 40-character commit SHA. Compromised upstream tags (e.g., tj-actions/changed-files CVE-2025-30066) can silently exfiltrate runner secrets.`,
            evidenceSnippet: getLineSnippet(),
            remediationHint: `Pin "${actionRef}" to an immutable 40-character commit SHA (e.g., \`uses: ${actionRef.split('@')[0]}@<40-hex-sha> # ${refPart || 'tag'}\`).`,
            remediationType: 'action_pinning',
            actionRef,
          });
        }
      }

      if (activeStep) {
        activeStep.usesLine = rawLine;
        activeStep.usesLineNum = lineNum;
        if (actionRefLower.startsWith('aws-actions/configure-aws-credentials@')) {
          activeStep.isAwsCredentialsAction = true;
        }
        if (actionRefLower.startsWith('actions/checkout@')) {
          activeStep.isCheckoutAction = true;
        }
      }
    }

    // Collect step-level `with:` inputs for deferred AWS OIDC & checkout PR-head evaluation (supports `with:` before `uses:` & flow steps — CR-46, SEC-08)
    if (activeStep && !inRunBlock) {
      const isFlowStep = trimmed.startsWith('-') && trimmed.includes('{');
      if (
        /^["']?role-to-assume["']?:/.test(trimmed) ||
        (isFlowStep && /[{, \t]["']?role-to-assume["']?:/.test(trimmed))
      ) {
        activeStep.hasRoleToAssume = true;
      }
      const awsInputMatch =
        /^["']?(aws-(?:access-key-id|secret-access-key))["']?:/.exec(trimmed) ??
        (isFlowStep ? /[{, \t]["']?(aws-(?:access-key-id|secret-access-key))["']?:/.exec(trimmed) : null);
      if (awsInputMatch) {
        activeStep.hasStaticAwsKeys = true;
        activeStep.awsStaticKeyLines.push({
          line: lineNum,
          rawLine,
          keyName: awsInputMatch[1] ?? 'aws-access-key-id',
        });
      }
      if (
        (/^["']?ref["']?:/.test(trimmed) || (isFlowStep && /[{, \t]["']?ref["']?:/.test(trimmed))) &&
        /(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref)/.test(line)
      ) {
        activeStep.prHeadRefLines.push({ line: lineNum, rawLine });
      }
    }

    // Detect static AWS env vars (including prefixed variants like PROD_AWS_ACCESS_KEY_ID — CR-46)
    const awsEnvMatch = !inRunBlock ? AWS_ENV_VAR_KEY_RE.exec(trimmed) : null;
    if (awsEnvMatch) {
      const varName = awsEnvMatch[1] ?? 'AWS_ACCESS_KEY_ID';
      addFinding({
        ruleId: 'NHI-WF-001',
        severity: 'critical',
        provider: 'aws_iam',
        filePath,
        line: lineNum,
        title: `Static AWS credential environment variable (${varName})`,
        description:
          'Long-lived AWS IAM access keys injected into CI workflow environment variables are a prime GhostAction secret-exfiltration target.',
        evidenceSnippet: getLineSnippet(),
        remediationHint:
          'Remove static AWS env vars and use SHA-pinned `aws-actions/configure-aws-credentials` with `role-to-assume` OIDC federation.',
        remediationType: 'aws_oidc',
        secretRefName: varName,
      });
    }

    // Inspect `${{ secrets.* }}` references (uses rawLine inside `inRunBlock` — SEC-08)
    SECRET_EXPR_RE.lastIndex = 0;
    let secretMatch: RegExpExecArray | null;
    while ((secretMatch = SECRET_EXPR_RE.exec(line)) !== null) {
      const secretName = secretMatch[1] ?? '';
      const upper = secretName.toUpperCase();

      if (upper !== 'GITHUB_TOKEN') {
        if (currentJob) {
          currentJob.usesSecrets = true;
          currentJob.secretLines.push(lineNum);
        } else {
          // Track workflow-level `env:` secrets for `pull_request_target` detection (CR-46)
          workflowUsesSecrets = true;
          if (workflowSecretLine === 0) workflowSecretLine = lineNum;
        }
      }

      if (STATIC_PAT_SECRET_NAMES.has(upper) || upper.endsWith('_PAT')) {
        const isGitHubPat =
          upper.includes('GH') || upper.includes('GITHUB') || upper.includes('PAT') || upper.includes('PERSONAL_ACCESS');
        addFinding({
          ruleId: 'NHI-WF-003',
          severity: 'high',
          provider: isGitHubPat ? 'github' : 'ci_workflow',
          filePath,
          line: lineNum,
          title: `Static long-lived token referenced in workflow (secrets.${secretName})`,
          description: `Workflow references \`secrets.${secretName}\`. Static human PATs and long-lived tokens carry broad permissions and outlive employee offboarding.`,
          evidenceSnippet: getLineSnippet(),
          remediationHint: isGitHubPat
            ? 'Replace static PATs with short-lived, repository-scoped tokens from `actions/create-github-app-token`.'
            : 'Migrate to OIDC Trusted Publishing or short-lived scoped tokens with environment protection.',
          remediationType: isGitHubPat ? 'github_app_token' : 'manual_rotation',
          secretRefName: secretName,
        });
      }

      if (
        AWS_SECRET_NAME_RE.test(upper) &&
        !awsEnvMatch &&
        !/^["']?aws-(?:access-key-id|secret-access-key)["']?:/.test(trimmed)
      ) {
        addFinding({
          ruleId: 'NHI-WF-001',
          severity: 'critical',
          provider: 'aws_iam',
          filePath,
          line: lineNum,
          title: `Static AWS IAM secret reference (secrets.${secretName})`,
          description: `Workflow references static AWS credential \`secrets.${secretName}\` instead of OIDC role assumption.`,
          evidenceSnippet: getLineSnippet(),
          remediationHint: 'Replace static AWS keys with GitHub OIDC (`role-to-assume`) scoped to exact repo and branch/environment.',
          remediationType: 'aws_oidc',
          secretRefName: secretName,
        });
      }

      for (const spec of STATIC_CLOUD_OR_SAAS_SECRETS) {
        if (spec.match(upper)) {
          if (currentJob) {
            currentJob.deferredSaasSecrets.push({
              line: lineNum,
              rawLine,
              secretName,
              provider: spec.provider,
              label: spec.label,
            });
          } else {
            // Workflow-level env secret has no job environment protection
            addFinding({
              ruleId: 'NHI-WF-006',
              severity: 'high',
              provider: spec.provider,
              filePath,
              line: lineNum,
              title: `${spec.label} (secrets.${secretName}) used at workflow level without Environment protection`,
              description: `Workflow exposes static credential \`secrets.${secretName}\` at top-level \`env:\` without a protected GitHub \`environment:\` gate.`,
              evidenceSnippet: getLineSnippet(),
              remediationHint:
                'Scope this secret to a dedicated GitHub Environment with required reviewers/branch policies and rotate on a <=90-day schedule.',
              remediationType: 'manual_rotation',
              secretRefName: secretName,
            });
          }
          break;
        }
      }
    }
  }

  // Flush final open step & job
  flushJob();

  // Evaluate deferred step-level AWS credentials & `pull_request_target` checkout findings (CR-46)
  for (const step of completedSteps) {
    if (step.isAwsCredentialsAction) {
      for (const k of step.awsStaticKeyLines) {
        addFinding({
          ruleId: 'NHI-WF-001',
          severity: 'critical',
          provider: 'aws_iam',
          filePath,
          line: k.line,
          title: 'Static AWS IAM keys passed to aws-actions/configure-aws-credentials',
          description:
            'Passing static `aws-access-key-id` / `aws-secret-access-key` inputs stores long-lived IAM credentials in GitHub Secrets instead of short-lived OIDC federation.',
          evidenceSnippet: safeSnippet(k.rawLine),
          remediationHint:
            'Migrate to GitHub OIDC (`permissions: { id-token: write }`, `role-to-assume`) with a repo-and-branch-pinned IAM trust policy.',
          remediationType: 'aws_oidc',
          secretRefName: k.keyName,
        });
      }
      if (!step.hasRoleToAssume && !step.hasStaticAwsKeys) {
        addFinding({
          ruleId: 'NHI-WF-001',
          severity: 'high',
          provider: 'aws_iam',
          filePath,
          line: step.usesLineNum,
          title: 'aws-actions/configure-aws-credentials invoked without `role-to-assume` OIDC',
          description:
            'The AWS credentials step does not specify `role-to-assume`, indicating implicit reliance on static IAM environment keys.',
          evidenceSnippet: safeSnippet(step.usesLine),
          remediationHint: 'Configure `role-to-assume` with GitHub OIDC (`id-token: write`) and remove static AWS keys.',
          remediationType: 'aws_oidc',
        });
      }
    }

    if (hasPullRequestTarget && step.isCheckoutAction) {
      for (const refHit of step.prHeadRefLines) {
        addFinding({
          ruleId: 'NHI-WF-005',
          severity: 'critical',
          provider: 'ci_workflow',
          filePath,
          line: refHit.line,
          title: 'Dangerous `pull_request_target` checks out untrusted PR head code',
          description:
            'Checking out attacker-controlled PR head code inside a `pull_request_target` workflow grants forked PR code access to repository write tokens and CI secrets.',
          evidenceSnippet: safeSnippet(refHit.rawLine),
          remediationHint:
            'Switch to `pull_request` trigger or isolate untrusted PR builds from secret-bearing jobs.',
          remediationType: 'manual_rotation',
        });
      }
    }
  }

  if (!hasTopLevelPermissions && lines.some((l) => l.trim().length > 0)) {
    addFinding({
      ruleId: 'NHI-WF-002B',
      severity: 'medium',
      provider: 'github',
      filePath,
      line: 1,
      title: 'Missing explicit top-level `permissions:` block',
      description:
        'Without an explicit top-level `permissions:` block, `GITHUB_TOKEN` inherits organization/repository defaults which may grant unnecessary write privileges.',
      evidenceSnippet: 'permissions: # missing top-level declaration',
      remediationHint: 'Add explicit top-level `permissions: { contents: read }` and elevate only on jobs that require write scopes.',
      remediationType: 'action_pinning',
    });
  }

  if (hasPullRequestTarget) {
    const alreadyFlaggedPrt = findings.some((f) => f.ruleId === 'NHI-WF-005');
    if (!alreadyFlaggedPrt) {
      const secretUsingJob = jobs.find((j) => j.usesSecrets);
      if (secretUsingJob) {
        addFinding({
          ruleId: 'NHI-WF-005',
          severity: 'critical',
          provider: 'ci_workflow',
          filePath,
          line: secretUsingJob.secretLines[0] ?? pullRequestTargetLine,
          title: '`pull_request_target` workflow accesses CI secrets',
          description: `Job "${secretUsingJob.name}" runs on \`pull_request_target\` while accessing repository secrets, creating a high-risk secret exfiltration vector.`,
          evidenceSnippet: `on: pull_request_target -> job "${secretUsingJob.name}" uses secrets`,
          remediationHint: 'Avoid accessing secrets in `pull_request_target` workflows or strictly isolate trusted base-branch logic.',
          remediationType: 'manual_rotation',
        });
      } else if (workflowUsesSecrets) {
        addFinding({
          ruleId: 'NHI-WF-005',
          severity: 'critical',
          provider: 'ci_workflow',
          filePath,
          line: workflowSecretLine || pullRequestTargetLine,
          title: '`pull_request_target` workflow exposes top-level CI secrets',
          description:
            'Workflow runs on `pull_request_target` while referencing secrets in workflow-level `env:`, creating a high-risk secret exfiltration vector.',
          evidenceSnippet: 'on: pull_request_target -> workflow-level env uses secrets',
          remediationHint: 'Avoid accessing secrets in `pull_request_target` workflows or move secrets into isolated base-branch jobs.',
          remediationType: 'manual_rotation',
        });
      }
    }
  }

  return findings;
}

// Disjoint character sets (`${...}` vs `[A-Za-z0-9._:/-]`) => strictly linear-time (CR-47)
const TF_WILDCARD_OIDC_SUB_RE = /repo:(?:\$\{[^}\n]{1,80}\}|[A-Za-z0-9._:/-])*[*?]/;
const TF_WILDCARD_REPO_ONLY_RE = /["']repo:[*?]["']/;

interface TfConditionScope {
  readonly openDepth: number;
  readonly startLine: number;
  hasStringLike: boolean;
  hasGitHubSub: boolean;
  hasWildcardReported: boolean;
  sampleLine: string;
}

interface TfBlockScope {
  readonly openDepth: number;
  readonly startLine: number;
  readonly isOidcProviderResourceOnly: boolean;
  hasOidcTrustIntent: boolean;
  hasStsAudience: boolean;
  hasGitHubSub: boolean;
  firstOidcLine: number;
}

function countBracesOutsideStrings(code: string): { readonly opens: number; readonly closes: number } {
  let opens = 0;
  let closes = 0;
  let inDouble = false;
  for (let i = 0; i < code.length; i++) {
    const ch = code[i]!;
    if (inDouble) {
      if (ch === '\\') {
        i += 1;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (ch === '"') {
      inDouble = true;
    } else if (ch === '{') {
      opens += 1;
    } else if (ch === '}') {
      closes += 1;
    }
  }
  return { opens, closes };
}

/**
 * Scans Terraform `.tf` files for:
 * - Wildcard / `StringLike` GitHub OIDC `sub` claims (including `${var.org}/*`, `repo:org/app:*`, `?`,
 *   and `variable` before `test = "StringLike"` inside a `condition` block) (`NHI-TF-001`)
 * - Missing `sts.amazonaws.com` `aud` check scoped per trust policy block (`NHI-TF-002`, ignoring comments
 *   and standalone `aws_iam_openid_connect_provider` declarations)
 * - Static `aws_iam_access_key` resources & hardcoded credentials (`NHI-TF-003`)
 */
export function scanTerraformContent(
  filePath: string,
  content: string,
  options?: ScanFileOptions,
): WorkflowFinding[] {
  const lines = splitBoundedLines(filePath, content, options);
  const findings: WorkflowFinding[] = [];
  let seq = 0;

  function addFinding(
    ruleId: string,
    severity: Severity,
    provider: ProviderId,
    line: number,
    title: string,
    description: string,
    evidenceSnippet: string,
    remediationHint: string,
    remediationType: RemediationType,
  ): void {
    seq += 1;
    findings.push({
      id: makeFindingId(ruleId, filePath, line, seq),
      ruleId,
      severity,
      provider,
      filePath,
      line,
      title,
      description,
      evidenceSnippet,
      remediationHint,
      remediationType,
    });
  }

  let inBlockComment = false;
  let braceDepth = 0;
  let currentTopBlock: TfBlockScope | null = null;
  const conditionStack: TfConditionScope[] = [];

  function finalizeTopBlock(block: TfBlockScope): void {
    if (block.isOidcProviderResourceOnly || !block.hasOidcTrustIntent) {
      return;
    }
    if (!block.hasGitHubSub) {
      addFinding(
        'NHI-TF-001',
        'critical',
        'aws_iam',
        block.firstOidcLine || block.startLine,
        'GitHub OIDC IAM trust policy missing `sub` claim condition (world-assumable role)',
        'OIDC trust policy permits `sts:AssumeRoleWithWebIdentity` without restricting `token.actions.githubusercontent.com:sub`, allowing any GitHub repository or workflow to assume this IAM role.',
        'token.actions.githubusercontent.com:sub # missing',
        'Add a `StringEquals` condition restricting `token.actions.githubusercontent.com:sub` to an exact `repo:<org>/<repo>:ref:refs/heads/<branch>` or `environment:<env>` claim.',
        'aws_oidc',
      );
    }
    if (!block.hasStsAudience) {
      addFinding(
        'NHI-TF-002',
        'high',
        'aws_iam',
        block.firstOidcLine || block.startLine,
        'GitHub OIDC IAM trust policy missing `sts.amazonaws.com` audience (`aud`) check',
        'OIDC trust policies for GitHub Actions must enforce `StringEquals` on `token.actions.githubusercontent.com:aud = "sts.amazonaws.com"`.',
        'token.actions.githubusercontent.com:aud = sts.amazonaws.com # missing',
        'Add a `StringEquals` condition asserting `token.actions.githubusercontent.com:aud` equals `sts.amazonaws.com`.',
        'aws_oidc',
      );
    }
  }

  function finalizeCondition(cond: TfConditionScope): void {
    if (cond.hasStringLike && cond.hasGitHubSub && !cond.hasWildcardReported) {
      addFinding(
        'NHI-TF-001',
        'critical',
        'aws_iam',
        cond.startLine,
        'GitHub OIDC `sub` condition uses `StringLike` instead of strict `StringEquals`',
        'Using `StringLike` on `token.actions.githubusercontent.com:sub` permits wildcard matching and increases confused-deputy risk.',
        safeSnippet(cond.sampleLine),
        'Switch the condition test from `StringLike` to `StringEquals` with an exact repository branch or environment subject.',
        'aws_oidc',
      );
    }
  }

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const rawLine = lines[i] ?? '';
    const stripped = stripHclComments(rawLine, inBlockComment);
    inBlockComment = stripped.inBlockComment;
    const codeLine = stripped.code;

    // Cache per-line safeSnippet (SEC-05)
    let cachedLineSnippet: string | undefined;
    const getLineSnippet = (): string => {
      if (cachedLineSnippet === undefined) {
        cachedLineSnippet = safeSnippet(rawLine);
      }
      return cachedLineSnippet;
    };

    // Check raw secrets even inside comments
    const rawSecrets = detectRawSecrets(rawLine);
    if (rawSecrets.length > 0) {
      const snippet = getLineSnippet();
      for (const det of rawSecrets) {
        addFinding(
          'NHI-TF-003',
          'critical',
          det.provider === 'generic' ? 'aws_iam' : det.provider,
          lineNum,
          `Hardcoded raw credential literal in Terraform (${det.ruleId})`,
          `Terraform file contains a raw credential matching "${det.ruleId}".`,
          snippet,
          'Remove hardcoded credentials from Terraform state/config and revoke the exposed key immediately.',
          'aws_oidc',
        );
      }
    }

    const { opens, closes } = countBracesOutsideStrings(codeLine);
    const depthBefore = braceDepth;
    const depthAfter = Math.max(0, braceDepth + opens - closes);

    // Detect top-level Terraform resource/data blocks
    if (depthBefore === 0 && opens > 0) {
      const isOidcProviderOnly =
        /^\s*(?:data|resource)\s+"aws_iam_openid_connect_provider"\s+"/.test(codeLine);
      currentTopBlock = {
        openDepth: 1,
        startLine: lineNum,
        isOidcProviderResourceOnly: isOidcProviderOnly,
        hasOidcTrustIntent: false,
        hasStsAudience: false,
        hasGitHubSub: false,
        firstOidcLine: 0,
      };
    }

    // Track `condition { ... }` and `StringLike = { ... }` (jsonencode) scopes regardless of property ordering
    if (opens > 0 && (/\bcondition\s*\{/.test(codeLine) || /\bStringLike\b/.test(codeLine))) {
      conditionStack.push({
        openDepth: depthBefore + 1,
        startLine: lineNum,
        hasStringLike: /\bStringLike\b/.test(codeLine),
        hasGitHubSub: codeLine.includes('token.actions.githubusercontent.com:sub'),
        hasWildcardReported: false,
        sampleLine: rawLine,
      });
    }

    const activeCond = conditionStack.length > 0 ? conditionStack[conditionStack.length - 1] : undefined;

    if (activeCond) {
      if (/\bStringLike\b/.test(codeLine)) {
        activeCond.hasStringLike = true;
      }
      if (codeLine.includes('token.actions.githubusercontent.com:sub')) {
        activeCond.hasGitHubSub = true;
        activeCond.sampleLine = rawLine;
      }
    }

    // Track trust-policy intent, `sub` presence & `sts.amazonaws.com` scoped per top-level block (CR-47, SEC-08)
    if (currentTopBlock) {
      if (
        codeLine.includes('token.actions.githubusercontent.com:sub') ||
        codeLine.includes('token.actions.githubusercontent.com:aud') ||
        codeLine.includes('AssumeRoleWithWebIdentity')
      ) {
        currentTopBlock.hasOidcTrustIntent = true;
        if (currentTopBlock.firstOidcLine === 0) {
          currentTopBlock.firstOidcLine = lineNum;
        }
      }
      if (codeLine.includes('token.actions.githubusercontent.com:sub')) {
        currentTopBlock.hasGitHubSub = true;
      }
      if (codeLine.includes('sts.amazonaws.com')) {
        currentTopBlock.hasStsAudience = true;
      }
    }

    // Wildcard GitHub OIDC `sub` claim (catches repo:org/*, repo:${var.org}/*, repo:org/app:*, ? wildcards)
    if (TF_WILDCARD_OIDC_SUB_RE.test(codeLine) || TF_WILDCARD_REPO_ONLY_RE.test(codeLine)) {
      if (activeCond) activeCond.hasWildcardReported = true;
      addFinding(
        'NHI-TF-001',
        'critical',
        'aws_iam',
        lineNum,
        'Wildcard GitHub OIDC `sub` claim in IAM trust policy (Confused Deputy risk)',
        'Using wildcard `*` or `?` in an AWS GitHub OIDC `sub` claim allows unauthorized repositories, branches, or PR workflows to assume this IAM role.',
        getLineSnippet(),
        'Use `StringEquals` with an exact `sub` claim: `repo:<org>/<repo>:ref:refs/heads/<branch>` or `repo:<org>/<repo>:environment:<env>`.',
        'aws_oidc',
      );
    }

    // Static IAM access key resource
    if (/resource\s+"aws_iam_access_key"\s+"/.test(codeLine)) {
      addFinding(
        'NHI-TF-003',
        'high',
        'aws_iam',
        lineNum,
        'Terraform provisions static `aws_iam_access_key`',
        'Provisioning long-lived `aws_iam_access_key` via Terraform stores static secret keys in Terraform state.',
        getLineSnippet(),
        'Replace `aws_iam_access_key` with an OIDC-federated `aws_iam_role`.',
        'aws_oidc',
      );
    }

    braceDepth = depthAfter;

    // Close completed condition scopes (handles both `}` and `},` in jsonencode cleanly — CR-47)
    while (conditionStack.length > 0 && braceDepth < conditionStack[conditionStack.length - 1]!.openDepth) {
      const popped = conditionStack.pop()!;
      finalizeCondition(popped);
    }

    if (currentTopBlock && braceDepth < currentTopBlock.openDepth) {
      finalizeTopBlock(currentTopBlock);
      currentTopBlock = null;
    }
  }

  // Flush any unclosed scopes at EOF
  while (conditionStack.length > 0) {
    finalizeCondition(conditionStack.pop()!);
  }
  if (currentTopBlock) {
    finalizeTopBlock(currentTopBlock);
  }

  return findings;
}

const DOCKER_SENSITIVE_VARS: ReadonlyArray<{
  readonly name: string;
  readonly provider: ProviderId;
}> = [
  { name: 'AWS_SECRET_ACCESS_KEY', provider: 'aws_iam' },
  { name: 'AWS_ACCESS_KEY_ID', provider: 'aws_iam' },
  { name: 'GH_PAT', provider: 'github' },
  { name: 'GITHUB_PAT', provider: 'github' },
  { name: 'GITHUB_TOKEN', provider: 'github' },
  { name: 'STRIPE_SECRET_KEY', provider: 'stripe' },
  { name: 'STRIPE_API_KEY', provider: 'stripe' },
  { name: 'OPENAI_API_KEY', provider: 'openai' },
  { name: 'ANTHROPIC_API_KEY', provider: 'anthropic' },
  { name: 'CLOUDFLARE_API_TOKEN', provider: 'cloudflare' },
  { name: 'CF_API_TOKEN', provider: 'cloudflare' },
];

const DOCKER_SENSITIVE_MAP = new Map<string, ProviderId>(
  DOCKER_SENSITIVE_VARS.map((v) => [v.name, v.provider]),
);

const DOCKER_DIRECTIVE_RE = /^[ \t]*(ENV|ARG)[ \t]+(.+)$/i;
// Lookahead preserves delimiter before subsequent ENV vars and supports optional quotes around var names (SEC-08)
const DOCKER_VAR_TOKEN_RE = /(?:^|[ \t])["']?([A-Za-z_][A-Za-z0-9_]{1,64})["']?(?=[ \t]*=|[ \t]|$)/g;

/**
 * Scans Dockerfiles for static secrets baked into `ENV` / `ARG` image layers,
 * handling backslash `\` line continuations and multi-variable `ENV` declarations (L-02).
 */
export function scanDockerfileContent(
  filePath: string,
  content: string,
  options?: ScanFileOptions,
): WorkflowFinding[] {
  const rawLines = splitBoundedLines(filePath, content, options);
  const findings: WorkflowFinding[] = [];
  let seq = 0;

  // Join `\` line continuations while preserving starting line number (L-02)
  const logicalLines: Array<{ readonly lineNum: number; readonly text: string }> = [];
  let accum = '';
  let startLine = 1;

  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i] ?? '';
    const trimmedRight = raw.trimEnd();
    if (accum.length === 0) {
      startLine = i + 1;
    }
    if (trimmedRight.endsWith('\\')) {
      accum += `${trimmedRight.slice(0, -1)} `;
    } else {
      logicalLines.push({ lineNum: startLine, text: accum + raw });
      accum = '';
    }
  }
  if (accum.length > 0) {
    logicalLines.push({ lineNum: startLine, text: accum });
  }

  for (const entry of logicalLines) {
    // Cache per-line safeSnippet (SEC-05)
    let cachedEntrySnippet: string | undefined;
    const getEntrySnippet = (): string => {
      if (cachedEntrySnippet === undefined) {
        cachedEntrySnippet = safeSnippet(entry.text);
      }
      return cachedEntrySnippet;
    };

    const dirMatch = DOCKER_DIRECTIVE_RE.exec(entry.text);
    if (dirMatch) {
      const rest = dirMatch[2] ?? '';
      const seenOnLine = new Set<string>();
      DOCKER_VAR_TOKEN_RE.lastIndex = 0;
      let tokMatch: RegExpExecArray | null;
      while ((tokMatch = DOCKER_VAR_TOKEN_RE.exec(rest)) !== null) {
        const candidate = (tokMatch[1] ?? '').toUpperCase();
        const provider = DOCKER_SENSITIVE_MAP.get(candidate);
        if (provider && !seenOnLine.has(candidate)) {
          seenOnLine.add(candidate);
          seq += 1;
          findings.push({
            id: makeFindingId('NHI-DF-001', filePath, entry.lineNum, seq),
            ruleId: 'NHI-DF-001',
            severity: 'critical',
            provider,
            filePath,
            line: entry.lineNum,
            title: `Static credential variable "${candidate}" declared in Dockerfile ENV/ARG`,
            description: `Declaring "${candidate}" in Dockerfile \`ENV\` or \`ARG\` bakes sensitive credentials into image history/layers.`,
            evidenceSnippet: getEntrySnippet(),
            remediationHint:
              'Use BuildKit secret mounts (`RUN --mount=type=secret,...`) or runtime workload identity instead of `ENV`/`ARG`.',
            remediationType: provider === 'aws_iam' ? 'aws_oidc' : 'manual_rotation',
            secretRefName: candidate,
          });
        }
      }
    }

    const rawSecrets = detectRawSecrets(entry.text);
    if (rawSecrets.length > 0) {
      const snippet = getEntrySnippet();
      for (const det of rawSecrets) {
        seq += 1;
        findings.push({
          id: makeFindingId('NHI-DF-001', filePath, entry.lineNum, seq),
          ruleId: 'NHI-DF-001',
          severity: 'critical',
          provider: det.provider === 'generic' ? 'ci_workflow' : det.provider,
          filePath,
          line: entry.lineNum,
          title: `Hardcoded raw credential literal in Dockerfile (${det.ruleId})`,
          description: `Dockerfile contains a raw credential matching "${det.ruleId}".`,
          evidenceSnippet: snippet,
          remediationHint: 'Revoke the exposed credential immediately and remove it from the Dockerfile and container image.',
          remediationType: 'manual_rotation',
        });
      }
    }
  }

  return findings;
}

/**
 * Convenience dispatcher scanning a batch of repository files (workflows, Terraform, Dockerfiles).
 */
export function scanRepositoryFiles(
  files: readonly ScannableFile[],
  options?: ScanFileOptions,
): RepositoryScanResult {
  const findings: WorkflowFinding[] = [];
  const skippedOversized: string[] = [];
  let filesScanned = 0;

  for (const file of files) {
    const normalized = file.filePath.replace(/\\/g, '/');
    const lower = normalized.toLowerCase();
    const baseName = lower.split('/').pop() ?? '';

    try {
      if (lower.includes('.github/workflows/') && (lower.endsWith('.yml') || lower.endsWith('.yaml'))) {
        findings.push(...scanWorkflowContent(file.filePath, file.content, options));
        filesScanned += 1;
      } else if (lower.endsWith('.tf')) {
        findings.push(...scanTerraformContent(file.filePath, file.content, options));
        filesScanned += 1;
      } else if (baseName === 'dockerfile' || baseName.startsWith('dockerfile.') || baseName.endsWith('.dockerfile')) {
        findings.push(...scanDockerfileContent(file.filePath, file.content, options));
        filesScanned += 1;
      }
    } catch (err) {
      if (err instanceof WorkflowFileTooLargeError) {
        skippedOversized.push(file.filePath);
      } else {
        throw err;
      }
    }
  }

  return {
    filesScanned,
    skippedOversized,
    findings,
  };
}
