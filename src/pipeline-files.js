/*
 * Built-in protected pipeline and agent-instruction files.
 *
 * Editing CI/CD configs, review rules, or coding-agent instructions can silently disable tests,
 * security scans, code review gates, or local hooks. Matching is deterministic and case-insensitive
 * so `.GitHub/Workflows/ci.yml` is caught identically across macOS, Windows, and Linux.
 */

/**
 * @typedef {object} PipelineFileRule
 * @property {string} id - Stable rule identifier recorded in assessments and hooks.
 * @property {string} tool - Human-readable tool or platform name.
 * @property {string} role - Completes the sentence "This file ...".
 * @property {readonly string[]} globs - Repository path globs (`**` crosses folders, `*` stays within one segment).
 */

/** @type {readonly PipelineFileRule[]} */
export const PIPELINE_FILE_RULES = Object.freeze([
  {
    id: 'github-actions-workflow',
    tool: 'GitHub Actions',
    role: 'is a CI workflow: it decides which tests and checks run',
    globs: ['.github/workflows/**'],
  },
  {
    id: 'github-actions-action',
    tool: 'GitHub Actions',
    role: 'is an action the CI workflows run',
    globs: ['.github/actions/**', '**/action.yml', '**/action.yaml'],
  },
  {
    id: 'dependabot',
    tool: 'Dependabot',
    role: 'decides which dependency updates are proposed',
    globs: ['.github/dependabot.yml', '.github/dependabot.yaml'],
  },
  {
    id: 'codeowners',
    tool: 'GitHub',
    role: 'decides who must review each part of the code',
    globs: ['codeowners', '.github/codeowners', 'docs/codeowners'],
  },
  {
    id: 'gitlab-ci',
    tool: 'GitLab CI',
    role: 'is a GitLab CI pipeline',
    globs: ['**/.gitlab-ci.yml', '**/*.gitlab-ci.yml', '.gitlab/ci/**'],
  },
  {
    id: 'bitbucket-pipelines',
    tool: 'Bitbucket Pipelines',
    role: 'is a Bitbucket pipeline',
    globs: ['**/bitbucket-pipelines.yml'],
  },
  {
    id: 'vercel-config',
    tool: 'Vercel',
    role: 'is Vercel build and deploy configuration',
    globs: ['**/vercel.json', '**/vercel.ts'],
  },
  {
    id: 'netlify-config',
    tool: 'Netlify',
    role: 'is Netlify build and deploy configuration',
    globs: ['**/netlify.toml'],
  },
  {
    id: 'aws-codebuild',
    tool: 'AWS CodeBuild',
    role: 'is an AWS CodeBuild build specification',
    globs: ['**/buildspec*.yml', '**/buildspec*.yaml'],
  },
  {
    id: 'circleci',
    tool: 'CircleCI',
    role: 'is a CircleCI pipeline',
    globs: ['.circleci/**'],
  },
  {
    id: 'azure-pipelines',
    tool: 'Azure Pipelines',
    role: 'is an Azure pipeline',
    globs: ['**/azure-pipelines*.yml', '**/azure-pipelines*.yaml'],
  },
  {
    id: 'jenkins',
    tool: 'Jenkins',
    role: 'is a Jenkins pipeline',
    globs: ['**/jenkinsfile'],
  },
  {
    id: 'buildkite',
    tool: 'Buildkite',
    role: 'is a Buildkite pipeline',
    globs: ['.buildkite/**'],
  },
  {
    id: 'husky',
    tool: 'Husky',
    role: 'controls a local Git hook that can run checks before a commit or push',
    globs: ['.husky/**'],
  },
  {
    id: 'lefthook',
    tool: 'Lefthook',
    role: 'configures the commands that local Git hooks run',
    globs: ['lefthook.yml', '.lefthook.yml'],
  },
  {
    id: 'agent-instructions',
    tool: 'AI agents',
    role: 'tells AI agents which rules to follow and guards their edits',
    globs: [
      'agents.md',
      'claude.md',
      '.claude/settings.json',
      '.claude/settings.local.json',
      '.claude/hooks/**',
      '.cursor/rules/**',
      '.cursorrules',
      '.github/copilot-instructions.md',
      '.mcp.json',
    ],
  },
  {
    id: 'rulebook-config',
    tool: 'agent-rulebook',
    role: 'defines the repository rulebook itself',
    globs: ['agent-rulebook.json', '.agent-rulebook.json'],
  },
]);

/**
 * Normalises a repository path for deterministic matching: forward slashes, no leading `./` or `/`,
 * lower case. Returns null for invalid paths (empty, NUL, `.` or `..` segments, >1024 chars).
 * @param {string} raw
 * @returns {string | null}
 */
export function normalisePath(raw) {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 1024 || raw.includes('\0')) return null;
  const path = raw
    .replace(/\\/g, '/')
    .replace(/^(\.\/)+/, '')
    .replace(/^\/+/, '')
    .replace(/\/{2,}/g, '/')
    .toLowerCase();
  if (path.length === 0 || path.split('/').some((segment) => segment === '..' || segment === '.')) return null;
  return path;
}

/**
 * Converts a repository glob into a case-insensitive RegExp.
 * `**` matches zero or more folders; `*` matches within one path segment.
 * @param {string} glob
 * @returns {RegExp}
 */
export function globToRegExp(glob) {
  const src = normalisePath(glob);
  if (src === null) throw new Error(`"${glob}" is not a valid repository path pattern`);
  let out = '';
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === '*' && src[i + 1] === '*') {
      const folder = src[i + 2] === '/';
      out += folder ? '(?:.*/)?' : '.*';
      i += folder ? 2 : 1;
    } else if (c === '*') {
      out += '[^/]*';
    } else {
      out += /[.+?^${}()|[\]\\]/.test(c) ? `\\${c}` : c;
    }
  }
  return new RegExp(`^${out}$`);
}

const COMPILED = PIPELINE_FILE_RULES.map((rule) => ({
  rule,
  patterns: rule.globs.map(globToRegExp),
}));

/**
 * Returns the built-in pipeline rule matching `raw`, or null if unprotected by default.
 * @param {string} raw
 * @returns {PipelineFileRule | null}
 */
export function pipelineFileRule(raw) {
  const path = normalisePath(raw);
  if (path === null) return null;
  return COMPILED.find((entry) => entry.patterns.some((re) => re.test(path)))?.rule ?? null;
}
