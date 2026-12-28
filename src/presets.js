/*
 * Starter rulebook presets for `agent-rulebook init --preset <name>`.
 */
import { RULEBOOK_SCHEMA } from './rulebook.js';

/**
 * Builds a ready-to-use rulebook JSON object for a preset.
 * @param {'default' | 'strict' | 'fintech' | 'nextjs' | 'helm'} preset
 * @param {{ name?: string; author?: string }} [options={}]
 */
export function createPresetRulebook(preset = 'default', options = {}) {
  const name = options.name ?? 'my-repo';
  const author = options.author ?? 'repo-owner';

  const base = {
    schema: RULEBOOK_SCHEMA,
    name,
    version: 1,
    provenance: {
      source: 'HUMAN',
      author,
    },
    rules: [],
  };

  switch (preset) {
    case 'default':
      base.rules = [
        {
          id: 'database-migrations',
          kind: 'protected_paths',
          mode: 'BLOCK',
          paths: ['**/migrations/**', '**/*.sql', 'prisma/schema.prisma', 'drizzle/**'],
          reason: 'Database schema and migration edits require explicit human review before running.',
        },
        {
          id: 'destructive-shell',
          kind: 'blocked_commands',
          mode: 'BLOCK',
          patterns: [
            '\\brm\\s+-[a-zA-Z]*r[a-zA-Z]*f\\b',
            '\\bgit\\s+push\\s+.*(?:--force|-f)\\b',
            '\\bcurl\\b.*\\|\\s*(?:sh|bash)\\b',
          ],
          reason: 'Destructive recursive deletes, force pushes, and piped shell installs require explicit approval.',
        },
      ];
      return base;

    case 'strict':
      base.rules = [
        {
          id: 'database-and-auth',
          kind: 'protected_paths',
          mode: 'BLOCK',
          paths: ['**/migrations/**', '**/*.sql', '**/auth/**', '**/security/**', 'infra/**', 'terraform/**', 'helm/**'],
          reason: 'Database, authentication, security, and infrastructure files require explicit human approval.',
        },
        {
          id: 'prod-risk-floor',
          kind: 'change_risk_floor',
          mode: 'BLOCK',
          changeKinds: ['deploy', 'migration', 'env_change', 'domain_change'],
          atLeast: 'PROD_CHANGE',
          reason: 'Deployment, migration, environment, and domain mutations are always treated as production changes.',
        },
        {
          id: 'destructive-shell',
          kind: 'blocked_commands',
          mode: 'BLOCK',
          patterns: [
            '\\brm\\s+-[a-zA-Z]*r[a-zA-Z]*f\\b',
            '\\bgit\\s+push\\s+.*(?:--force|-f)\\b',
            '\\bgit\\s+reset\\s+--hard\\b',
            '\\bcurl\\b.*\\|\\s*(?:sh|bash)\\b',
            '\\bdrop\\s+(?:table|database)\\b',
          ],
          reason: 'Destructive shell and database commands are blocked without human approval.',
        },
      ];
      return base;

    case 'fintech':
      base.rules = [
        {
          id: 'payments-and-ledger',
          kind: 'protected_paths',
          mode: 'BLOCK',
          paths: ['src/payments/**', 'src/ledger/**', 'src/billing/**', '**/migrations/**', '**/*.sql'],
          reason: 'Payment, ledger, billing, and migration code moves money and requires explicit human review.',
        },
        {
          id: 'capacity-and-deploy',
          kind: 'change_risk_floor',
          mode: 'BLOCK',
          changeKinds: ['scale', 'rollback', 'deploy', 'migration'],
          atLeast: 'PROD_CHANGE',
          reason: 'Production capacity and release decisions require human accountability.',
        },
        {
          id: 'destructive-shell',
          kind: 'blocked_commands',
          mode: 'BLOCK',
          patterns: [
            '\\brm\\s+-[a-zA-Z]*r[a-zA-Z]*f\\b',
            '\\bgit\\s+push\\s+.*(?:--force|-f)\\b',
            '\\bdrop\\s+(?:table|database)\\b',
          ],
          reason: 'Destructive shell or SQL commands require human sign-off.',
        },
      ];
      return base;

    case 'nextjs':
      base.rules = [
        {
          id: 'nextjs-security-config',
          kind: 'protected_paths',
          mode: 'BLOCK',
          paths: ['next.config.*', 'middleware.ts', 'src/middleware.ts', 'proxy.ts', 'src/proxy.ts', '**/migrations/**'],
          reason: 'Next.js runtime config, middleware, and migrations affect security headers, auth routing, and data integrity.',
        },
        {
          id: 'destructive-shell',
          kind: 'blocked_commands',
          mode: 'BLOCK',
          patterns: ['\\brm\\s+-[a-zA-Z]*r[a-zA-Z]*f\\b', '\\bgit\\s+push\\s+.*(?:--force|-f)\\b'],
          reason: 'Destructive recursive deletes and force pushes require human confirmation.',
        },
      ];
      return base;

    case 'helm':
      // Chart roots can be anywhere in a monorepo. This opt-in preset protects
      // their conventional filenames and directories without guessing chart roots.
      base.rules = [
        ...createPresetRulebook('default', options).rules,
        {
          id: 'helm-chart-config',
          kind: 'protected_paths',
          mode: 'BLOCK',
          paths: [
            '**/Chart.yaml', '**/Chart.lock', '**/values*.yaml', '**/values*.yml',
            '**/values.schema.json', '**/templates/**', '**/crds/**',
          ],
          reason: 'Helm charts, release values, templates, and CRDs change Kubernetes deployments and require explicit human review.',
        },
      ];
      return base;

    default:
      throw new Error(`Unknown preset "${preset}". Choose one of: default, strict, fintech, nextjs, helm`);
  }
}
