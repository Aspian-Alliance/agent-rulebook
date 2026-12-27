import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  assessDiff,
  decideStandardChange,
  DiffRefused,
  MAX_CHANGED_PATHS,
  normalisePath,
  pipelineFileRule,
} from '../src/index.js';

const enforcing = { mode: 'BLOCK', autoApproveStandard: true };
const standard = (changedPaths) => ({
  changeType: 'STANDARD',
  riskClass: 'REVERSIBLE',
  tainted: false,
  changedPaths,
});

describe('pipeline files protection', () => {
  const protectedCases = [
    ['.github/workflows/ci.yml', 'github-actions-workflow'],
    ['./.github/workflows/release.yaml', 'github-actions-workflow'],
    ['.GitHub/Workflows/ci.yml', 'github-actions-workflow'],
    ['.github\\workflows\\ci.yml', 'github-actions-workflow'],
    ['.github/actions/setup/action.yml', 'github-actions-action'],
    ['tools/ci-setup/action.yml', 'github-actions-action'],
    ['action.yaml', 'github-actions-action'],
    ['.github/dependabot.yml', 'dependabot'],
    ['CODEOWNERS', 'codeowners'],
    ['.github/CODEOWNERS', 'codeowners'],
    ['docs/CODEOWNERS', 'codeowners'],
    ['.gitlab-ci.yml', 'gitlab-ci'],
    ['services/api/.gitlab-ci.yml', 'gitlab-ci'],
    ['.gitlab/ci/test.yml', 'gitlab-ci'],
    ['bitbucket-pipelines.yml', 'bitbucket-pipelines'],
    ['apps/web/bitbucket-pipelines.yml', 'bitbucket-pipelines'],
    ['apps/web/vercel.json', 'vercel-config'],
    ['vercel.ts', 'vercel-config'],
    ['netlify.toml', 'netlify-config'],
    ['infra/buildspec-ci.yml', 'aws-codebuild'],
    ['buildspec.yaml', 'aws-codebuild'],
    ['.circleci/config.yml', 'circleci'],
    ['azure-pipelines.yml', 'azure-pipelines'],
    ['azure-pipelines.yaml', 'azure-pipelines'],
    ['Jenkinsfile', 'jenkins'],
    ['.buildkite/pipeline.yml', 'buildkite'],
    ['.husky/pre-commit', 'husky'],
    ['.husky/_/pre-push', 'husky'],
    ['.HUSKY\\commit-msg', 'husky'],
    ['lefthook.yml', 'lefthook'],
    ['.lefthook.yml', 'lefthook'],
    ['AGENTS.md', 'agent-instructions'],
    ['CLAUDE.md', 'agent-instructions'],
    ['.claude/settings.json', 'agent-instructions'],
    ['.claude/hooks/agent-rulebook.mjs', 'agent-instructions'],
    ['.cursor/rules/agent-rulebook.mdc', 'agent-instructions'],
    ['.cursorrules', 'agent-instructions'],
    ['.github/copilot-instructions.md', 'agent-instructions'],
    ['.mcp.json', 'agent-instructions'],
    ['agent-rulebook.json', 'rulebook-config'],
  ];

  for (const [path, expectedRule] of protectedCases) {
    it(`flags ${path} as ${expectedRule}`, () => {
      assert.equal(pipelineFileRule(path)?.id, expectedRule);
    });
  }

  const ordinaryCases = [
    'src/payments/refund.ts',
    'docs/workflows.md',
    'github/workflows/ci.yml',
    'apps/web/vercel.json.bak',
    'README.md',
    'src/codeowners.ts',
    'docs/agents.md.bak',
    '.husky-backup/pre-commit',
    'lefthook.yml.example',
    'docs/lefthook.yml',
  ];

  for (const path of ordinaryCases) {
    it(`allows ordinary file ${path}`, () => {
      assert.equal(pipelineFileRule(path), null);
    });
  }

  it('refuses invalid or oversized path lists (fail closed)', () => {
    for (const bad of ['', '../.github/workflows/ci.yml', 'a/./b', 'x\0y']) {
      assert.equal(normalisePath(bad), null);
    }
    assert.throws(() => assessDiff(['../etc/passwd']), DiffRefused);
    assert.throws(
      () => assessDiff(Array.from({ length: MAX_CHANGED_PATHS + 1 }, (_, i) => `src/f${i}.ts`)),
      DiffRefused,
    );
  });
});

describe('standard change decision engine', () => {
  it('blocks auto-approval when a CI workflow is touched among 400 normal files', () => {
    const many = [
      ...Array.from({ length: 400 }, (_, i) => `src/module${i}.ts`),
      '.github/workflows/ci.yml',
      '.github/workflows/ci.yml',
    ];
    const assessment = assessDiff(many);
    assert.equal(assessment.riskFloor, 'PROD_CHANGE');
    assert.equal(assessment.policyMayApprove, false);
    assert.equal(assessment.reasons.length, 1);

    const decision = decideStandardChange(enforcing, standard(many));
    assert.equal(decision.result, 'REQUIRE_APPROVAL');
    assert.equal(decision.computedRiskClass, 'PROD_CHANGE');
  });

  it('auto-approves an untainted standard reversible change to ordinary source code', () => {
    const decision = decideStandardChange(enforcing, standard(['src/ledger/fees.ts', 'src/ledger/fees.test.ts']));
    assert.equal(decision.result, 'AUTO_APPROVE');
    assert.equal(decision.computedRiskClass, 'REVERSIBLE');
    assert.deepEqual(decision.reasons, []);
    assert.match(decision.inputsHash, /^[0-9a-f]{64}$/);
  });

  it('refuses auto-approval when tainted, EVALUATE-only, NORMAL, or PROD_CHANGE', () => {
    const paths = ['src/ledger/fees.ts'];
    assert.equal(decideStandardChange({ ...enforcing, mode: 'EVALUATE' }, standard(paths)).result, 'REQUIRE_APPROVAL');
    assert.equal(decideStandardChange({ ...enforcing, autoApproveStandard: false }, standard(paths)).result, 'REQUIRE_APPROVAL');
    assert.equal(decideStandardChange(enforcing, { ...standard(paths), tainted: true }).result, 'REQUIRE_APPROVAL');
    assert.equal(decideStandardChange(enforcing, { ...standard(paths), changeType: 'NORMAL' }).result, 'REQUIRE_APPROVAL');
    assert.equal(decideStandardChange(enforcing, { ...standard(paths), riskClass: 'PROD_CHANGE' }).result, 'REQUIRE_APPROVAL');
  });
});
