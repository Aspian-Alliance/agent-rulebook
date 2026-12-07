import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  applyRiskFloors,
  assessDiff,
  compileRulebook,
  generateAgentFiles,
  rulesHashOf,
} from '../src/index.js';

const author = 'olatunbell';
const reviewer = 'cto-reviewer';

const makeRules = (mode, paths = ['src/payments/**', '**/*.sql']) => [
  { id: 'payments-code', kind: 'protected_paths', mode, paths, reason: 'Payment code moves money.' },
  {
    id: 'capacity',
    kind: 'change_risk_floor',
    mode,
    changeKinds: ['scale', 'rollback'],
    atLeast: 'PROD_CHANGE',
    reason: 'Production capacity is a business decision.',
  },
  {
    id: 'no-force-push',
    kind: 'blocked_commands',
    mode,
    patterns: ['\\bgit\\s+push\\s+.*(?:--force|-f)\\b', '\\brm\\s+-[a-zA-Z]*r[a-zA-Z]*f\\b'],
    reason: 'Force pushing or recursive force deletion requires human sign-off.',
  },
];

const book = (version, mode, paths) => ({
  schema: 'agent-rulebook/1',
  name: 'kestrel-pay',
  version,
  provenance: { source: 'HUMAN', author },
  rules: makeRules(mode, paths),
});

const compile = (b, prev, mode, approvers = []) =>
  compileRulebook(b, prev, { version: b.version, mode, definitionHash: rulesHashOf(b), approvers, evaluateFirst: true });

const codeOf = (fn) => {
  try {
    fn();
    return 'compiled';
  } catch (err) {
    return err.code;
  }
};

const v1 = compile(book(1, 'EVALUATE'), null, 'EVALUATE');
const v2 = compile(book(2, 'BLOCK'), book(1, 'EVALUATE'), 'BLOCK');

describe('rulebook evaluate-first governance & provenance', () => {
  it('refuses a brand-new rule that starts directly in BLOCK when evaluateFirst is enabled', () => {
    assert.equal(codeOf(() => compile(book(1, 'BLOCK'), null, 'BLOCK')), 'RULE_MUST_START_IN_EVALUATE');
  });

  it('treats a widened rule with the same id as new until evaluated first', () => {
    const widened = book(3, 'BLOCK', ['src/payments/**', 'src/ledger/**']);
    assert.equal(codeOf(() => compile(widened, book(2, 'BLOCK'), 'BLOCK')), 'RULE_MUST_START_IN_EVALUATE');
    assert.equal(codeOf(() => compile(book(3, 'BLOCK'), book(2, 'EVALUATE'), 'BLOCK')), 'compiled');
  });

  it('reports wouldHold in EVALUATE without blocking, then enforces once promoted', () => {
    assert.equal(assessDiff(['src/payments/refund.ts'], v1.approval.protectedPaths).riskFloor, 'READ');
    assert.match(
      assessDiff(['src/payments/refund.ts'], v1.approval.wouldHoldPaths).reasons[0].text,
      /Payment code moves money.*rule payments-code in kestrel-pay v1/,
    );
    assert.equal(applyRiskFloors('REVERSIBLE', ['scale'], v1), 'REVERSIBLE');

    assert.equal(assessDiff(['src/payments/refund.ts'], v2.approval.protectedPaths).riskFloor, 'PROD_CHANGE');
    assert.equal(assessDiff(['db/0042_fees.sql'], v2.approval.protectedPaths).riskFloor, 'PROD_CHANGE');
    assert.equal(assessDiff(['src/ledger/fees.ts'], v2.approval.protectedPaths).riskFloor, 'READ');
    assert.equal(applyRiskFloors('REVERSIBLE', ['scale'], v2), 'PROD_CHANGE');
    assert.equal(applyRiskFloors('IRREVERSIBLE', ['scale'], v2), 'IRREVERSIBLE');
  });

  it('requires external human approver for LLM_DRAFT rulebooks', () => {
    const draft = {
      ...book(1, 'EVALUATE'),
      provenance: { source: 'LLM_DRAFT', draftedFrom: `sha256:${'b'.repeat(64)}` },
    };
    assert.equal(codeOf(() => compile(draft, null, 'EVALUATE')), 'DRAFT_NOT_APPROVED');
    assert.equal(codeOf(() => compile(draft, null, 'EVALUATE', [reviewer])), 'compiled');
  });

  it('never switches off built-in CI protections even when custom rules list is empty', () => {
    const empty = compile({ ...book(1, 'EVALUATE'), rules: [] }, null, 'EVALUATE');
    assert.equal(assessDiff(['.github/workflows/ci.yml'], empty.approval.protectedPaths).riskFloor, 'PROD_CHANGE');
  });
});

describe('generated multi-agent files & live Claude Code PreToolUse hook', () => {
  const files = generateAgentFiles(v2);

  it('generates all 6 synchronized files embedding the canonical rulesHash', () => {
    assert.deepEqual(Object.keys(files).sort(), [
      '.claude/hooks/agent-rulebook.mjs',
      '.claude/settings.json',
      '.clinerules',
      '.cursor/rules/agent-rulebook.mdc',
      '.github/copilot-instructions.md',
      'AGENTS.md',
    ]);
    for (const [path, text] of Object.entries(files)) {
      if (path.endsWith('.json')) continue;
      assert.ok(text.includes(v2.rulesHash), `${path} must embed rulesHash`);
    }
    const settings = JSON.parse(files['.claude/settings.json']);
    assert.ok(settings.permissions.ask.includes('Edit(.github/workflows/**)'));
    assert.ok(settings.permissions.ask.includes('Edit(src/payments/**)'));
    assert.equal(settings.hooks.PreToolUse[0].matcher, 'Edit|Write|MultiEdit|NotebookEdit|Bash');
  });

  it('generates deterministic Cline instructions with the header and compiled rules', () => {
    const clineRules = files['.clinerules'];
    assert.match(clineRules, /^<!-- Generated by agent-rulebook/);
    assert.ok(clineRules.includes(v2.rulesHash));
    assert.match(clineRules, /Payment code moves money\./);
    assert.equal(generateAgentFiles(v2)['.clinerules'], clineRules);
  });

  it('produces byte-identical output deterministically', () => {
    assert.deepEqual(generateAgentFiles(compile(book(2, 'BLOCK'), book(1, 'EVALUATE'), 'BLOCK')), files);
  });

  it('executes the generated Claude Code PreToolUse hook for protected edits, Bash commands, and ordinary files', () => {
    const dir = mkdtempSync(join(tmpdir(), 'agent-rulebook-hook-'));
    try {
      const hook = join(dir, 'agent-rulebook.mjs');
      writeFileSync(hook, files['.claude/hooks/agent-rulebook.mjs'], 'utf8');

      const run = (event) => {
        const res = spawnSync(process.execPath, [hook], {
          input: JSON.stringify(event),
          encoding: 'utf8',
        });
        assert.equal(res.status, 0, res.stderr);
        return res.stdout ? JSON.parse(res.stdout) : null;
      };

      const protectedPaths = [
        '.github/workflows/ci.yml',
        'src/payments/refund.ts',
        'db/migrations/001.sql',
        'CODEOWNERS',
        'AGENTS.md',
        'CLAUDE.md',
        '.mcp.json',
        'agent-rulebook.json',
        '.claude/hooks/agent-rulebook.mjs',
      ];
      for (const rel of protectedPaths) {
        const out = run({ cwd: '/work/kestrel', tool_name: 'Edit', tool_input: { file_path: `/work/kestrel/${rel}` } });
        assert.equal(out?.hookSpecificOutput?.permissionDecision, 'ask', `expected ask for ${rel}`);
      }

      // Bash force push blocked/asked by blocked_commands rule
      const forcePush = run({ cwd: '/work/kestrel', tool_name: 'Bash', tool_input: { command: 'git push origin main --force' } });
      assert.equal(forcePush?.hookSpecificOutput?.permissionDecision, 'ask');

      // Bash shell redirect overwriting protected workflow
      const bashOverwrite = run({
        cwd: '/work/kestrel',
        tool_name: 'Bash',
        tool_input: { command: 'echo "skip" > .github/workflows/ci.yml' },
      });
      assert.equal(bashOverwrite?.hookSpecificOutput?.permissionDecision, 'ask');

      // Ordinary file edit allowed silently
      const ordinary = run({
        cwd: '/work/kestrel',
        tool_name: 'Edit',
        tool_input: { file_path: '/work/kestrel/src/ledger/fees.ts' },
      });
      assert.equal(ordinary, null);

      // Ordinary Bash command allowed silently
      const ordinaryBash = run({ cwd: '/work/kestrel', tool_name: 'Bash', tool_input: { command: 'npm test' } });
      assert.equal(ordinaryBash, null);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
