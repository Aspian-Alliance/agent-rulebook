import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { assessDiff, createPresetRulebook, loadRulebookFile } from '../src/index.js';

test('helm preset protects chart files and inherits default protections', () => {
  const dir = mkdtempSync(join(tmpdir(), 'helm-rulebook-'));
  try {
    const cli = fileURLToPath(new URL('../bin/agent-rulebook.mjs', import.meta.url));
    const result = spawnSync(process.execPath, [cli, 'init', '--preset', 'helm', '--author', 'repo-owner'], { cwd: dir, encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    const config = join(dir, 'agent-rulebook.json');
    const book = JSON.parse(readFileSync(config, 'utf8'));
    assert.deepEqual(book.rules.slice(0, -1), createPresetRulebook('default').rules);
    const { compiled } = loadRulebookFile(config);
    for (const path of [
      'Chart.yaml', 'Chart.lock', 'values.yaml', 'values-prod.yml', 'values.schema.json',
      'templates/_helpers.tpl', 'crds/operator.yaml',
      'services/api/chart/Chart.yaml', 'services/api/chart/values-staging.yaml',
      'services/api/chart/templates/deployment.yaml',
      'deploy\\Chart\\Templates\\Deployment.yaml',
    ]) {
      const result = assessDiff([path], compiled.approval.protectedPaths);
      assert.equal(result.riskFloor, 'PROD_CHANGE', path);
      assert.equal(result.policyMayApprove, false, path);
    }
    for (const path of ['src/values.js', 'charts/web/README.md', 'chart.yaml.bak', 'src/templating/example.js']) {
      assert.equal(assessDiff([path], compiled.approval.protectedPaths).policyMayApprove, true, path);
    }
    const files = JSON.parse(readFileSync(join(dir, '.claude/settings.json'), 'utf8'));
    assert.ok(files.permissions.ask.includes('Edit(**/Chart.yaml)'));
    const hook = join(dir, '.claude/hooks/agent-rulebook.mjs');
    const run = (path) => {
      const result = spawnSync(process.execPath, [hook], {
        input: JSON.stringify({ cwd: dir, tool_name: 'Edit', tool_input: { file_path: join(dir, path) } }),
        encoding: 'utf8',
      });
      assert.equal(result.status, 0, result.stderr);
      return result.stdout ? JSON.parse(result.stdout) : null;
    };
    assert.equal(run('charts/api/templates/deployment.yaml')?.hookSpecificOutput?.permissionDecision, 'ask');
    assert.equal(run('src/index.js'), null);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
