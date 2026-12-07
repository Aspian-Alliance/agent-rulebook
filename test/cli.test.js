import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const CLI = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'agent-rulebook.mjs');

function runCli(args, cwd) {
  return spawnSync(process.execPath, [CLI, ...args], { cwd, encoding: 'utf8' });
}

describe('agent-rulebook CLI end-to-end', () => {
  it('initializes a repo, verifies zero drift, catches manual tampering, checks diffs, and verifies the live hook', () => {
    const dir = mkdtempSync(join(tmpdir(), 'agent-rulebook-cli-'));
    try {
      // 1. init
      const init = runCli(['init', '--preset', 'fintech', '--name', 'acme-pay', '--author', 'olatunbell'], dir);
      assert.equal(init.status, 0, init.stderr);
      assert.ok(existsSync(join(dir, 'agent-rulebook.json')));
      assert.ok(existsSync(join(dir, 'AGENTS.md')));
      assert.ok(existsSync(join(dir, '.claude', 'settings.json')));
      assert.ok(existsSync(join(dir, '.claude', 'hooks', 'agent-rulebook.mjs')));
      assert.ok(existsSync(join(dir, '.clinerules')));
      assert.ok(existsSync(join(dir, '.cursor', 'rules', 'agent-rulebook.mdc')));
      assert.ok(existsSync(join(dir, '.github', 'copilot-instructions.md')));

      // 2. sync --check passes cleanly
      const checkOk = runCli(['sync', '--check', '--json'], dir);
      assert.equal(checkOk.status, 0, checkOk.stderr);
      const okJson = JSON.parse(checkOk.stdout);
      assert.equal(okJson.ok, true);
      assert.match(okJson.rulesHash, /^sha256:[0-9a-f]{64}$/);

      // 3. verify-hook executes the real generated hook against 4 live scenarios
      const verify = runCli(['verify-hook'], dir);
      assert.equal(verify.status, 0, verify.stderr + verify.stdout);
      assert.match(verify.stdout, /\[PASS\] Protected CI workflow edit/);
      assert.match(verify.stdout, /\[PASS\] Ordinary source file edit/);

      // 4. check-diff passes on ordinary source file, fails on payment or workflow file
      const passDiff = runCli(['check-diff', '--paths', 'src/ui/button.tsx', '--json'], dir);
      assert.equal(passDiff.status, 0, passDiff.stderr);
      assert.equal(JSON.parse(passDiff.stdout).ok, true);

      const failDiff = runCli(['check-diff', '--paths', 'src/payments/transfer.ts,.github/workflows/ci.yml', '--json'], dir);
      assert.equal(failDiff.status, 1);
      const failJson = JSON.parse(failDiff.stdout);
      assert.equal(failJson.ok, false);
      assert.equal(failJson.riskFloor, 'PROD_CHANGE');
      assert.equal(failJson.reasons.length, 2);

      // 5. tamper with AGENTS.md -> sync --check catches drift immediately
      const agentsPath = join(dir, 'AGENTS.md');
      writeFileSync(agentsPath, `${readFileSync(agentsPath, 'utf8')}\n# weakened\n`, 'utf8');
      const drift = runCli(['sync', '--check', '--json'], dir);
      assert.equal(drift.status, 1);
      const driftJson = JSON.parse(drift.stdout);
      assert.equal(driftJson.ok, false);
      assert.deepEqual(driftJson.drifted, [{ path: 'AGENTS.md', reason: 'out-of-sync' }]);

      // 6. hash outputs canonical sha256
      const hashRes = runCli(['hash'], dir);
      assert.equal(hashRes.status, 0);
      assert.equal(hashRes.stdout.trim(), okJson.rulesHash);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
