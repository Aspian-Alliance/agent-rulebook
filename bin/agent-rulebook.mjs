#!/usr/bin/env node
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  assessDiff,
  createPresetRulebook,
  generateAgentFiles,
  loadRulebookFile,
} from '../src/index.js';

const pkgPath = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'package.json');
const PKG_VERSION = JSON.parse(readFileSync(pkgPath, 'utf8')).version;

function printHelp() {
  console.log(`agent-rulebook v${PKG_VERSION}
One versioned rulebook -> deterministic Claude Code PreToolUse hooks, AGENTS.md,
Cursor rules, Copilot instructions, and CI diff guards. Zero dependencies.

Usage:
  agent-rulebook init [--preset default|strict|fintech|nextjs|helm] [--name <slug>] [--author <handle>] [--force] [--deny]
  agent-rulebook sync [--config <path>] [--check] [--deny] [--json]
  agent-rulebook check-diff [--config <path>] [--base <ref>] [--head <ref>] [--paths <p1,p2>] [--json]
  agent-rulebook verify-hook [--config <path>] [--deny]
  agent-rulebook hash [--config <path>]
  agent-rulebook --version | --help

Examples:
  npx agent-rulebook init --preset strict
  npx agent-rulebook sync --check
  npx agent-rulebook check-diff --base origin/main --head HEAD
  npx agent-rulebook verify-hook
`);
}

function parseFlags(argv) {
  /** @type {Record<string, string | boolean>} */
  const flags = {};
  const positional = [];
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === '--') {
      positional.push(...argv.slice(i + 1));
      break;
    }
    if (token.startsWith('--')) {
      const eq = token.indexOf('=');
      if (eq !== -1) {
        flags[token.slice(2, eq)] = token.slice(eq + 1);
      } else {
        const key = token.slice(2);
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith('--')) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positional.push(token);
    }
  }
  return { flags, positional };
}

function slugify(raw) {
  const s = raw.toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '');
  return s || 'my-repo';
}

function defaultAuthor() {
  try {
    const name = execFileSync('git', ['config', 'user.name'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    if (name && /^[A-Za-z0-9][A-Za-z0-9._@:-]{1,127}$/.test(name)) return name;
  } catch {
    // ignore if git is unavailable
  }
  return 'repo-owner';
}

function writeGenerated(rootDir, files) {
  const written = [];
  for (const [relPath, content] of Object.entries(files)) {
    const abs = resolve(rootDir, relPath);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, content, 'utf8');
    written.push(relPath);
  }
  return written;
}

function cmdInit(flags) {
  const cwd = process.cwd();
  const configPath = resolve(cwd, typeof flags.config === 'string' ? flags.config : 'agent-rulebook.json');
  if (existsSync(configPath) && !flags.force) {
    console.error(`Refused: ${configPath} already exists. Pass --force to overwrite.`);
    process.exit(1);
  }
  const preset = typeof flags.preset === 'string' ? flags.preset : 'default';
  const name = typeof flags.name === 'string' ? flags.name : slugify(basename(cwd));
  const author = typeof flags.author === 'string' ? flags.author : defaultAuthor();
  const book = createPresetRulebook(/** @type {any} */ (preset), { name, author });
  writeFileSync(configPath, `${JSON.stringify(book, null, 2)}\n`, 'utf8');

  const { compiled } = loadRulebookFile(configPath);
  const files = generateAgentFiles(compiled, { hookDecision: flags.deny ? 'deny' : 'ask' });
  const written = writeGenerated(cwd, files);

  console.log(`Initialized ${configPath} (preset: ${preset}, hash: ${compiled.rulesHash})`);
  for (const file of written) {
    console.log(`  wrote ${file}`);
  }
}

function cmdSync(flags) {
  const cwd = process.cwd();
  const configPath = resolve(cwd, typeof flags.config === 'string' ? flags.config : 'agent-rulebook.json');
  if (!existsSync(configPath)) {
    console.error(`Rulebook not found at ${configPath}. Run \`agent-rulebook init\` first.`);
    process.exit(1);
  }
  const { compiled } = loadRulebookFile(configPath);
  const expected = generateAgentFiles(compiled, { hookDecision: flags.deny ? 'deny' : 'ask' });

  if (flags.check) {
    const drifted = [];
    for (const [relPath, content] of Object.entries(expected)) {
      const abs = resolve(cwd, relPath);
      if (!existsSync(abs)) {
        drifted.push({ path: relPath, reason: 'missing' });
        continue;
      }
      const actual = readFileSync(abs, 'utf8').replace(/\r\n/g, '\n');
      if (actual !== content) {
        drifted.push({ path: relPath, reason: 'out-of-sync' });
      }
    }
    if (flags.json) {
      console.log(JSON.stringify({ ok: drifted.length === 0, rulesHash: compiled.rulesHash, drifted }, null, 2));
    } else if (drifted.length === 0) {
      console.log(`OK: all ${Object.keys(expected).length} generated agent files match ${compiled.name} v${compiled.version} (${compiled.rulesHash}).`);
    } else {
      console.error(`DRIFT DETECTED against ${compiled.name} v${compiled.version} (${compiled.rulesHash}):`);
      for (const item of drifted) {
        console.error(`  - ${item.path}: ${item.reason}`);
      }
      console.error('Run `npx agent-rulebook sync` and commit the updated files.');
    }
    process.exit(drifted.length === 0 ? 0 : 1);
  }

  const written = writeGenerated(cwd, expected);
  if (flags.json) {
    console.log(JSON.stringify({ ok: true, rulesHash: compiled.rulesHash, written }, null, 2));
  } else {
    console.log(`Synced ${written.length} files from ${compiled.name} v${compiled.version} (${compiled.rulesHash}):`);
    for (const file of written) console.log(`  wrote ${file}`);
  }
}

function readGitDiffPaths(base, head) {
  const args = base
    ? ['diff', '--name-only', `${base}...${head}`]
    : ['diff', '--name-only', head];
  const out = execFileSync('git', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  return out
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
}

function cmdCheckDiff(flags) {
  const cwd = process.cwd();
  const configPath = resolve(cwd, typeof flags.config === 'string' ? flags.config : 'agent-rulebook.json');
  const compiled = existsSync(configPath) ? loadRulebookFile(configPath).compiled : null;

  /** @type {string[]} */
  let paths = [];
  if (typeof flags.paths === 'string') {
    paths = flags.paths
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  } else {
    const base = typeof flags.base === 'string' ? flags.base : '';
    const head = typeof flags.head === 'string' ? flags.head : 'HEAD';
    try {
      paths = readGitDiffPaths(base, head);
    } catch (err) {
      console.error(`Failed to read git diff: ${err.message}. Pass --paths path1,path2 to check paths explicitly.`);
      process.exit(2);
    }
  }

  const enforced = assessDiff(paths, compiled?.approval.protectedPaths ?? []);
  const wouldHold = compiled ? assessDiff(paths, compiled.approval.wouldHoldPaths).reasons.filter((r) => r.code === 'RULEBOOK_PROTECTED_PATH') : [];

  const result = {
    ok: enforced.reasons.length === 0,
    checkedPaths: paths.length,
    riskFloor: enforced.riskFloor,
    policyMayApprove: enforced.policyMayApprove,
    reasons: enforced.reasons,
    wouldHold,
    rulesHash: compiled?.rulesHash ?? null,
  };

  if (flags.json) {
    console.log(JSON.stringify(result, null, 2));
  } else if (enforced.reasons.length === 0) {
    console.log(`PASS: ${paths.length} changed path(s) checked; risk floor is ${enforced.riskFloor}.`);
    if (wouldHold.length > 0) {
      console.log(`INFO (EVALUATE mode — not blocking): ${wouldHold.length} rule(s) would hold:`);
      for (const r of wouldHold) console.log(`  - [${r.rule}] ${r.text}`);
    }
  } else {
    console.error(`APPROVAL REQUIRED: ${enforced.reasons.length} protected path(s) modified (risk floor: ${enforced.riskFloor}):`);
    for (const r of enforced.reasons) {
      console.error(`  - [${r.rule}] ${r.text}`);
    }
  }

  process.exit(enforced.reasons.length === 0 ? 0 : 1);
}

function cmdVerifyHook(flags) {
  const cwd = process.cwd();
  const configPath = resolve(cwd, typeof flags.config === 'string' ? flags.config : 'agent-rulebook.json');
  const compiled = existsSync(configPath)
    ? loadRulebookFile(configPath).compiled
    : loadRulebookFileFromPreset(flags);
  const files = generateAgentFiles(compiled, { hookDecision: flags.deny ? 'deny' : 'ask' });
  const hookPath = resolve(cwd, '.claude/hooks/agent-rulebook.mjs');
  const scriptToRun = existsSync(hookPath) ? hookPath : null;
  const scriptSource = scriptToRun ? readFileSync(scriptToRun, 'utf8') : files['.claude/hooks/agent-rulebook.mjs'];

  const runEvent = (event) => {
    const res = scriptToRun
      ? spawnSync(process.execPath, [scriptToRun], { input: JSON.stringify(event), encoding: 'utf8' })
      : spawnSync(process.execPath, ['--input-type=module', '-e', scriptSource], { input: JSON.stringify(event), encoding: 'utf8' });
    if (res.status !== 0) {
      throw new Error(`Hook exited with ${res.status}: ${res.stderr}`);
    }
    return res.stdout ? JSON.parse(res.stdout) : null;
  };

  const cases = [
    {
      label: 'Protected CI workflow edit (.github/workflows/ci.yml)',
      event: { cwd: '/repo', tool_name: 'Edit', tool_input: { file_path: '/repo/.github/workflows/ci.yml' } },
      expectIntercepted: true,
    },
    {
      label: 'Protected hook self-modification (.claude/hooks/agent-rulebook.mjs)',
      event: { cwd: '/repo', tool_name: 'Write', tool_input: { file_path: '/repo/.claude/hooks/agent-rulebook.mjs' } },
      expectIntercepted: true,
    },
    {
      label: 'Bash redirect attempting to overwrite CODEOWNERS',
      event: { cwd: '/repo', tool_name: 'Bash', tool_input: { command: 'echo "" > CODEOWNERS' } },
      expectIntercepted: true,
    },
    {
      label: 'Ordinary source file edit (src/app.ts)',
      event: { cwd: '/repo', tool_name: 'Edit', tool_input: { file_path: '/repo/src/app.ts' } },
      expectIntercepted: false,
    },
  ];

  let failures = 0;
  for (const tc of cases) {
    const out = runEvent(tc.event);
    const intercepted = Boolean(out?.hookSpecificOutput?.permissionDecision);
    const ok = intercepted === tc.expectIntercepted;
    const status = ok ? 'PASS' : 'FAIL';
    const detail = intercepted ? `decision=${out.hookSpecificOutput.permissionDecision}` : 'allowed (silent)';
    console.log(`[${status}] ${tc.label} -> ${detail}`);
    if (!ok) failures++;
  }
  process.exit(failures === 0 ? 0 : 1);
}

function loadRulebookFileFromPreset(flags) {
  const book = createPresetRulebook('default', { name: 'verify-hook', author: 'cli' });
  const { compiled } = loadRulebookFileFromMemory(book);
  return compiled;
}

import { compileRulebook } from '../src/index.js';
function loadRulebookFileFromMemory(book) {
  return { rulebook: book, compiled: compileRulebook(book, null, { evaluateFirst: false }) };
}

function cmdHash(flags) {
  const cwd = process.cwd();
  const configPath = resolve(cwd, typeof flags.config === 'string' ? flags.config : 'agent-rulebook.json');
  if (!existsSync(configPath)) {
    console.error(`Rulebook not found at ${configPath}.`);
    process.exit(1);
  }
  const { compiled } = loadRulebookFile(configPath);
  console.log(compiled.rulesHash);
}

const { flags, positional } = parseFlags(process.argv.slice(2));
const command = positional[0];

if (flags.version || command === 'version') {
  console.log(PKG_VERSION);
  process.exit(0);
}
if (!command || flags.help || command === 'help') {
  printHelp();
  process.exit(0);
}

try {
  switch (command) {
    case 'init':
      cmdInit(flags);
      break;
    case 'sync':
      cmdSync(flags);
      break;
    case 'check-diff':
      cmdCheckDiff(flags);
      break;
    case 'verify-hook':
      cmdVerifyHook(flags);
      break;
    case 'hash':
      cmdHash(flags);
      break;
    default:
      console.error(`Unknown command "${command}". Run \`agent-rulebook --help\`.`);
      process.exit(1);
  }
} catch (err) {
  console.error(`Error: ${err.message}`);
  process.exit(1);
}
