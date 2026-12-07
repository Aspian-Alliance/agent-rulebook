/*
 * Versioned Rulebook Compiler (`agent-rulebook/1`).
 *
 * A single versioned policy pack holds the repository's rules, and the exact same rules apply to
 * staff, contractors, and AI coding agents. It compiles deterministically into:
 *   - diff assessment rules (protected paths & evaluate-only would-hold paths);
 *   - MCP / deploy change risk floors;
 *   - Claude Code PreToolUse hooks (Edit/Write + Bash guardrails);
 *   - AGENTS.md, .claude/settings.json, .cursor/rules/*.mdc, and .github/copilot-instructions.md.
 *
 * Key safety invariants:
 *   - Built-in CI/CD & agent-instruction protections can never be switched off by any rulebook.
 *   - In strict governance mode (`evaluateFirst: true`), new or modified rules must start in
 *     EVALUATE before promoting to WARN or BLOCK in a new version.
 *   - A rule is never stronger than the version mode that holds it.
 *   - An LLM-drafted rulebook (`provenance.source === 'LLM_DRAFT'`) cannot compile unless at
 *     least one named human approver is recorded outside the definition.
 */
import { readFileSync } from 'node:fs';
import { canonicalJson, sha256Hex } from './canonical.js';
import { globToRegExp } from './pipeline-files.js';
import { maxRisk, RISK_CLASSES } from './risk.js';

export const RULEBOOK_SCHEMA = 'agent-rulebook/1';
export const RULE_MODES = Object.freeze(['EVALUATE', 'WARN', 'BLOCK']);

/** @type {Record<string, number>} */
const MODE_ORDER = { EVALUATE: 0, WARN: 1, BLOCK: 2 };

export class RulebookRefused extends Error {
  /**
   * @param {'RULEBOOK_INVALID' | 'RULE_MUST_START_IN_EVALUATE' | 'DRAFT_NOT_APPROVED'} code
   * @param {string} message
   */
  constructor(code, message) {
    super(message);
    this.name = 'RulebookRefused';
    this.code = code;
  }
}

const ID = /^[a-z0-9][a-z0-9-]{0,62}$/;
const AUTHOR_ID = /^[A-Za-z0-9][A-Za-z0-9._@:-]{1,127}$/;

/** @param {string} message */
function fail(message) {
  throw new RulebookRefused('RULEBOOK_INVALID', message);
}

/** @param {unknown} value */
function hashOf(value) {
  return `sha256:${sha256Hex(canonicalJson(JSON.parse(JSON.stringify(value))))}`;
}

/**
 * Canonical SHA-256 hash covering schema, name, version, and rules.
 * Every generated agent file embeds this hash so reviewers can verify zero drift.
 * @param {{ name: string; version: number; rules: unknown[] }} book
 * @returns {string}
 */
export function rulesHashOf(book) {
  return hashOf({
    schema: RULEBOOK_SCHEMA,
    name: book.name,
    version: book.version,
    rules: book.rules,
  });
}

/**
 * Hashes a rule's content excluding its mode. If content changes, it counts as a new rule.
 * @param {Record<string, unknown>} rule
 * @returns {string}
 */
function contentHash(rule) {
  const { mode: _mode, ...content } = rule;
  return hashOf(content);
}

/**
 * Validates a rulebook JSON object. Throws `RulebookRefused('RULEBOOK_INVALID', ...)` on error.
 * @param {any} book
 */
export function validateRulebook(book) {
  if (!book || typeof book !== 'object') fail('rulebook must be a JSON object');
  if (book.schema !== RULEBOOK_SCHEMA) fail(`schema must be "${RULEBOOK_SCHEMA}"`);
  if (typeof book.name !== 'string' || !ID.test(book.name)) fail('name must be a lower-case slug (a-z, 0-9, -)');
  if (!Number.isInteger(book.version) || book.version < 1) fail('version must be an integer >= 1');
  if (!Array.isArray(book.rules) || book.rules.length > 200) fail('rules must be an array of at most 200 rules');

  const ids = new Set();
  for (const rule of book.rules) {
    if (!rule || typeof rule !== 'object') fail('each rule must be an object');
    if (typeof rule.id !== 'string' || !ID.test(rule.id) || ids.has(rule.id)) {
      fail(`rule id "${String(rule.id)}" must be a unique lower-case slug`);
    }
    ids.add(rule.id);
    if (typeof rule.mode !== 'string' || !(rule.mode in MODE_ORDER)) {
      fail(`rule ${rule.id}: mode must be EVALUATE, WARN, or BLOCK`);
    }
    if (typeof rule.reason !== 'string' || rule.reason.trim().length < 10) {
      fail(`rule ${rule.id}: reason must be at least 10 characters so reviewers understand why`);
    }
    switch (rule.kind) {
      case 'protected_paths':
        if (!Array.isArray(rule.paths) || rule.paths.length === 0 || rule.paths.length > 100) {
          fail(`rule ${rule.id}: paths must list 1 to 100 globs`);
        }
        for (const p of rule.paths) {
          if (typeof p !== 'string') fail(`rule ${rule.id}: path must be a string`);
          try {
            globToRegExp(p);
          } catch {
            fail(`rule ${rule.id}: "${p}" is not a valid repository path pattern`);
          }
        }
        break;
      case 'change_risk_floor':
        if (!RISK_CLASSES.includes(rule.atLeast)) fail(`rule ${rule.id}: atLeast must be one of ${RISK_CLASSES.join(', ')}`);
        if (!Array.isArray(rule.changeKinds) || rule.changeKinds.length === 0 || rule.changeKinds.some((k) => typeof k !== 'string' || !/^[a-z_]{1,40}$/.test(k))) {
          fail(`rule ${rule.id}: changeKinds must list lower_snake_case action kinds`);
        }
        break;
      case 'blocked_commands':
        if (!Array.isArray(rule.patterns) || rule.patterns.length === 0 || rule.patterns.length > 50) {
          fail(`rule ${rule.id}: patterns must list 1 to 50 regex strings`);
        }
        for (const pattern of rule.patterns) {
          if (typeof pattern !== 'string' || pattern.length === 0 || pattern.length > 300) {
            fail(`rule ${rule.id}: command pattern must be a non-empty string <= 300 chars`);
          }
          try {
            new RegExp(pattern, 'i');
          } catch {
            fail(`rule ${rule.id}: invalid regex pattern "${pattern}"`);
          }
        }
        break;
      default:
        fail(`unknown rule kind "${String(rule.kind)}"`);
    }
  }
}

/**
 * @param {'EVALUATE' | 'WARN' | 'BLOCK'} a
 * @param {'EVALUATE' | 'WARN' | 'BLOCK'} b
 */
function weaker(a, b) {
  return MODE_ORDER[a] <= MODE_ORDER[b] ? a : b;
}

/**
 * Compiles a rulebook into deterministic enforcement structures.
 *
 * @param {any} book - The rulebook definition (`agent-rulebook/1`).
 * @param {any | null} [previous=null] - Prior version (required for promoting rules when `evaluateFirst` is true).
 * @param {{
 *   version?: number;
 *   mode?: 'EVALUATE' | 'WARN' | 'BLOCK';
 *   definitionHash?: string;
 *   approvers?: string[];
 *   evaluateFirst?: boolean;
 * }} [options={}]
 */
export function compileRulebook(book, previous = null, options = {}) {
  validateRulebook(book);
  const rulesHash = rulesHashOf(book);
  const storedVersion = options.version ?? book.version;
  const versionMode = options.mode ?? 'BLOCK';
  const expectedHash = options.definitionHash ?? rulesHash;
  const approvers = options.approvers ?? [];
  const evaluateFirst = options.evaluateFirst ?? true;

  if (book.version !== storedVersion) {
    fail(`definition says version ${book.version} but stored record says version ${storedVersion}`);
  }
  if (!(versionMode in MODE_ORDER)) {
    fail(`version mode must be EVALUATE, WARN, or BLOCK`);
  }
  if (rulesHash !== expectedHash) {
    fail('stored definitionHash does not match the canonical hash of these rules');
  }

  const p = book.provenance;
  if (!p || typeof p !== 'object') fail('provenance is required');
  if (p.source === 'HUMAN') {
    const author = p.author ?? p.authorUserId;
    if (typeof author !== 'string' || !AUTHOR_ID.test(author)) {
      fail('HUMAN provenance must name a valid author (GitHub handle, email, or UUID)');
    }
  } else if (p.source === 'LLM_DRAFT') {
    if (typeof p.draftedFrom !== 'string' || p.draftedFrom.trim().length === 0) {
      fail('LLM_DRAFT provenance must record draftedFrom');
    }
    if (!Array.isArray(approvers) || approvers.length === 0) {
      throw new RulebookRefused(
        'DRAFT_NOT_APPROVED',
        'An LLM-drafted rulebook applies only once a named human approves these exact rules.',
      );
    }
  } else {
    fail('provenance.source must be HUMAN or LLM_DRAFT');
  }

  const before = new Map((previous?.rules ?? []).map((r) => [r.id, r]));
  const compiledRules = book.rules.map((rule) => {
    const prior = before.get(rule.id);
    const isNew = !prior || contentHash(prior) !== contentHash(rule);
    if (evaluateFirst && isNew && rule.mode !== 'EVALUATE') {
      throw new RulebookRefused(
        'RULE_MUST_START_IN_EVALUATE',
        `Rule "${rule.id}" is new or changed, so it must start in EVALUATE mode before enforcing.`,
      );
    }
    return {
      rule,
      effectiveMode: weaker(rule.mode, versionMode),
      isNew,
    };
  });

  const protectedPaths = [];
  const wouldHoldPaths = [];
  /** @type {Record<string, 'READ' | 'REVERSIBLE' | 'PROD_CHANGE' | 'IRREVERSIBLE'>} */
  const changeRiskFloors = {};
  const blockedCommands = [];

  for (const { rule, effectiveMode } of compiledRules) {
    if (rule.kind === 'protected_paths') {
      const regexes = rule.paths.map(globToRegExp);
      const matcher = {
        id: rule.id,
        matches: (normalisedPath) => regexes.some((re) => re.test(normalisedPath)),
        text: (path) =>
          `${rule.reason.trim()} (${path}, rule ${rule.id} in ${book.name} v${book.version}).`,
      };
      if (effectiveMode === 'BLOCK') {
        protectedPaths.push(matcher);
      } else {
        wouldHoldPaths.push(matcher);
      }
    } else if (rule.kind === 'change_risk_floor' && effectiveMode === 'BLOCK') {
      for (const kind of rule.changeKinds) {
        const cur = changeRiskFloors[kind];
        changeRiskFloors[kind] = cur ? maxRisk(cur, rule.atLeast) : rule.atLeast;
      }
    } else if (rule.kind === 'blocked_commands' && (effectiveMode === 'BLOCK' || effectiveMode === 'WARN')) {
      blockedCommands.push({
        id: rule.id,
        mode: effectiveMode,
        patterns: [...rule.patterns],
        reason: rule.reason.trim(),
      });
    }
  }

  return {
    name: book.name,
    version: book.version,
    rulesHash,
    versionMode,
    approval: {
      protectedPaths,
      wouldHoldPaths,
    },
    mcp: {
      changeRiskFloors,
    },
    bash: {
      blockedCommands,
    },
    rules: compiledRules,
  };
}

/**
 * Raises a base risk class using enforced `change_risk_floor` rules from a compiled rulebook.
 * Risk floors can only elevate risk, never lower it.
 *
 * @param {'READ' | 'REVERSIBLE' | 'PROD_CHANGE' | 'IRREVERSIBLE'} baseRisk
 * @param {readonly string[]} changeKinds
 * @param {{ mcp: { changeRiskFloors: Record<string, 'READ' | 'REVERSIBLE' | 'PROD_CHANGE' | 'IRREVERSIBLE'> } } | null} compiled
 */
export function applyRiskFloors(baseRisk, changeKinds, compiled) {
  if (!compiled) return baseRisk;
  let risk = baseRisk;
  for (const kind of changeKinds) {
    const floor = compiled.mcp.changeRiskFloors[kind];
    if (floor) risk = maxRisk(risk, floor);
  }
  return risk;
}

/**
 * Reads and compiles a rulebook JSON file from disk.
 * For standalone local repositories without a database version history, `evaluateFirst` defaults
 * to `false` unless explicitly enabled.
 *
 * @param {string} filePath
 * @param {{ evaluateFirst?: boolean; mode?: 'EVALUATE' | 'WARN' | 'BLOCK'; approvers?: string[]; previous?: any }} [options={}]
 */
export function loadRulebookFile(filePath, options = {}) {
  const raw = readFileSync(filePath, 'utf8');
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new RulebookRefused('RULEBOOK_INVALID', `failed to parse JSON in ${filePath}: ${err.message}`);
  }
  return {
    rulebook: parsed,
    compiled: compileRulebook(parsed, options.previous ?? null, {
      mode: options.mode ?? 'BLOCK',
      approvers: options.approvers ?? [],
      evaluateFirst: options.evaluateFirst ?? false,
    }),
  };
}
