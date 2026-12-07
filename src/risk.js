/*
 * Deterministic diff risk classification.
 * Path rules may raise a change's risk class, never lower it.
 */
import { normalisePath, pipelineFileRule } from './pipeline-files.js';

export const RISK_CLASSES = Object.freeze(['READ', 'REVERSIBLE', 'PROD_CHANGE', 'IRREVERSIBLE']);

/** @type {Record<string, number>} */
const ORDER = { READ: 0, REVERSIBLE: 1, PROD_CHANGE: 2, IRREVERSIBLE: 3 };

/**
 * Returns the higher of two risk classes.
 * @param {'READ' | 'REVERSIBLE' | 'PROD_CHANGE' | 'IRREVERSIBLE'} a
 * @param {'READ' | 'REVERSIBLE' | 'PROD_CHANGE' | 'IRREVERSIBLE'} b
 * @returns {'READ' | 'REVERSIBLE' | 'PROD_CHANGE' | 'IRREVERSIBLE'}
 */
export function maxRisk(a, b) {
  return ORDER[a] >= ORDER[b] ? a : b;
}

/**
 * True when `risk` is at or below `limit`.
 * @param {'READ' | 'REVERSIBLE' | 'PROD_CHANGE' | 'IRREVERSIBLE'} risk
 * @param {'READ' | 'REVERSIBLE' | 'PROD_CHANGE' | 'IRREVERSIBLE'} limit
 * @returns {boolean}
 */
export function riskAtMost(risk, limit) {
  return ORDER[risk] <= ORDER[limit];
}

/** At most this many paths are checked in one diff; larger diffs fail closed. */
export const MAX_CHANGED_PATHS = 5000;

export class DiffRefused extends Error {
  /**
   * @param {'PATH_INVALID' | 'TOO_MANY_PATHS'} code
   */
  constructor(code) {
    super(
      code === 'PATH_INVALID'
        ? 'A changed path is not a plain repository path.'
        : `A change may list at most ${MAX_CHANGED_PATHS} paths.`,
    );
    this.name = 'DiffRefused';
    this.code = code;
  }
}

/**
 * Human-readable reason explaining why a pipeline/agent file requires explicit human approval.
 * @param {string} path
 * @param {string} tool
 * @param {string} role
 * @returns {string}
 */
export function pipelineReasonText(path, tool, role) {
  return (
    `This change edits ${path}, which ${role} (${tool}). A change here could stop tests, hooks, or checks from running before code ships, ` +
    'so automated policy never approves it on its own: a named human reviewer must approve it.'
  );
}

/**
 * Deterministic diff risk assessment. Same paths + rules always return the same verdict,
 * regardless of whether the change came from staff, a contractor, or an AI agent.
 *
 * @param {readonly string[]} changedPaths
 * @param {readonly { id: string; matches(normalisedPath: string): boolean; text(path: string): string }[]} [extra=[]]
 * @returns {{ riskFloor: 'READ' | 'REVERSIBLE' | 'PROD_CHANGE' | 'IRREVERSIBLE'; policyMayApprove: boolean; reasons: { code: 'PIPELINE_FILE_CHANGED' | 'RULEBOOK_PROTECTED_PATH' | 'DIFF_UNKNOWN'; path: string; rule: string; text: string }[] }}
 */
export function assessDiff(changedPaths, extra = []) {
  if (changedPaths.length > MAX_CHANGED_PATHS) throw new DiffRefused('TOO_MANY_PATHS');
  const reasons = [];
  const seen = new Set();
  for (const raw of changedPaths) {
    const path = normalisePath(raw);
    if (path === null) throw new DiffRefused('PATH_INVALID');
    if (seen.has(path)) continue;
    seen.add(path);
    const rule = pipelineFileRule(path);
    if (rule) {
      reasons.push({
        code: 'PIPELINE_FILE_CHANGED',
        path: raw,
        rule: rule.id,
        text: pipelineReasonText(raw, rule.tool, rule.role),
      });
      continue;
    }
    const added = extra.find((r) => r.matches(path));
    if (added) {
      reasons.push({
        code: 'RULEBOOK_PROTECTED_PATH',
        path: raw,
        rule: added.id,
        text: added.text(raw),
      });
    }
  }
  return {
    riskFloor: reasons.length > 0 ? 'PROD_CHANGE' : 'READ',
    policyMayApprove: reasons.length === 0,
    reasons,
  };
}
