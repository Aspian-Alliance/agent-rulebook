/*
 * Deterministic standard-change approval decision engine.
 * Pure and reproducible: no clock, no I/O, produces a canonical SHA-256 `inputsHash`.
 */
import { canonicalJson, sha256Hex } from './canonical.js';
import { assessDiff, maxRisk, riskAtMost } from './risk.js';

/**
 * Decides whether a change can be auto-approved under policy or requires human review.
 *
 * AUTO_APPROVE requires every condition simultaneously:
 *   1. changeType === 'STANDARD'
 *   2. policy.mode === 'BLOCK' && policy.autoApproveStandard === true
 *   3. change.tainted === false (session did not ingest untrusted external content)
 *   4. computed risk class <= REVERSIBLE (no protected/pipeline files touched)
 *
 * @param {{ mode: 'EVALUATE' | 'WARN' | 'BLOCK'; autoApproveStandard: boolean }} policy
 * @param {{ changeType: 'NORMAL' | 'STANDARD'; riskClass: 'READ' | 'REVERSIBLE' | 'PROD_CHANGE' | 'IRREVERSIBLE'; tainted: boolean; changedPaths: readonly string[] }} change
 * @param {readonly { id: string; matches(normalisedPath: string): boolean; text(path: string): string }[]} [protectedPaths=[]]
 */
export function decideStandardChange(policy, change, protectedPaths = []) {
  const diff = assessDiff(change.changedPaths, protectedPaths);
  const computedRiskClass = maxRisk(change.riskClass, diff.riskFloor);
  const reasons = diff.reasons.map((r) => r.text);

  if (change.changeType !== 'STANDARD') {
    reasons.push('This is a normal change, so a human reviewer must approve it.');
  }
  if (!policy.autoApproveStandard) {
    reasons.push('This policy does not permit automatic approval of standard changes.');
  }
  if (policy.mode !== 'BLOCK') {
    reasons.push(`The policy is in ${policy.mode} mode, so it evaluates only and approves nothing.`);
  }
  if (change.tainted) {
    reasons.push('The change originated in a tainted session that read untrusted external content, so a human must approve it.');
  }
  if (!riskAtMost(computedRiskClass, 'REVERSIBLE')) {
    reasons.push(`The change is ${computedRiskClass} risk, above what policy may auto-approve.`);
  }

  const inputs = {
    policy: {
      mode: policy.mode,
      autoApproveStandard: policy.autoApproveStandard,
      protectedPaths: protectedPaths.map((r) => r.id),
    },
    change: {
      changeType: change.changeType,
      riskClass: change.riskClass,
      tainted: change.tainted,
      changedPaths: [...change.changedPaths],
    },
  };

  return {
    result: reasons.length === 0 ? 'AUTO_APPROVE' : 'REQUIRE_APPROVAL',
    mode: policy.mode,
    computedRiskClass,
    reasons,
    inputsHash: sha256Hex(canonicalJson(inputs)),
  };
}
