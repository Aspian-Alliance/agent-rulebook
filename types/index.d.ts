export type RiskClass = 'READ' | 'REVERSIBLE' | 'PROD_CHANGE' | 'IRREVERSIBLE';
export type RuleMode = 'EVALUATE' | 'WARN' | 'BLOCK';

export declare const RISK_CLASSES: readonly RiskClass[];
export declare const RULEBOOK_SCHEMA: 'agent-rulebook/1';
export declare const RULE_MODES: readonly RuleMode[];
export declare const MAX_CHANGED_PATHS: number;

export interface PipelineFileRule {
  id: string;
  tool: string;
  role: string;
  globs: readonly string[];
}

export declare const PIPELINE_FILE_RULES: readonly PipelineFileRule[];

export declare class CanonicalJsonError extends Error {}
export declare function encodeInteger(value: bigint): number | string;
export declare function toJsonValue(value: unknown, path?: string, options?: { allowUnsafeIntegers?: boolean }): unknown;
export declare function canonicalJson(value: unknown, options?: { allowUnsafeIntegers?: boolean }): string;
export declare function sha256Hex(...parts: (string | Uint8Array)[]): string;

export declare function normalisePath(raw: string): string | null;
export declare function globToRegExp(glob: string): RegExp;
export declare function pipelineFileRule(raw: string): PipelineFileRule | null;

export declare function maxRisk(a: RiskClass, b: RiskClass): RiskClass;
export declare function riskAtMost(risk: RiskClass, limit: RiskClass): boolean;

export interface RiskReason {
  code: 'PIPELINE_FILE_CHANGED' | 'RULEBOOK_PROTECTED_PATH' | 'DIFF_UNKNOWN';
  path: string;
  rule: string;
  text: string;
}

export interface DiffAssessment {
  riskFloor: RiskClass;
  policyMayApprove: boolean;
  reasons: RiskReason[];
}

export interface ExtraPathRule {
  id: string;
  matches(normalisedPath: string): boolean;
  text(path: string): string;
}

export declare class DiffRefused extends Error {
  readonly code: 'PATH_INVALID' | 'TOO_MANY_PATHS';
  constructor(code: 'PATH_INVALID' | 'TOO_MANY_PATHS');
}

export declare function pipelineReasonText(path: string, tool: string, role: string): string;
export declare function assessDiff(changedPaths: readonly string[], extra?: readonly ExtraPathRule[]): DiffAssessment;

export type Rule =
  | { id: string; kind: 'protected_paths'; mode: RuleMode; paths: string[]; reason: string }
  | { id: string; kind: 'change_risk_floor'; mode: RuleMode; changeKinds: string[]; atLeast: RiskClass; reason: string }
  | { id: string; kind: 'blocked_commands'; mode: RuleMode; patterns: string[]; reason: string };

export type Provenance =
  | { source: 'HUMAN'; author?: string; authorUserId?: string }
  | { source: 'LLM_DRAFT'; draftedFrom: string };

export interface Rulebook {
  schema: 'agent-rulebook/1';
  name: string;
  version: number;
  provenance: Provenance;
  rules: Rule[];
}

export interface CompileOptions {
  version?: number;
  mode?: RuleMode;
  definitionHash?: string;
  approvers?: string[];
  evaluateFirst?: boolean;
}

export interface CompiledRulebook {
  name: string;
  version: number;
  rulesHash: string;
  versionMode: RuleMode;
  approval: {
    protectedPaths: ExtraPathRule[];
    wouldHoldPaths: ExtraPathRule[];
  };
  mcp: {
    changeRiskFloors: Record<string, RiskClass>;
  };
  bash: {
    blockedCommands: { id: string; mode: 'WARN' | 'BLOCK'; patterns: string[]; reason: string }[];
  };
  rules: { rule: Rule; effectiveMode: RuleMode; isNew: boolean }[];
}

export declare class RulebookRefused extends Error {
  readonly code: 'RULEBOOK_INVALID' | 'RULE_MUST_START_IN_EVALUATE' | 'DRAFT_NOT_APPROVED';
  constructor(code: 'RULEBOOK_INVALID' | 'RULE_MUST_START_IN_EVALUATE' | 'DRAFT_NOT_APPROVED', message: string);
}

export declare function rulesHashOf(book: Pick<Rulebook, 'name' | 'version' | 'rules'>): string;
export declare function validateRulebook(book: unknown): void;
export declare function compileRulebook(book: Rulebook, previous?: Rulebook | null, options?: CompileOptions): CompiledRulebook;
export declare function applyRiskFloors(baseRisk: RiskClass, changeKinds: readonly string[], compiled: CompiledRulebook | null): RiskClass;
export declare function loadRulebookFile(
  filePath: string,
  options?: { evaluateFirst?: boolean; mode?: RuleMode; approvers?: string[]; previous?: Rulebook | null },
): { rulebook: Rulebook; compiled: CompiledRulebook };

export interface StandardChangePolicy {
  mode: RuleMode;
  autoApproveStandard: boolean;
}

export interface ChangeFacts {
  changeType: 'NORMAL' | 'STANDARD';
  riskClass: RiskClass;
  tainted: boolean;
  changedPaths: readonly string[];
}

export interface Decision {
  result: 'AUTO_APPROVE' | 'REQUIRE_APPROVAL';
  mode: RuleMode;
  computedRiskClass: RiskClass;
  reasons: string[];
  inputsHash: string;
}

export declare function decideStandardChange(
  policy: StandardChangePolicy,
  change: ChangeFacts,
  protectedPaths?: readonly ExtraPathRule[],
): Decision;

export declare function generateAgentFiles(
  compiled: CompiledRulebook,
  options?: { hookDecision?: 'ask' | 'deny' },
): Record<string, string>;

export declare function createPresetRulebook(
  preset?: 'default' | 'strict' | 'fintech' | 'nextjs' | 'helm',
  options?: { name?: string; author?: string },
): Rulebook;

export * from './taint.js';
