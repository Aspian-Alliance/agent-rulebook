import type { RiskClass } from './index.js';

export declare const REDACTED: '[REDACTED]';
export declare const UNTRUSTED_NOTICE: string;

export declare function redactText(text: string): string;
export declare function isSensitiveName(name: string): boolean;
export declare function looksSecret(value: string): boolean;
export declare function redactValue<T = unknown>(value: T, name?: string): unknown;

export declare function newBoundaryToken(): string;
export declare function stripToken(content: string, token: string): string;
export declare function wrapUntrusted(content: string, token: string, options?: { redact?: boolean }): string;

export declare class TaintViolationError extends Error {
  readonly code: 'TAINTED_ACTION_BLOCKED' | 'SECRET_VALUE_REFUSED';
  readonly details: Record<string, unknown>;
  constructor(code: 'TAINTED_ACTION_BLOCKED' | 'SECRET_VALUE_REFUSED', message: string, details?: Record<string, unknown>);
}

export interface SessionInfo {
  sessionId: string;
  agentKeyId: string;
  boundaryToken: string;
  tainted: boolean;
}

export interface IngestResult {
  notice: string;
  wrapped: string;
  tainted: true;
}

export interface AuthorizeActionInput {
  sessionId: string;
  riskClass: RiskClass;
  egressCapable?: boolean;
  humanApproved?: boolean;
  arguments?: Record<string, unknown>;
}

export declare class TaintGuard {
  createSession(sessionId: string, agentKeyId: string): SessionInfo;
  ingestUntrusted(sessionId: string, source: string, content: string): IngestResult;
  isTainted(sessionId: string): boolean;
  clearTaint(agentKeyId: string, humanReviewer: string): void;
  authorizeAction(action: AuthorizeActionInput): { allowed: true; tainted: boolean };
}

export interface McpToolMeta {
  name: string;
  riskClass: RiskClass;
  egressCapable?: boolean;
  returnsUntrusted?: boolean;
}

export declare function wrapMcpToolHandler<TArgs extends Record<string, unknown> = Record<string, unknown>>(
  guard: TaintGuard,
  meta: McpToolMeta,
  handler: (args: TArgs, ctx: { sessionId: string; humanApproved?: boolean }) => Promise<unknown> | unknown,
): (args: TArgs, ctx: { sessionId: string; humanApproved?: boolean }) => Promise<unknown>;
