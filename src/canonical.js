/*
 * Deterministic RFC 8785 (JSON Canonicalization Scheme) serializer and SHA-256 helper.
 * Zero runtime dependencies: uses Node built-ins only.
 *
 * Refuses undefined, functions, symbols, NaN, Infinity, lone surrogates, class instances
 * (other than Date), and unsafe JS integers so two different logical inputs can never
 * silently produce the same canonical hash.
 */
import { createHash } from 'node:crypto';

export class CanonicalJsonError extends Error {
  constructor(message) {
    super(message);
    this.name = 'CanonicalJsonError';
  }
}

const MAX_SAFE = BigInt(Number.MAX_SAFE_INTEGER);

/**
 * Encodes a bigint into an I-JSON safe integer number when within |n| <= 2^53 - 1,
 * or a base-10 string outside that range.
 * @param {bigint} value
 * @returns {number | string}
 */
export function encodeInteger(value) {
  return value <= MAX_SAFE && value >= -MAX_SAFE ? Number(value) : value.toString();
}

/**
 * Checks whether a UTF-16 JS string has no lone surrogates (compatible with Node 20+).
 * @param {string} str
 * @returns {boolean}
 */
function isWellFormedString(str) {
  if (typeof str.isWellFormed === 'function') return str.isWellFormed();
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = str.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return false;
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return false;
    }
  }
  return true;
}

/**
 * Validates and converts input into plain JSON values with a unique canonical form.
 * @param {unknown} value
 * @param {string} [path='$']
 * @param {{ allowUnsafeIntegers?: boolean }} [options={}]
 * @returns {unknown}
 */
export function toJsonValue(value, path = '$', options = {}) {
  if (value === null) return null;
  switch (typeof value) {
    case 'boolean':
      return value;
    case 'string':
      if (!isWellFormedString(value)) throw new CanonicalJsonError(`${path}: lone surrogate`);
      return value;
    case 'number':
      if (!Number.isFinite(value)) throw new CanonicalJsonError(`${path}: non-finite number`);
      if (!options.allowUnsafeIntegers && Number.isInteger(value) && !Number.isSafeInteger(value)) {
        throw new CanonicalJsonError(`${path}: integer outside the safe range; pass a bigint`);
      }
      return Object.is(value, -0) ? 0 : value;
    case 'bigint':
      return encodeInteger(value);
    case 'object':
      break;
    default:
      throw new CanonicalJsonError(`${path}: ${typeof value} has no JSON form`);
  }

  if (value instanceof Date) {
    if (Number.isNaN(value.getTime())) throw new CanonicalJsonError(`${path}: invalid date`);
    return value.toISOString();
  }
  if (Array.isArray(value)) {
    return value.map((item, index) => toJsonValue(item, `${path}[${index}]`, options));
  }
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) {
    throw new CanonicalJsonError(`${path}: only plain objects are allowed`);
  }
  /** @type {Record<string, unknown>} */
  const out = {};
  for (const [key, item] of Object.entries(value)) {
    if (item === undefined) throw new CanonicalJsonError(`${path}.${key}: undefined; use null or omit the key`);
    if (!isWellFormedString(key)) throw new CanonicalJsonError(`${path}: key with lone surrogate`);
    out[key] = toJsonValue(item, `${path}.${key}`, options);
  }
  return out;
}

/**
 * Compares two strings by UTF-16 code units (RFC 8785 §3.2.3).
 * @param {string} a
 * @param {string} b
 * @returns {number}
 */
function compareUtf16(a, b) {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const diff = a.charCodeAt(i) - b.charCodeAt(i);
    if (diff !== 0) return diff;
  }
  return a.length - b.length;
}

/**
 * Serializes a validated JSON value into RFC 8785 canonical JSON text.
 * @param {unknown} value
 * @returns {string}
 */
function serializeCanonical(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'number' || typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => serializeCanonical(item)).join(',')}]`;
  }
  const obj = /** @type {Record<string, unknown>} */ (value);
  const keys = Object.keys(obj).sort(compareUtf16);
  const pairs = keys.map((key) => `${JSON.stringify(key)}:${serializeCanonical(obj[key])}`);
  return `{${pairs.join(',')}}`;
}

/**
 * RFC 8785 canonical JSON string.
 * @param {unknown} value
 * @param {{ allowUnsafeIntegers?: boolean }} [options={}]
 * @returns {string}
 */
export function canonicalJson(value, options = {}) {
  return serializeCanonical(toJsonValue(value, '$', options));
}

/**
 * Lower-case hex SHA-256 over one or more UTF-8 strings or byte arrays.
 * @param {...(string | Uint8Array)} parts
 * @returns {string}
 */
export function sha256Hex(...parts) {
  const hash = createHash('sha256');
  for (const part of parts) {
    hash.update(typeof part === 'string' ? Buffer.from(part, 'utf8') : part);
  }
  return hash.digest('hex');
}
