/**
 * Maltego MCP – Strict Input Validation & Transport Payload Bounding
 *
 * Enforces strict boundaries for integers, ports, identifiers, filesystem paths,
 * HTTP(S) URLs, DNS domains, IPv4 addresses, and MCP transport payload size (<= 4 MiB).
 */

import fs from "node:fs";
import path from "node:path";

export const DEFAULT_MAX_TRANSPORT_BYTES = 4 * 1024 * 1024;

// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const DOMAIN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/** Assert that `value` (or `defaultValue` when omitted) is an integer >= 0. */
export function assertNonNegativeInt(
  value: unknown,
  fieldName: string,
  defaultValue?: number
): number {
  if (value === undefined) {
    if (defaultValue !== undefined) return defaultValue;
    throw new Error(`Missing required integer field: ${fieldName}`);
  }
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0) {
    throw new Error(
      `Invalid ${fieldName} (${String(value)}): must be a non-negative integer >= 0.`
    );
  }
  return value;
}

/** Assert that `value` (or `defaultValue` when omitted) is an integer >= 1. */
export function assertPositiveInt(
  value: unknown,
  fieldName: string,
  defaultValue?: number
): number {
  if (value === undefined) {
    if (defaultValue !== undefined) return defaultValue;
    throw new Error(`Missing required integer field: ${fieldName}`);
  }
  if (typeof value !== "number" || !Number.isInteger(value) || value < 1) {
    throw new Error(
      `Invalid ${fieldName} (${String(value)}): must be a positive integer >= 1.`
    );
  }
  return value;
}

/** Assert that `value` is a valid TCP port integer (1-65535). */
export function assertValidPort(value: unknown, fieldName = "port"): number {
  if (
    typeof value !== "number" ||
    !Number.isInteger(value) ||
    value < 1 ||
    value > 65535
  ) {
    throw new Error(
      `Invalid ${fieldName} (${String(value)}): must be an integer between 1 and 65535.`
    );
  }
  return value;
}

/** Assert that `value` is a non-empty trimmed string without control characters. */
export function assertNonEmptyString(
  value: unknown,
  fieldName: string,
  maxLength = 4096
): string {
  if (typeof value !== "string") {
    throw new Error(`Invalid ${fieldName}: expected a string.`);
  }
  const trimmed = value.trim();
  if (!trimmed) {
    throw new Error(`Invalid ${fieldName}: must be a non-empty string.`);
  }
  if (trimmed.length > maxLength) {
    throw new Error(
      `Invalid ${fieldName}: exceeds maximum length of ${maxLength} characters.`
    );
  }
  if (CONTROL_CHAR_RE.test(trimmed)) {
    throw new Error(
      `Invalid ${fieldName}: contains disallowed control characters.`
    );
  }
  return trimmed;
}

/** Assert that `value` is a safe identifier (letters, digits, '.', '_', ':', '-'). */
export function assertSafeId(value: unknown, fieldName = "id"): string {
  if (typeof value !== "string") {
    throw new Error(`Invalid ${fieldName}: expected an identifier string.`);
  }
  const trimmed = value.trim();
  if (!SAFE_ID_RE.test(trimmed) || trimmed.includes("..")) {
    throw new Error(
      `Invalid ${fieldName} ("${trimmed}"): must match ${SAFE_ID_RE.source} without '..'.`
    );
  }
  return trimmed;
}

export interface SafePathOptions {
  /** Base directory to confine resolved paths within. */
  baseDir?: string;
  /** Field name for error messages. */
  fieldName?: string;
  /** Optional allowlist of lowercase file extensions (e.g. [".mtgx", ".xml"]). */
  allowedExtensions?: readonly string[];
}

function resolveRealPathLexical(targetPath: string, maxSymlinks = 32): string {
  let current = path.resolve(targetPath);
  const suffix: string[] = [];
  let hops = 0;

  while (true) {
    try {
      const stat = fs.lstatSync(current);
      if (stat.isSymbolicLink()) {
        hops += 1;
        if (hops > maxSymlinks) {
          throw new Error(
            `Invalid path ("${targetPath}"): too many symbolic link levels.`
          );
        }
        try {
          const real = fs.realpathSync(current);
          return suffix.length > 0 ? path.join(real, ...suffix) : real;
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
            throw err;
          }
          const linkTarget = fs.readlinkSync(current);
          current = path.resolve(path.dirname(current), linkTarget);
          continue;
        }
      }
      const real = fs.realpathSync(current);
      return suffix.length > 0 ? path.join(real, ...suffix) : real;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
        throw err;
      }
      const parent = path.dirname(current);
      if (parent === current) {
        return suffix.length > 0 ? path.join(current, ...suffix) : current;
      }
      suffix.unshift(path.basename(current));
      current = parent;
    }
  }
}

/**
 * Validate a filesystem path: rejects null bytes, control chars, traversal or
 * symlink escapes outside `baseDir` (or any `..` segment when `baseDir` is omitted),
 * and optionally checks allowed file extensions. Returns normalized/resolved path.
 */
export function assertSafePath(
  value: unknown,
  options: SafePathOptions = {}
): string {
  const fieldName = options.fieldName ?? "path";
  if (typeof value !== "string") {
    throw new Error(`Invalid ${fieldName}: expected a path string.`);
  }
  const trimmed = value.trim();
  if (!trimmed) {
    throw new Error(`Invalid ${fieldName}: path must not be empty.`);
  }
  if (trimmed.includes("\0") || CONTROL_CHAR_RE.test(trimmed)) {
    throw new Error(
      `Invalid ${fieldName}: path contains null byte or control characters.`
    );
  }

  let resolved: string;
  if (options.baseDir !== undefined) {
    const resolvedBase = path.resolve(options.baseDir);
    resolved = path.resolve(resolvedBase, trimmed);
    const lexicalRel = path.relative(resolvedBase, resolved);
    if (lexicalRel.startsWith("..") || path.isAbsolute(lexicalRel)) {
      throw new Error(
        `Invalid ${fieldName} ("${trimmed}"): path escapes base directory.`
      );
    }

    const realBase = resolveRealPathLexical(resolvedBase);
    const realTarget = resolveRealPathLexical(resolved);
    const realRel = path.relative(realBase, realTarget);
    if (realRel.startsWith("..") || path.isAbsolute(realRel)) {
      throw new Error(
        `Invalid ${fieldName} ("${trimmed}"): path escapes base directory via symbolic link.`
      );
    }
  } else {
    const segments = trimmed.split(/[\\/]+/);
    if (segments.includes("..")) {
      throw new Error(
        `Invalid ${fieldName} ("${trimmed}"): parent directory traversal ('..') is not allowed.`
      );
    }
    resolved = path.normalize(trimmed);
  }

  if (options.allowedExtensions && options.allowedExtensions.length > 0) {
    const ext = path.extname(resolved).toLowerCase();
    const allowed = options.allowedExtensions.map((e) => e.toLowerCase());
    if (!allowed.includes(ext)) {
      throw new Error(
        `Invalid ${fieldName} ("${trimmed}"): extension "${ext}" must be one of ${allowed.join(", ")}.`
      );
    }
  }

  return resolved;
}

/** Assert that `value` is a valid HTTP or HTTPS URL string and return its trimmed form. */
export function assertValidHttpUrl(value: unknown, fieldName = "url"): string {
  if (typeof value !== "string" || !value.trim()) {
    throw new Error(
      `Invalid ${fieldName}: must be a non-empty http:// or https:// URL.`
    );
  }
  const trimmed = value.trim();
  if (CONTROL_CHAR_RE.test(trimmed) || /\s/.test(trimmed)) {
    throw new Error(
      `Invalid ${fieldName} ("${trimmed}"): URL must not contain whitespace or control characters.`
    );
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid ${fieldName} ("${trimmed}"): malformed URL.`);
  }
  if (
    (parsed.protocol !== "http:" && parsed.protocol !== "https:") ||
    !parsed.hostname
  ) {
    throw new Error(
      `Invalid ${fieldName} ("${trimmed}"): URL must use http:// or https:// and include a hostname.`
    );
  }
  return trimmed;
}

/** Assert that `value` is a valid DNS domain name (returns normalized lowercase). */
export function assertValidDomain(
  value: unknown,
  fieldName = "domain"
): string {
  if (typeof value !== "string") {
    throw new Error(`Invalid ${fieldName}: expected a domain name string.`);
  }
  let candidate = value.trim().toLowerCase();
  if (candidate.endsWith(".")) {
    candidate = candidate.slice(0, -1);
  }
  if (!candidate || candidate.length > 253 || CONTROL_CHAR_RE.test(candidate)) {
    throw new Error(
      `Invalid ${fieldName} ("${value}"): must be a valid DNS domain (1-253 chars).`
    );
  }
  const labels = candidate.split(".");
  if (labels.length < 2) {
    throw new Error(
      `Invalid ${fieldName} ("${value}"): domain must contain at least two labels.`
    );
  }
  for (const label of labels) {
    if (!DOMAIN_LABEL_RE.test(label)) {
      throw new Error(
        `Invalid ${fieldName} ("${value}"): invalid DNS label "${label}".`
      );
    }
  }
  const tld = labels[labels.length - 1]!;
  if (/^[0-9]+$/.test(tld)) {
    throw new Error(
      `Invalid ${fieldName} ("${value}"): top-level domain cannot be purely numeric.`
    );
  }
  return candidate;
}

/** Assert that `value` is a valid IPv4 address string (no leading zeros). */
export function assertValidIpv4(value: unknown, fieldName = "ip"): string {
  if (typeof value !== "string") {
    throw new Error(`Invalid ${fieldName}: expected an IPv4 string.`);
  }
  const trimmed = value.trim();
  const parts = trimmed.split(".");
  if (parts.length !== 4) {
    throw new Error(`Invalid ${fieldName} ("${trimmed}"): malformed IPv4.`);
  }
  for (const part of parts) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(part)) {
      throw new Error(
        `Invalid ${fieldName} ("${trimmed}"): invalid IPv4 octet "${part}".`
      );
    }
    const num = Number(part);
    if (num < 0 || num > 255) {
      throw new Error(
        `Invalid ${fieldName} ("${trimmed}"): IPv4 octet out of range.`
      );
    }
  }
  return trimmed;
}

/** Assert that `value` is a valid email address with a valid domain part. */
export function assertValidEmail(value: unknown, fieldName = "email"): string {
  const trimmed = assertNonEmptyString(value, fieldName, 320);
  if (/\s/.test(trimmed)) {
    throw new Error(
      `Invalid ${fieldName} ("${trimmed}"): email must not contain whitespace.`
    );
  }
  const atIdx = trimmed.indexOf("@");
  if (atIdx <= 0 || atIdx !== trimmed.lastIndexOf("@")) {
    throw new Error(
      `Invalid ${fieldName} ("${trimmed}"): malformed email address.`
    );
  }
  const local = trimmed.slice(0, atIdx);
  const domain = trimmed.slice(atIdx + 1);
  if (local.length > 64 || !/^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+$/.test(local)) {
    throw new Error(
      `Invalid ${fieldName} ("${trimmed}"): invalid email local part.`
    );
  }
  const normalizedDomain = assertValidDomain(domain, `${fieldName} domain`);
  return `${local}@${normalizedDomain}`;
}

function truncateUtf8ToBytes(str: string, maxBytes: number): string {
  if (maxBytes <= 0) return "";
  let end = Math.min(str.length, maxBytes);
  let slice = str.slice(0, end);
  while (Buffer.byteLength(slice, "utf8") > maxBytes && end > 0) {
    const excessRatio = maxBytes / Buffer.byteLength(slice, "utf8");
    end = Math.max(0, Math.min(end - 1, Math.floor(end * excessRatio)));
    slice = str.slice(0, end);
  }
  // Avoid leaving an isolated high surrogate at the end of the slice
  if (end > 0) {
    const lastCode = slice.charCodeAt(end - 1);
    if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
      slice = slice.slice(0, end - 1);
    }
  }
  return slice;
}

/**
 * Safeguard MCP transport framing (stdio SDK caps lines at 10 MiB): ensure
 * serialized responses stay strictly <= `maxBytes` (default 4 MiB).
 */
export function boundToolPayloadForTransport(
  result: unknown,
  maxBytes = DEFAULT_MAX_TRANSPORT_BYTES
): { text: string; truncated: boolean; originalBytes: number } {
  const limit = assertPositiveInt(maxBytes, "maxBytes");
  const serialize = (val: unknown): string =>
    typeof val === "string" ? val : JSON.stringify(val, null, 2);

  const rawText = serialize(result);
  const originalBytes = Buffer.byteLength(rawText, "utf8");
  if (originalBytes <= limit) {
    return { text: rawText, truncated: false, originalBytes };
  }

  if (typeof result === "string") {
    const notice = `\n\n[Truncated from ${originalBytes} to <= ${limit} bytes to fit MCP transport buffer]`;
    const noticeBytes = Buffer.byteLength(notice, "utf8");
    if (noticeBytes >= limit) {
      return {
        text: truncateUtf8ToBytes(rawText, limit),
        truncated: true,
        originalBytes,
      };
    }
    const cut = truncateUtf8ToBytes(rawText, limit - noticeBytes);
    return { text: cut + notice, truncated: true, originalBytes };
  }

  const trimmed: Record<string, unknown> = Array.isArray(result)
    ? { items: result.slice(0, 50), total_items: result.length }
    : typeof result === "object" && result !== null
      ? { ...(result as Record<string, unknown>) }
      : { value: String(result) };

  const shrinkKeys = [
    "entities",
    "links",
    "items",
    "results",
    "transforms",
    "messages",
    "nodes",
    "edges",
    "files",
    "records",
    "logs",
    "xml",
    "content",
    "raw",
  ];

  let guard = 0;
  while (guard++ < 30) {
    trimmed.truncated = true;
    trimmed.original_bytes = originalBytes;
    trimmed.max_bytes = limit;
    const candidate = serialize(trimmed);
    if (Buffer.byteLength(candidate, "utf8") <= limit) {
      return { text: candidate, truncated: true, originalBytes };
    }
    let shrank = false;
    for (const key of shrinkKeys) {
      const val = trimmed[key];
      if (Array.isArray(val) && val.length > 5) {
        trimmed[key] = val.slice(0, Math.max(5, Math.floor(val.length / 2)));
        shrank = true;
      } else if (typeof val === "string" && val.length > 2048) {
        trimmed[key] =
          val.slice(0, Math.floor(val.length / 2)) + "\n...[truncated]...";
        shrank = true;
      }
    }
    if (!shrank) break;
  }

  const fallback = serialize({
    truncated: true,
    original_bytes: originalBytes,
    max_bytes: limit,
    message:
      "Response exceeded MCP transport safety limit; use pagination or filters.",
  });
  if (Buffer.byteLength(fallback, "utf8") <= limit) {
    return { text: fallback, truncated: true, originalBytes };
  }

  const compactFallback = JSON.stringify({
    truncated: true,
    original_bytes: originalBytes,
    max_bytes: limit,
  });
  return {
    text:
      Buffer.byteLength(compactFallback, "utf8") <= limit
        ? compactFallback
        : truncateUtf8ToBytes(compactFallback, limit),
    truncated: true,
    originalBytes,
  };
}
