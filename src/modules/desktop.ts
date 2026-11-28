/**
 * Maltego MCP – Desktop, CLI, Machines & AutomationServer IPC Module
 *
 * Provides Maltego v4.13.0 environment inspection, server/machine/seed/set listing,
 * `.machine` DSL parsing and creation, TCP AutomationServer GraphML push, and
 * shell-free Maltego CLI launching.
 */

import { spawn } from "node:child_process";
import { constants as fsConstants, realpathSync } from "node:fs";
import fs from "node:fs/promises";
import net from "node:net";
import path from "node:path";

import type { MaltegoServerContext, McpTool } from "../types.js";
import {
  assertNonEmptyString,
  assertNonNegativeInt,
  assertPositiveInt,
  assertSafeId,
  assertSafePath,
  assertValidPort,
} from "../utils/validation.js";
import {
  type XmlElement,
  findChildElement,
  findChildElements,
  getElementText,
  parseXml,
} from "../utils/xml.js";

// ── Security & Redaction Helpers ──────────────────────────────────────────────

const SENSITIVE_PATH_RE =
  /(?:maltegoid|activation|keypair|certificate|keystore|license|\.p12$|\.pfx$|\.pem$|\.key$|\.lic$)/i;

const SENSITIVE_FIELD_RE =
  /(?:api[_-]?key|secret|token|password|passwd|credential|license|activation|keypair|private[_-]?key|auth[_-]?(?:token|key|secret|header|value)|bearer|cookie|session)/i;

const LOG_SECRET_SCRUB_PATTERNS: ReadonlyArray<readonly [RegExp, string]> = [
  [/([?&](?:key|apikey|api_key|token|password|secret)=)[^&\s"']+/gi, "$1[REDACTED]"],
  [/((?:Authorization|Maltego-API-Key|X-API-Key)\s*:\s*(?:Bearer\s+)?)[^\r\n]+/gi, "$1[REDACTED]"],
  [/(\b(?:apiKey|api_key|password|secret|token)\s*[=:]\s*["']?)[^\s"',;]+/gi, "$1[REDACTED]"],
];

const LOCALHOST_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "::ffff:127.0.0.1"]);

function isSensitiveEntryName(name: string): boolean {
  return SENSITIVE_PATH_RE.test(name);
}

function redactUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.username || parsed.password) {
      parsed.username = parsed.username ? "REDACTED" : "";
      parsed.password = parsed.password ? "REDACTED" : "";
    }
    for (const [k] of parsed.searchParams) {
      if (SENSITIVE_FIELD_RE.test(k) || k.toLowerCase() === "key") {
        parsed.searchParams.set(k, "REDACTED");
      }
    }
    return parsed.toString().replace(/REDACTED/g, "[REDACTED]");
  } catch {
    return rawUrl.replace(/([?&](?:key|apikey|token|secret|password)=)[^&\s]+/gi, "$1[REDACTED]");
  }
}

function redactLogLine(line: string): string {
  let cleaned = line;
  for (const [re, replacement] of LOG_SECRET_SCRUB_PATTERNS) {
    cleaned = cleaned.replace(re, replacement);
  }
  return cleaned;
}

/**
 * Determine whether a buffer is likely plain UTF-8 text (as opposed to Maltego's
 * encrypted/binary cached userdir config files).
 */
function isLikelyPlainText(buf: Buffer): boolean {
  if (buf.length === 0) return true;
  const sampleLen = Math.min(buf.length, 4096);
  let controlCount = 0;
  for (let i = 0; i < sampleLen; i++) {
    const byte = buf[i]!;
    if (byte === 0) return false;
    if (byte < 0x20 && byte !== 0x09 && byte !== 0x0a && byte !== 0x0d) {
      controlCount += 1;
    } else if (byte === 0x7f) {
      controlCount += 1;
    }
  }
  if (controlCount / sampleLen > 0.05) return false;
  const decoded = buf.toString("utf8");
  return !decoded.includes("\uFFFD");
}

function optionalBoolean(
  value: unknown,
  fieldName: string,
  defaultValue: boolean
): boolean {
  if (value === undefined || value === null) return defaultValue;
  if (typeof value !== "boolean") {
    throw new Error(`Invalid ${fieldName}: expected a boolean.`);
  }
  return value;
}

async function assertExistingRegularFile(
  resolvedPath: string,
  fieldName: string
): Promise<void> {
  let st: Awaited<ReturnType<typeof fs.stat>>;
  try {
    st = await fs.stat(resolvedPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT" || code === "ENOTDIR") {
      throw new Error(`Invalid ${fieldName} ("${resolvedPath}"): file does not exist.`);
    }
    throw err;
  }
  if (!st.isFile()) {
    throw new Error(`Invalid ${fieldName} ("${resolvedPath}"): path is not a regular file.`);
  }
}

async function pathExists(targetPath: string): Promise<boolean> {
  try {
    await fs.access(targetPath, fsConstants.F_OK);
    return true;
  } catch {
    return false;
  }
}

async function isExecutable(targetPath: string): Promise<boolean> {
  try {
    await fs.access(targetPath, fsConstants.X_OK);
    return true;
  } catch {
    return false;
  }
}

async function listSafeEntries(
  dirPath: string
): Promise<Array<{ name: string; isDirectory: boolean }>> {
  try {
    const dirents = await fs.readdir(dirPath, { withFileTypes: true });
    const out: Array<{ name: string; isDirectory: boolean }> = [];
    for (const d of dirents) {
      if (d.name === ".nbattrs" || d.name === "." || d.name === "..") continue;
      if (isSensitiveEntryName(d.name)) continue;
      out.push({ name: d.name, isDirectory: d.isDirectory() });
    }
    out.sort((a, b) => a.name.localeCompare(b.name));
    return out;
  } catch {
    return [];
  }
}

async function readTailLines(
  filePath: string,
  lineCount: number
): Promise<{ exists: boolean; lines: string[]; totalTailBytes: number }> {
  if (lineCount <= 0) {
    return { exists: await pathExists(filePath), lines: [], totalTailBytes: 0 };
  }
  let handle: fs.FileHandle | undefined;
  try {
    handle = await fs.open(filePath, "r");
    const stat = await handle.stat();
    const maxReadBytes = 64 * 1024;
    const readSize = Math.min(stat.size, maxReadBytes);
    const offset = Math.max(0, stat.size - readSize);
    const buf = Buffer.alloc(readSize);
    if (readSize > 0) {
      await handle.read(buf, 0, readSize, offset);
    }
    const text = buf.toString("utf8");
    const allLines = text.split(/\r?\n/);
    // Drop trailing empty line caused by trailing newline
    if (allLines.length > 0 && allLines[allLines.length - 1] === "") {
      allLines.pop();
    }
    // If we started mid-file, drop potentially partial first line
    if (offset > 0 && allLines.length > 1) {
      allLines.shift();
    }
    const tail = allLines.slice(-lineCount).map(redactLogLine);
    return { exists: true, lines: tail, totalTailBytes: readSize };
  } catch {
    return { exists: false, lines: [], totalTailBytes: 0 };
  } finally {
    if (handle) {
      await handle.close().catch(() => undefined);
    }
  }
}

// ── Bounded Child Process Runner (shell: false) ───────────────────────────────

interface BoundedExecResult {
  exitCode: number | null;
  signal: NodeJS.Signals | null;
  timedOut: boolean;
  stdout: string;
  stderr: string;
  durationMs: number;
}

const MAX_CAPTURE_BYTES = 256 * 1024;

function execBounded(
  bin: string,
  argv: string[],
  timeoutMs: number
): Promise<BoundedExecResult> {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const child = spawn(bin, argv, {
      shell: false,
      stdio: ["ignore", "pipe", "pipe"],
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let timedOut = false;
    let settled = false;
    let exited = false;
    let killTimer: NodeJS.Timeout | undefined;

    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGTERM");
      killTimer = setTimeout(() => {
        if (!exited) {
          child.kill("SIGKILL");
        }
      }, 1000);
      killTimer.unref();
    }, timeoutMs);

    child.stdout?.on("data", (chunk: Buffer) => {
      if (stdoutBytes < MAX_CAPTURE_BYTES) {
        const remaining = MAX_CAPTURE_BYTES - stdoutBytes;
        stdoutChunks.push(chunk.subarray(0, remaining));
        stdoutBytes += Math.min(chunk.length, remaining);
      }
    });

    child.stderr?.on("data", (chunk: Buffer) => {
      if (stderrBytes < MAX_CAPTURE_BYTES) {
        const remaining = MAX_CAPTURE_BYTES - stderrBytes;
        stderrChunks.push(chunk.subarray(0, remaining));
        stderrBytes += Math.min(chunk.length, remaining);
      }
    });

    child.on("exit", () => {
      exited = true;
      if (killTimer) clearTimeout(killTimer);
    });

    child.on("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (killTimer) clearTimeout(killTimer);
      reject(err);
    });

    child.on("close", (exitCode, signal) => {
      exited = true;
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (killTimer) clearTimeout(killTimer);
      resolve({
        exitCode,
        signal,
        timedOut,
        stdout: Buffer.concat(stdoutChunks).toString("utf8"),
        stderr: Buffer.concat(stderrChunks).toString("utf8"),
        durationMs: Date.now() - start,
      });
    });
  });
}

function mapNodeArchToDebArch(arch: string): string {
  switch (arch) {
    case "x64":
      return "amd64";
    case "arm64":
      return "arm64";
    case "arm":
      return "armhf";
    case "ia32":
      return "i386";
    default:
      return arch;
  }
}

async function discoverInstallDetails(maltegoBin: string): Promise<{
  realBinPath: string | null;
  wrapperDetected: boolean;
  targetExecPath: string | null;
  installDir: string | null;
  jdkHome: string | null;
  clusters: string[];
  maltegoConfSummary: { defaultUserdir?: string; defaultOptionsPresent: boolean } | null;
}> {
  let realBinPath: string | null = null;
  try {
    realBinPath = await fs.realpath(maltegoBin);
  } catch {
    return {
      realBinPath: null,
      wrapperDetected: false,
      targetExecPath: null,
      installDir: null,
      jdkHome: null,
      clusters: [],
      maltegoConfSummary: null,
    };
  }

  let wrapperDetected = false;
  let targetExecPath: string | null = null;
  let installDir: string | null = path.dirname(realBinPath);
  let jdkHome: string | null = null;

  try {
    const stat = await fs.stat(realBinPath);
    if (stat.isFile() && stat.size <= 16_384) {
      const buf = await fs.readFile(realBinPath);
      if (isLikelyPlainText(buf)) {
        const text = buf.toString("utf8");
        if (text.startsWith("#!")) {
          wrapperDetected = true;
          const cdMatch = text.match(/^\s*cd\s+([^\s;|&]+)/m);
          const execMatch = text.match(/^\s*exec\s+([^\s;|&]+)/m);
          if (cdMatch?.[1] && execMatch?.[1]) {
            const baseDir = cdMatch[1].replace(/["']/g, "");
            const relExec = execMatch[1].replace(/["']/g, "");
            targetExecPath = path.resolve(baseDir, relExec);
            installDir = path.resolve(baseDir, "..");
          }
          const jdkMatch = text.match(/--jdkhome\s+([^\s"']+)/);
          if (jdkMatch?.[1]) {
            const candidate = jdkMatch[1].replace(
              /\$ARCH|\$\{ARCH\}/g,
              mapNodeArchToDebArch(process.arch)
            );
            if (await pathExists(candidate)) {
              jdkHome = candidate;
            }
          }
        }
      }
    }
  } catch {
    // Non-fatal; keep basic realBinPath
  }

  // Fallback check if installDir contains etc/maltego.conf
  if (installDir && !(await pathExists(path.join(installDir, "etc", "maltego.conf")))) {
    const parentCandidate = path.dirname(path.dirname(realBinPath));
    if (await pathExists(path.join(parentCandidate, "etc", "maltego.conf"))) {
      installDir = parentCandidate;
    }
  }

  const clusters: string[] = [];
  let maltegoConfSummary: { defaultUserdir?: string; defaultOptionsPresent: boolean } | null =
    null;

  if (installDir) {
    try {
      const clustersRaw = await fs.readFile(
        path.join(installDir, "etc", "maltego.clusters"),
        "utf8"
      );
      for (const line of clustersRaw.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (trimmed && !trimmed.startsWith("#")) {
          clusters.push(trimmed);
        }
      }
    } catch {
      // Optional
    }

    try {
      const confRaw = await fs.readFile(
        path.join(installDir, "etc", "maltego.conf"),
        "utf8"
      );
      const userdirMatch = confRaw.match(/^\s*default_userdir="([^"]+)"/m);
      const hasDefaultOpts = /^\s*default_options=/m.test(confRaw);
      const jdkConfMatch = confRaw.match(/^\s*jdkhome="([^"]+)"/m);
      if (!jdkHome && jdkConfMatch?.[1] && (await pathExists(jdkConfMatch[1]))) {
        jdkHome = jdkConfMatch[1];
      }
      maltegoConfSummary = {
        ...(userdirMatch?.[1] ? { defaultUserdir: userdirMatch[1] } : {}),
        defaultOptionsPresent: hasDefaultOpts,
      };
    } catch {
      // Optional
    }
  }

  return {
    realBinPath,
    wrapperDetected,
    targetExecPath,
    installDir,
    jdkHome,
    clusters,
    maltegoConfSummary,
  };
}

// ── .tas / .seed / .hub Redacted XML Parsers ──────────────────────────────────

export interface ParsedTasServer {
  file: string;
  name: string;
  format: "xml" | "encrypted_or_binary" | "unparsed";
  sizeBytes: number;
  description?: string;
  url?: string;
  protocolVersion?: string;
  authType?: string;
  transformsCount?: number;
  transforms?: string[];
  credentialsRedacted: boolean;
}

function redactXmlAttributes(attrs: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(attrs)) {
    if (SENSITIVE_FIELD_RE.test(k) || k.toLowerCase() === "key") {
      out[k] = "[REDACTED]";
    } else if (k.toLowerCase() === "url" || k.toLowerCase() === "uri") {
      out[k] = redactUrl(v);
    } else {
      out[k] = v;
    }
  }
  return out;
}

export function parseAndRedactTasXml(
  fileName: string,
  xmlContent: string,
  sizeBytes: number
): ParsedTasServer {
  const baseName = fileName.replace(/\.tas$/i, "");
  const doc = parseXml(xmlContent, { maxInputBytes: 2 * 1024 * 1024 });
  const root = doc.root;
  const attrs = redactXmlAttributes(root.attributes);

  const authEl = findChildElement(root, "Authentication");
  const authType = authEl?.attributes["type"] ?? undefined;

  const protoEl = findChildElement(root, "Protocol");
  const protocolVersion =
    protoEl?.attributes["version"] ?? protoEl?.attributes["Version"] ?? undefined;

  const transformsEl = findChildElement(root, "Transforms");
  const transformNames: string[] = [];
  if (transformsEl) {
    for (const child of transformsEl.children) {
      if (child.kind !== "element") continue;
      const tName =
        child.attributes["name"] ??
        child.attributes["Name"] ??
        child.attributes["id"] ??
        getElementText(child).trim();
      if (tName) transformNames.push(tName);
    }
  }

  return {
    file: fileName,
    name: attrs["name"] ?? baseName,
    format: "xml",
    sizeBytes,
    ...(attrs["description"] ? { description: attrs["description"] } : {}),
    ...(attrs["url"] ? { url: attrs["url"] } : {}),
    ...(protocolVersion ? { protocolVersion } : {}),
    ...(authType ? { authType } : {}),
    transformsCount: transformNames.length,
    ...(transformNames.length > 0 ? { transforms: transformNames.slice(0, 100) } : {}),
    credentialsRedacted: true,
  };
}

interface ParsedSeedSummary {
  file: string;
  name: string;
  kind: "seed" | "hub";
  format: "xml" | "encrypted_or_binary" | "unparsed";
  sizeBytes: number;
  url?: string;
  description?: string;
}

function inspectXmlSummaryElement(el: XmlElement): {
  name?: string;
  url?: string;
  description?: string;
} {
  const attrs = redactXmlAttributes(el.attributes);
  const nameEl = findChildElement(el, "Name") ?? findChildElement(el, "DisplayName");
  const urlEl = findChildElement(el, "Url") ?? findChildElement(el, "URL");
  const descEl = findChildElement(el, "Description");
  const name =
    attrs["name"] ??
    attrs["displayName"] ??
    (nameEl ? getElementText(nameEl).trim() : undefined);
  const url = attrs["url"] ?? (urlEl ? redactUrl(getElementText(urlEl).trim()) : undefined);
  const description =
    attrs["description"] ?? (descEl ? getElementText(descEl).trim() : undefined);
  return {
    ...(name ? { name } : {}),
    ...(url ? { url } : {}),
    ...(description ? { description } : {}),
  };
}

// ── .machine DSL Parser & Formatter ───────────────────────────────────────────

export interface ParsedMachineBlock {
  kind: string;
  label?: string;
  transforms: string[];
}

export interface ParsedMachineResult {
  valid: boolean;
  errors: string[];
  warnings: string[];
  id?: string;
  displayName?: string;
  author?: string;
  description?: string;
  transforms: string[];
  uniqueTransforms: string[];
  blocks: ParsedMachineBlock[];
  actions: string[];
  lineCount: number;
}

interface LexToken {
  type: "ident" | "string" | "number" | "punct";
  value: string;
  line: number;
}

function tokenizeMachineDsl(source: string): {
  tokens: LexToken[];
  lexErrors: string[];
} {
  const tokens: LexToken[] = [];
  const lexErrors: string[] = [];
  let i = 0;
  let line = 1;
  const len = source.length;

  while (i < len) {
    const ch = source[i]!;
    if (ch === "\n") {
      line += 1;
      i += 1;
      continue;
    }
    if (ch === " " || ch === "\t" || ch === "\r") {
      i += 1;
      continue;
    }
    // Line comment
    if (ch === "/" && source[i + 1] === "/") {
      i += 2;
      while (i < len && source[i] !== "\n") i += 1;
      continue;
    }
    // Block comment
    if (ch === "/" && source[i + 1] === "*") {
      const startLine = line;
      i += 2;
      let closed = false;
      while (i < len) {
        if (source[i] === "\n") line += 1;
        if (source[i] === "*" && source[i + 1] === "/") {
          i += 2;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) {
        lexErrors.push(`Unterminated block comment starting at line ${startLine}`);
      }
      continue;
    }
    // Quoted strings ("..." or '...')
    if (ch === '"' || ch === "'") {
      const quote = ch;
      const startLine = line;
      i += 1;
      let val = "";
      let closed = false;
      while (i < len) {
        const c = source[i]!;
        if (c === "\n") {
          line += 1;
        }
        if (c === "\\") {
          const next = source[i + 1];
          if (next === undefined) break;
          if (next === "n") val += "\n";
          else if (next === "t") val += "\t";
          else if (next === "r") val += "\r";
          else val += next;
          i += 2;
          continue;
        }
        if (c === quote) {
          i += 1;
          closed = true;
          break;
        }
        val += c;
        i += 1;
      }
      if (!closed) {
        lexErrors.push(`Unterminated string literal starting at line ${startLine}`);
      }
      tokens.push({ type: "string", value: val, line: startLine });
      continue;
    }
    // Identifiers
    if (/[A-Za-z_]/.test(ch)) {
      const start = i;
      while (i < len && /[A-Za-z0-9_.-]/.test(source[i]!)) {
        i += 1;
      }
      tokens.push({ type: "ident", value: source.slice(start, i), line });
      continue;
    }
    // Numbers
    if (/[0-9]/.test(ch)) {
      const start = i;
      while (i < len && /[0-9.]/.test(source[i]!)) {
        i += 1;
      }
      tokens.push({ type: "number", value: source.slice(start, i), line });
      continue;
    }
    // Punctuation
    if ("(){}[]:,;".includes(ch)) {
      tokens.push({ type: "punct", value: ch, line });
      i += 1;
      continue;
    }
    i += 1;
  }

  return { tokens, lexErrors };
}

function checkBalancedDelimiters(tokens: LexToken[]): string[] {
  const errors: string[] = [];
  const stack: Array<{ open: string; line: number }> = [];
  const pairs: Record<string, string> = { "(": ")", "{": "}", "[": "]" };
  const closeToOpen: Record<string, string> = { ")": "(", "}": "{", "]": "[" };

  for (const tok of tokens) {
    if (tok.type !== "punct") continue;
    if (tok.value === "(" || tok.value === "{" || tok.value === "[") {
      stack.push({ open: tok.value, line: tok.line });
    } else if (tok.value === ")" || tok.value === "}" || tok.value === "]") {
      const expectedOpen = closeToOpen[tok.value];
      const top = stack.pop();
      if (!top) {
        errors.push(`Unexpected closing '${tok.value}' at line ${tok.line}`);
      } else if (top.open !== expectedOpen) {
        errors.push(
          `Mismatched delimiter '${tok.value}' at line ${tok.line}; expected '${pairs[top.open]}' for '${top.open}' from line ${top.line}`
        );
      }
    }
  }
  for (const unclosed of stack) {
    errors.push(
      `Unclosed '${unclosed.open}' opened at line ${unclosed.line}`
    );
  }
  return errors;
}

const KNOWN_MACHINE_KEYWORDS = new Set([
  "machine",
  "start",
  "paths",
  "path",
  "on",
  "onTimer",
  "function",
  "macro",
  "run",
  "type",
  "status",
  "log",
  "displayName",
  "author",
  "description",
  "delete",
  "select",
  "invertSelection",
  "copy",
  "paste",
  "timer",
]);

/** Parse and validate a Maltego `.machine` DSL script. */
export function parseMachineScript(source: string): ParsedMachineResult {
  const errors: string[] = [];
  const warnings: string[] = [];

  if (!source.trim()) {
    return {
      valid: false,
      errors: ["Machine script is empty"],
      warnings: [],
      transforms: [],
      uniqueTransforms: [],
      blocks: [],
      actions: [],
      lineCount: 0,
    };
  }

  const { tokens, lexErrors } = tokenizeMachineDsl(source);
  errors.push(...lexErrors);
  errors.push(...checkBalancedDelimiters(tokens));

  let id: string | undefined;
  let displayName: string | undefined;
  let author: string | undefined;
  let description: string | undefined;

  const transforms: string[] = [];
  const actionsSet = new Set<string>();
  const blocks: ParsedMachineBlock[] = [];
  const blockStack: Array<{ block: ParsedMachineBlock; braceDepth: number }> = [];
  let braceDepth = 0;

  let machineHeaderFound = false;

  for (let idx = 0; idx < tokens.length; idx++) {
    const tok = tokens[idx]!;
    if (tok.type === "punct") {
      if (tok.value === "{") {
        braceDepth += 1;
      } else if (tok.value === "}") {
        braceDepth -= 1;
        while (
          blockStack.length > 0 &&
          blockStack[blockStack.length - 1]!.braceDepth > braceDepth
        ) {
          blockStack.pop();
        }
      }
      continue;
    }

    if (tok.type !== "ident") continue;

    // Detect `machine("id", displayName: "...", ...)`
    if (tok.value === "machine" && tokens[idx + 1]?.value === "(") {
      machineHeaderFound = true;
      let cursor = idx + 2;
      let parenDepth = 1;
      while (cursor < tokens.length && parenDepth > 0) {
        const cur = tokens[cursor]!;
        if (cur.type === "punct" && cur.value === "(") parenDepth += 1;
        else if (cur.type === "punct" && cur.value === ")") parenDepth -= 1;
        else if (parenDepth === 1 && cur.type === "string" && id === undefined) {
          // First positional string is machine ID (unless preceded by `:`)
          const prev = tokens[cursor - 1];
          if (prev?.value !== ":") {
            id = cur.value;
          }
        } else if (
          parenDepth === 1 &&
          cur.type === "ident" &&
          tokens[cursor + 1]?.value === ":" &&
          tokens[cursor + 2]?.type === "string"
        ) {
          const propVal = tokens[cursor + 2]!.value;
          if (cur.value === "displayName") displayName = propVal;
          else if (cur.value === "author") author = propVal;
          else if (cur.value === "description") description = propVal;
          else if (cur.value === "id" && id === undefined) id = propVal;
          cursor += 2;
        }
        cursor += 1;
      }
      continue;
    }

    // Top-level metadata calls or key: "value" inside machine block
    if (
      (tok.value === "displayName" ||
        tok.value === "author" ||
        tok.value === "description") &&
      braceDepth <= 1
    ) {
      const next = tokens[idx + 1];
      if (next?.value === ":" && tokens[idx + 2]?.type === "string") {
        const val = tokens[idx + 2]!.value;
        if (tok.value === "displayName" && !displayName) displayName = val;
        if (tok.value === "author" && !author) author = val;
        if (tok.value === "description" && !description) description = val;
      } else if (next?.value === "(" && tokens[idx + 2]?.type === "string") {
        const val = tokens[idx + 2]!.value;
        if (tok.value === "displayName" && !displayName) displayName = val;
        if (tok.value === "author" && !author) author = val;
        if (tok.value === "description" && !description) description = val;
      } else if (next?.type === "string") {
        if (tok.value === "displayName" && !displayName) displayName = next.value;
        if (tok.value === "author" && !author) author = next.value;
        if (tok.value === "description" && !description) description = next.value;
      }
    }

    // Block headers: start { ... }, paths { ... }, path { ... }, on(...) { ... }, onTimer(...) { ... }, function(...) { ... }
    if (
      tok.value === "start" ||
      tok.value === "paths" ||
      tok.value === "path" ||
      tok.value === "on" ||
      tok.value === "onTimer" ||
      tok.value === "function" ||
      tok.value === "macro"
    ) {
      let label: string | undefined;
      let probe = idx + 1;
      if (tokens[probe]?.value === "(") {
        let pDepth = 1;
        probe += 1;
        const labelParts: string[] = [];
        while (probe < tokens.length && pDepth > 0) {
          const pTok = tokens[probe]!;
          if (pTok.value === "(") pDepth += 1;
          else if (pTok.value === ")") pDepth -= 1;
          else if (pDepth === 1 && (pTok.type === "string" || pTok.type === "number" || pTok.type === "ident")) {
            labelParts.push(pTok.value);
          }
          probe += 1;
        }
        if (labelParts.length > 0) label = labelParts.join(" ");
      }
      if (tokens[probe]?.value === "{") {
        const block: ParsedMachineBlock = {
          kind: tok.value,
          ...(label !== undefined ? { label } : {}),
          transforms: [],
        };
        blocks.push(block);
        blockStack.push({ block, braceDepth: braceDepth + 1 });
      }
    }

    // Transform invocation: run("transform.id") or run "transform.id"
    if (tok.value === "run") {
      actionsSet.add("run");
      let transformId: string | undefined;
      if (tokens[idx + 1]?.value === "(" && tokens[idx + 2]?.type === "string") {
        transformId = tokens[idx + 2]!.value;
      } else if (tokens[idx + 1]?.type === "string") {
        transformId = tokens[idx + 1]!.value;
      } else {
        errors.push(`run invocation at line ${tok.line} is missing a transform ID string`);
      }

      if (transformId !== undefined) {
        try {
          const safeId = assertSafeId(transformId, "transformId");
          transforms.push(safeId);
          for (const entry of blockStack) {
            entry.block.transforms.push(safeId);
          }
        } catch (err) {
          errors.push(
            `Invalid transform ID "${transformId}" at line ${tok.line}: ${err instanceof Error ? err.message : String(err)}`
          );
        }
      }
      continue;
    }

    if (KNOWN_MACHINE_KEYWORDS.has(tok.value) && tok.value !== "machine") {
      if (tokens[idx + 1]?.value === "(") {
        actionsSet.add(tok.value);
      }
    }
  }

  if (!machineHeaderFound) {
    errors.push('Missing machine("...") { ... } root declaration');
  } else if (!id) {
    errors.push('machine("...") declaration is missing a machine ID string');
  } else {
    try {
      assertSafeId(id, "machine id");
    } catch (err) {
      errors.push(err instanceof Error ? err.message : String(err));
    }
  }

  if (blocks.length === 0) {
    warnings.push("No execution blocks (e.g. start { ... } or paths { ... }) found");
  }
  if (transforms.length === 0) {
    warnings.push("No run(\"...\") transform invocations found");
  }

  const uniqueTransforms = [...new Set(transforms)];

  return {
    valid: errors.length === 0,
    errors,
    warnings,
    ...(id !== undefined ? { id } : {}),
    ...(displayName !== undefined ? { displayName } : {}),
    ...(author !== undefined ? { author } : {}),
    ...(description !== undefined ? { description } : {}),
    transforms,
    uniqueTransforms,
    blocks,
    actions: [...actionsSet],
    lineCount: source.split(/\r?\n/).length,
  };
}

function escapeDslString(value: string): string {
  return value
    .replace(/\\/g, "\\\\")
    .replace(/"/g, '\\"')
    .replace(/\r/g, "\\r")
    .replace(/\n/g, "\\n")
    .replace(/\t/g, "\\t");
}

function formatMachineDslSource(source: string): string {
  // Normalize line endings and clean trailing whitespace while preserving string literals and comments
  const lines = source.replace(/\r\n?/g, "\n").split("\n");
  let indent = 0;
  let inBlockComment = false;
  const formattedLines: string[] = [];

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) {
      if (formattedLines.length > 0 && formattedLines[formattedLines.length - 1] !== "") {
        formattedLines.push("");
      }
      continue;
    }

    // Count leading closing braces to dedent before emitting line (ignore if inside block comment)
    let leadingClose = 0;
    if (!inBlockComment) {
      for (const ch of trimmed) {
        if (ch === "}") leadingClose += 1;
        else break;
      }
    }
    const lineIndent = Math.max(0, indent - leadingClose);
    formattedLines.push(`${"    ".repeat(lineIndent)}${trimmed}`);

    // Update brace depth outside strings, /* ... */ block comments, and // line comments
    let inQuote: string | null = null;
    let escaped = false;
    for (let i = 0; i < trimmed.length; i++) {
      const ch = trimmed[i]!;
      if (inBlockComment) {
        if (ch === "*" && trimmed[i + 1] === "/") {
          inBlockComment = false;
          i += 1;
        }
        continue;
      }
      if (escaped) {
        escaped = false;
        continue;
      }
      if (inQuote) {
        if (ch === "\\") escaped = true;
        else if (ch === inQuote) inQuote = null;
        continue;
      }
      if (ch === "/" && trimmed[i + 1] === "/") break;
      if (ch === "/" && trimmed[i + 1] === "*") {
        inBlockComment = true;
        i += 1;
        continue;
      }
      if (ch === '"' || ch === "'") {
        inQuote = ch;
        continue;
      }
      if (ch === "{") indent += 1;
      else if (ch === "}") indent = Math.max(0, indent - 1);
    }
  }

  return formattedLines.join("\n").trimEnd() + "\n";
}

interface MachineOnHandlerInput {
  event: string;
  transforms: string[];
}

interface MachinePathInput {
  transforms: string[];
}

function buildMachineDslFromSpec(params: {
  id: string;
  displayName?: string;
  author?: string;
  description?: string;
  startTransforms: string[];
  onHandlers: MachineOnHandlerInput[];
  paths: MachinePathInput[];
}): string {
  const headerArgs: string[] = [`"${escapeDslString(params.id)}"`];
  if (params.displayName) {
    headerArgs.push(`displayName: "${escapeDslString(params.displayName)}"`);
  }
  if (params.author) {
    headerArgs.push(`author: "${escapeDslString(params.author)}"`);
  }
  if (params.description) {
    headerArgs.push(`description: "${escapeDslString(params.description)}"`);
  }

  const lines: string[] = [`machine(${headerArgs.join(", ")}) {`];

  if (params.startTransforms.length > 0) {
    lines.push("    start {");
    for (const t of params.startTransforms) {
      lines.push(`        run("${escapeDslString(t)}")`);
    }
    lines.push("    }");
  }

  for (const handler of params.onHandlers) {
    lines.push(`    on("${escapeDslString(handler.event)}") {`);
    for (const t of handler.transforms) {
      lines.push(`        run("${escapeDslString(t)}")`);
    }
    lines.push("    }");
  }

  if (params.paths.length > 0) {
    lines.push("    paths {");
    for (const p of params.paths) {
      lines.push("        path {");
      for (const t of p.transforms) {
        lines.push(`            run("${escapeDslString(t)}")`);
      }
      lines.push("        }");
    }
    lines.push("    }");
  }

  lines.push("}");
  return lines.join("\n") + "\n";
}

// ── AutomationServer TCP Push ─────────────────────────────────────────────────

function countGraphElements(graphmlDoc: XmlElement): {
  nodeCount: number;
  edgeCount: number;
} {
  let nodeCount = 0;
  let edgeCount = 0;
  const graphs = findChildElements(graphmlDoc, "graph");
  for (const graphEl of graphs) {
    nodeCount += findChildElements(graphEl, "node").length;
    edgeCount += findChildElements(graphEl, "edge").length;
  }
  return { nodeCount, edgeCount };
}

async function pushGraphmlOverTcp(opts: {
  host: string;
  port: number;
  payload: string;
  timeoutMs: number;
}): Promise<{
  bytesSent: number;
  durationMs: number;
  responseText: string;
}> {
  const payloadBytes = Buffer.byteLength(opts.payload, "utf8");
  const startedAt = Date.now();

  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: opts.host, port: opts.port });
    const responseChunks: Buffer[] = [];
    let responseBytes = 0;
    let settled = false;

    const cleanup = (timer: NodeJS.Timeout) => {
      clearTimeout(timer);
      socket.removeAllListeners();
    };

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(
        new Error(
          `AutomationServer TCP push to ${opts.host}:${opts.port} timed out after ${opts.timeoutMs} ms`
        )
      );
    }, opts.timeoutMs);

    socket.on("error", (err) => {
      if (settled) return;
      settled = true;
      cleanup(timer);
      socket.destroy();
      reject(
        new Error(
          `AutomationServer TCP error (${opts.host}:${opts.port}): ${err.message}`
        )
      );
    });

    socket.on("data", (chunk: Buffer) => {
      if (responseBytes < 65_536) {
        const remaining = 65_536 - responseBytes;
        responseChunks.push(chunk.subarray(0, remaining));
        responseBytes += Math.min(chunk.length, remaining);
      }
    });

    socket.on("connect", () => {
      // Maltego AutomationServer reads until EOF, then triggers PasteRequestHandler
      socket.end(opts.payload, "utf8");
    });

    socket.on("close", (hadError) => {
      if (settled) return;
      settled = true;
      cleanup(timer);
      if (hadError) {
        reject(
          new Error(
            `AutomationServer TCP connection to ${opts.host}:${opts.port} closed with error`
          )
        );
        return;
      }
      resolve({
        bytesSent: payloadBytes,
        durationMs: Date.now() - startedAt,
        responseText: Buffer.concat(responseChunks).toString("utf8"),
      });
    });
  });
}

// ── Path Containment Helper ───────────────────────────────────────────────────

function resolveRealPathWithAncestors(targetPath: string): string {
  const abs = path.resolve(targetPath);
  const missingSegments: string[] = [];
  let probe = abs;

  while (true) {
    try {
      const real = realpathSync(probe);
      return missingSegments.length > 0
        ? path.join(real, ...missingSegments.reverse())
        : real;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code !== "ENOENT" && code !== "ENOTDIR") {
        throw err;
      }
      const parent = path.dirname(probe);
      if (parent === probe) {
        return abs;
      }
      missingSegments.push(path.basename(probe));
      probe = parent;
    }
  }
}

function isInsideDir(candidatePath: string, baseDir: string): boolean {
  try {
    const resolvedBase = resolveRealPathWithAncestors(baseDir);
    const resolvedCandidate = resolveRealPathWithAncestors(candidatePath);
    const rel = path.relative(resolvedBase, resolvedCandidate);
    return rel !== "" && !rel.startsWith("..") && !path.isAbsolute(rel);
  } catch {
    return false;
  }
}

// ── Tool Implementations ──────────────────────────────────────────────────────

const maltegoEnvironmentInfoTool: McpTool<MaltegoServerContext> = {
  name: "maltego_environment_info",
  description:
    "Inspect Maltego v4.13.0 installation binary, JVM info, non-secret userdir summary (TransformRepositories, TransformSets, Servers, Machines, Seeds), and optional var/log/messages.log tail. Strictly excludes MaltegoID/Certificates/credentials.",
  inputSchema: {
    type: "object",
    properties: {
      log_tail_lines: {
        type: "integer",
        minimum: 0,
        maximum: 500,
        description: "Number of tail lines to read from var/log/messages.log (default: 20, 0 to skip).",
      },
      include_jvm_version: {
        type: "boolean",
        description: "Discover JVM version via java -version without launching Maltego GUI (default: true).",
      },
    },
    additionalProperties: false,
  },
  handler: async (args, context) => {
    const logTailLines = assertNonNegativeInt(
      args["log_tail_lines"],
      "log_tail_lines",
      20
    );
    if (logTailLines > 500) {
      throw new Error("Invalid log_tail_lines: maximum allowed is 500.");
    }
    const includeJvmVersion =
      args["include_jvm_version"] === undefined
        ? true
        : Boolean(args["include_jvm_version"]);

    const binPath = context.config.maltegoBin;
    const homePath = context.config.maltegoHome;

    const binExists = await pathExists(binPath);
    const binExec = binExists ? await isExecutable(binPath) : false;
    const install = binExists
      ? await discoverInstallDetails(binPath)
      : {
          realBinPath: null,
          wrapperDetected: false,
          targetExecPath: null,
          installDir: null,
          jdkHome: null,
          clusters: [],
          maltegoConfSummary: null,
        };

    let jvmInfo: {
      javaBin: string;
      versionOutput: string;
    } | null = null;
    if (includeJvmVersion) {
      const javaBin = install.jdkHome
        ? path.join(install.jdkHome, "bin", "java")
        : "java";
      try {
        const res = await execBounded(javaBin, ["-version"], 5000);
        const combined = (res.stderr || res.stdout).trim();
        if (combined) {
          jvmInfo = {
            javaBin,
            versionOutput: combined,
          };
        }
      } catch {
        jvmInfo = null;
      }
    }

    const homeExists = await pathExists(homePath);
    const maltegoConfigRoot = path.join(homePath, "config", "Maltego");

    const localTransforms = await listSafeEntries(
      path.join(maltegoConfigRoot, "TransformRepositories", "Local")
    );
    const remoteRepoEntries = await listSafeEntries(
      path.join(maltegoConfigRoot, "TransformRepositories", "Remote")
    );
    const remoteTransformFiles = remoteRepoEntries
      .filter((e) => !e.isDirectory && e.name.endsWith(".transform"))
      .map((e) => e.name);
    const remoteSettingsFiles = remoteRepoEntries
      .filter((e) => !e.isDirectory && e.name.endsWith(".transformsettings"))
      .map((e) => e.name);

    const transformSets = (
      await listSafeEntries(path.join(maltegoConfigRoot, "TransformSets"))
    ).map((e) => e.name);

    const servers = (
      await listSafeEntries(path.join(maltegoConfigRoot, "Servers"))
    )
      .filter((e) => !e.isDirectory && e.name.endsWith(".tas"))
      .map((e) => e.name);

    const machines = (
      await listSafeEntries(path.join(maltegoConfigRoot, "Machines"))
    )
      .filter((e) => !e.isDirectory && e.name.endsWith(".machine"))
      .map((e) => e.name);

    const seedsEntries = await listSafeEntries(path.join(maltegoConfigRoot, "Seeds"));
    const seedFiles = seedsEntries
      .filter((e) => !e.isDirectory && e.name.endsWith(".seed"))
      .map((e) => e.name);
    const hubFiles = seedsEntries
      .filter((e) => !e.isDirectory && e.name.endsWith(".hub"))
      .map((e) => e.name);

    const entityCategories = (
      await listSafeEntries(path.join(maltegoConfigRoot, "Entities"))
    )
      .filter((e) => e.isDirectory)
      .map((e) => e.name);

    const logTail = await readTailLines(
      path.join(homePath, "var", "log", "messages.log"),
      logTailLines
    );

    return {
      binary: {
        configuredPath: binPath,
        exists: binExists,
        executable: binExec,
        ...install,
      },
      jvm: jvmInfo,
      maltegoHome: {
        configuredPath: homePath,
        exists: homeExists,
        transformRepositories: {
          localCount: localTransforms.length,
          localNames: localTransforms.slice(0, 100).map((e) => e.name),
          remoteTransformsCount: remoteTransformFiles.length,
          remoteTransformSettingsCount: remoteSettingsFiles.length,
          remoteSampleTransforms: remoteTransformFiles.slice(0, 50),
        },
        transformSets: {
          count: transformSets.length,
          names: transformSets.slice(0, 100),
        },
        servers: {
          count: servers.length,
          files: servers.slice(0, 100),
        },
        machines: {
          count: machines.length,
          files: machines.slice(0, 100),
        },
        seeds: {
          seedCount: seedFiles.length,
          hubCount: hubFiles.length,
          seedSample: seedFiles.slice(0, 50),
          hubSample: hubFiles.slice(0, 50),
        },
        entities: {
          categoryCount: entityCategories.length,
          categories: entityCategories.slice(0, 100),
        },
        messagesLog: {
          exists: logTail.exists,
          tailLineCount: logTail.lines.length,
          lines: logTail.lines,
        },
      },
      securityExclusions: [
        "MaltegoID.activation",
        "MaltegoID.keypair",
        "Certificates/",
        "API keys, passwords, and license material",
      ],
    };
  },
};

const maltegoListServersAndMachinesTool: McpTool<MaltegoServerContext> = {
  name: "maltego_list_servers_and_machines",
  description:
    "List .tas servers (credentials redacted), .seed/.hub files, TransformSets, and .machine scripts from Maltego userdir, or read/inspect a specific .machine script safely.",
  inputSchema: {
    type: "object",
    properties: {
      kind: {
        type: "string",
        enum: ["all", "servers", "machines", "seeds", "transformsets"],
        description: "Category to list (default: all).",
      },
      machine_name: {
        type: "string",
        description:
          "Optional .machine filename (or name without .machine) under config/Maltego/Machines/ to read and parse.",
      },
      limit: {
        type: "integer",
        minimum: 1,
        maximum: 500,
        description: "Maximum entries per category (default: 100).",
      },
    },
    additionalProperties: false,
  },
  handler: async (args, context) => {
    const rawKind = args["kind"] === undefined ? "all" : assertNonEmptyString(args["kind"], "kind", 32);
    if (
      rawKind !== "all" &&
      rawKind !== "servers" &&
      rawKind !== "machines" &&
      rawKind !== "seeds" &&
      rawKind !== "transformsets"
    ) {
      throw new Error(`Invalid kind "${rawKind}": expected all, servers, machines, seeds, or transformsets.`);
    }
    const limit = assertPositiveInt(args["limit"], "limit", 100);
    if (limit > 500) {
      throw new Error("Invalid limit: maximum allowed is 500.");
    }

    const maltegoConfigRoot = path.join(context.config.maltegoHome, "config", "Maltego");
    const machinesDir = path.join(maltegoConfigRoot, "Machines");
    const serversDir = path.join(maltegoConfigRoot, "Servers");
    const seedsDir = path.join(maltegoConfigRoot, "Seeds");
    const setsDir = path.join(maltegoConfigRoot, "TransformSets");

    let machineDetail: Record<string, unknown> | undefined;
    if (args["machine_name"] !== undefined) {
      const requested = assertNonEmptyString(args["machine_name"], "machine_name", 256);
      if (isSensitiveEntryName(requested)) {
        throw new Error("Access to sensitive Maltego identity/certificate files is forbidden.");
      }
      const normalizedFile = requested.toLowerCase().endsWith(".machine")
        ? requested
        : `${requested}.machine`;
      const resolvedMachinePath = assertSafePath(normalizedFile, {
        baseDir: machinesDir,
        fieldName: "machine_name",
        allowedExtensions: [".machine"],
      });
      if (!isInsideDir(resolvedMachinePath, machinesDir)) {
        throw new Error(
          `Invalid machine_name ("${requested}"): resolved path escapes Machines directory.`
        );
      }
      const buf = await fs.readFile(resolvedMachinePath);
      if (isLikelyPlainText(buf)) {
        const source = buf.toString("utf8");
        machineDetail = {
          file: path.basename(resolvedMachinePath),
          path: resolvedMachinePath,
          format: "dsl",
          sizeBytes: buf.length,
          source,
          parsed: parseMachineScript(source),
        };
      } else {
        machineDetail = {
          file: path.basename(resolvedMachinePath),
          path: resolvedMachinePath,
          format: "encrypted_or_binary",
          sizeBytes: buf.length,
          note: "Cached Maltego userdir .machine file is binary/encrypted on disk.",
        };
      }
    }

    const result: Record<string, unknown> = {
      maltegoConfigRoot,
      ...(machineDetail ? { machineDetail } : {}),
    };

    if (rawKind === "all" || rawKind === "servers") {
      const entries = (await listSafeEntries(serversDir))
        .filter((e) => !e.isDirectory && e.name.toLowerCase().endsWith(".tas"));
      const servers: ParsedTasServer[] = [];
      for (const entry of entries.slice(0, limit)) {
        const fullPath = path.join(serversDir, entry.name);
        const buf = await fs.readFile(fullPath);
        if (!isLikelyPlainText(buf)) {
          servers.push({
            file: entry.name,
            name: entry.name.replace(/\.tas$/i, ""),
            format: "encrypted_or_binary",
            sizeBytes: buf.length,
            credentialsRedacted: true,
          });
          continue;
        }
        try {
          servers.push(parseAndRedactTasXml(entry.name, buf.toString("utf8"), buf.length));
        } catch {
          servers.push({
            file: entry.name,
            name: entry.name.replace(/\.tas$/i, ""),
            format: "unparsed",
            sizeBytes: buf.length,
            credentialsRedacted: true,
          });
        }
      }
      result["servers"] = { total: entries.length, items: servers };
    }

    if (rawKind === "all" || rawKind === "machines") {
      const entries = (await listSafeEntries(machinesDir))
        .filter((e) => !e.isDirectory && e.name.toLowerCase().endsWith(".machine"));
      const machines: Array<Record<string, unknown>> = [];
      for (const entry of entries.slice(0, limit)) {
        const fullPath = path.join(machinesDir, entry.name);
        const buf = await fs.readFile(fullPath);
        if (!isLikelyPlainText(buf)) {
          machines.push({
            file: entry.name,
            name: entry.name.replace(/\.machine$/i, ""),
            format: "encrypted_or_binary",
            sizeBytes: buf.length,
          });
          continue;
        }
        const parsed = parseMachineScript(buf.toString("utf8"));
        machines.push({
          file: entry.name,
          name: parsed.id ?? entry.name.replace(/\.machine$/i, ""),
          format: "dsl",
          sizeBytes: buf.length,
          valid: parsed.valid,
          ...(parsed.displayName ? { displayName: parsed.displayName } : {}),
          transforms: parsed.uniqueTransforms,
        });
      }
      result["machines"] = { total: entries.length, items: machines };
    }

    if (rawKind === "all" || rawKind === "seeds") {
      const entries = (await listSafeEntries(seedsDir)).filter(
        (e) =>
          !e.isDirectory &&
          (e.name.toLowerCase().endsWith(".seed") || e.name.toLowerCase().endsWith(".hub"))
      );
      const seeds: ParsedSeedSummary[] = [];
      for (const entry of entries.slice(0, limit)) {
        const fullPath = path.join(seedsDir, entry.name);
        const extKind: "seed" | "hub" = entry.name.toLowerCase().endsWith(".hub")
          ? "hub"
          : "seed";
        const baseName = entry.name.replace(/\.(?:seed|hub)$/i, "");
        const buf = await fs.readFile(fullPath);
        if (!isLikelyPlainText(buf)) {
          seeds.push({
            file: entry.name,
            name: baseName,
            kind: extKind,
            format: "encrypted_or_binary",
            sizeBytes: buf.length,
          });
          continue;
        }
        try {
          const doc = parseXml(buf.toString("utf8"), { maxInputBytes: 2 * 1024 * 1024 });
          const summary = inspectXmlSummaryElement(doc.root);
          seeds.push({
            file: entry.name,
            name: summary.name ?? baseName,
            kind: extKind,
            format: "xml",
            sizeBytes: buf.length,
            ...(summary.url ? { url: summary.url } : {}),
            ...(summary.description ? { description: summary.description } : {}),
          });
        } catch {
          seeds.push({
            file: entry.name,
            name: baseName,
            kind: extKind,
            format: "unparsed",
            sizeBytes: buf.length,
          });
        }
      }
      result["seeds"] = { total: entries.length, items: seeds };
    }

    if (rawKind === "all" || rawKind === "transformsets") {
      const entries = await listSafeEntries(setsDir);
      const sets: Array<Record<string, unknown>> = [];
      for (const entry of entries.slice(0, limit)) {
        const fullPath = path.join(setsDir, entry.name);
        if (entry.isDirectory) {
          const members = (await listSafeEntries(fullPath))
            .filter((m) => !m.isDirectory)
            .map((m) => m.name);
          sets.push({
            name: entry.name,
            kind: "directory",
            transformsCount: members.length,
            transforms: members.slice(0, 50),
          });
        } else if (entry.name.toLowerCase().endsWith(".transformset")) {
          const buf = await fs.readFile(fullPath);
          sets.push({
            name: entry.name.replace(/\.transformset$/i, ""),
            file: entry.name,
            kind: "file",
            format: isLikelyPlainText(buf) ? "xml" : "encrypted_or_binary",
            sizeBytes: buf.length,
          });
        }
      }
      result["transformSets"] = { total: entries.length, items: sets };
    }

    return result;
  },
};

const maltegoParseMachineTool: McpTool<MaltegoServerContext> = {
  name: "maltego_parse_machine",
  description:
    "Parse and validate a Maltego .machine DSL script (from inline source or a safe .machine file path), extracting machine id, displayName, execution blocks, and transform invocations.",
  inputSchema: {
    type: "object",
    properties: {
      source: {
        type: "string",
        description: "Inline Maltego .machine DSL source text.",
      },
      file_path: {
        type: "string",
        description:
          "Path to a .machine file inside workspaceDir or maltegoHome/config/Maltego/Machines/.",
      },
    },
    additionalProperties: false,
  },
  handler: async (args, context) => {
    const hasSource = args["source"] !== undefined;
    const hasPath = args["file_path"] !== undefined;
    if (hasSource === hasPath) {
      throw new Error("Provide exactly one of 'source' or 'file_path'.");
    }

    let sourceText: string;
    let resolvedPath: string | undefined;

    if (hasSource) {
      if (typeof args["source"] !== "string" || !args["source"].trim()) {
        throw new Error("Invalid source: must be a non-empty .machine DSL string.");
      }
      if (Buffer.byteLength(args["source"], "utf8") > 1024 * 1024) {
        throw new Error("Invalid source: exceeds 1 MiB limit.");
      }
      sourceText = args["source"];
    } else {
      const rawPath = assertSafePath(args["file_path"], {
        fieldName: "file_path",
        allowedExtensions: [".machine"],
      });
      const machinesDir = path.join(
        context.config.maltegoHome,
        "config",
        "Maltego",
        "Machines"
      );
      if (path.isAbsolute(rawPath)) {
        if (
          !isInsideDir(rawPath, context.config.workspaceDir) &&
          !isInsideDir(rawPath, machinesDir)
        ) {
          throw new Error(
            "Invalid file_path: absolute path must be inside workspaceDir or maltegoHome/config/Maltego/Machines."
          );
        }
        resolvedPath = rawPath;
      } else {
        resolvedPath = assertSafePath(rawPath, {
          baseDir: context.config.workspaceDir,
          fieldName: "file_path",
          allowedExtensions: [".machine"],
        });
        if (!isInsideDir(resolvedPath, context.config.workspaceDir)) {
          throw new Error(
            "Invalid file_path: resolved path escapes workspaceDir."
          );
        }
      }
      const buf = await fs.readFile(resolvedPath);
      if (!isLikelyPlainText(buf)) {
        return {
          ...(resolvedPath ? { path: resolvedPath } : {}),
          format: "encrypted_or_binary",
          valid: false,
          errors: ["Machine file is binary/encrypted and cannot be parsed as plain-text DSL."],
        };
      }
      sourceText = buf.toString("utf8");
    }

    const parsed = parseMachineScript(sourceText);
    return {
      ...(resolvedPath ? { path: resolvedPath } : {}),
      format: "dsl",
      ...parsed,
      formatted: formatMachineDslSource(sourceText),
    };
  },
};

const maltegoCreateMachineTool: McpTool<MaltegoServerContext> = {
  name: "maltego_create_machine",
  description:
    "Validate, format, and optionally write a Maltego .machine DSL script from structured fields or raw DSL source, enforcing balanced braces, valid transform IDs, and assertSafePath.",
  inputSchema: {
    type: "object",
    properties: {
      source: {
        type: "string",
        description: "Raw .machine DSL script to validate and format (alternative to structured fields).",
      },
      id: {
        type: "string",
        description: "Machine ID (required when not providing raw source), e.g. 'custom.domain.recon'.",
      },
      display_name: {
        type: "string",
        description: "Optional human-readable machine displayName.",
      },
      author: {
        type: "string",
        description: "Optional machine author.",
      },
      description: {
        type: "string",
        description: "Optional machine description.",
      },
      start_transforms: {
        type: "array",
        items: { type: "string" },
        description: "Transform IDs to invoke inside start { ... }.",
      },
      on_handlers: {
        type: "array",
        items: {
          type: "object",
          properties: {
            event: { type: "string" },
            transforms: { type: "array", items: { type: "string" } },
          },
          required: ["event", "transforms"],
        },
        description: "Optional event handlers: on(\"<event>\") { run(...) }.",
      },
      paths: {
        type: "array",
        items: {
          type: "object",
          properties: {
            transforms: { type: "array", items: { type: "string" } },
          },
          required: ["transforms"],
        },
        description: "Optional paths { path { ... } } blocks.",
      },
      write: {
        type: "boolean",
        description: "When true, write the validated .machine file to disk (default: false).",
      },
      output_path: {
        type: "string",
        description: "Relative output path (must end with .machine) under target directory.",
      },
      target: {
        type: "string",
        enum: ["workspace", "maltego_home"],
        description:
          "Target directory for write (default: workspace; 'maltego_home' writes under config/Maltego/Machines/).",
      },
      overwrite: {
        type: "boolean",
        description: "Allow overwriting an existing .machine file when write=true (default: false).",
      },
    },
    additionalProperties: false,
  },
  handler: async (args, context) => {
    const write = args["write"] === true;
    const overwrite = args["overwrite"] === true;
    const targetRaw =
      args["target"] === undefined
        ? "workspace"
        : assertNonEmptyString(args["target"], "target", 32);
    if (targetRaw !== "workspace" && targetRaw !== "maltego_home") {
      throw new Error(`Invalid target "${targetRaw}": must be 'workspace' or 'maltego_home'.`);
    }

    let rawDsl: string;
    if (args["source"] !== undefined) {
      if (typeof args["source"] !== "string" || !args["source"].trim()) {
        throw new Error("Invalid source: must be a non-empty .machine DSL string.");
      }
      rawDsl = args["source"];
    } else {
      const id = assertSafeId(args["id"], "id");
      const displayName =
        args["display_name"] !== undefined
          ? assertNonEmptyString(args["display_name"], "display_name", 256)
          : undefined;
      const author =
        args["author"] !== undefined
          ? assertNonEmptyString(args["author"], "author", 256)
          : undefined;
      const description =
        args["description"] !== undefined
          ? assertNonEmptyString(args["description"], "description", 1024)
          : undefined;

      const parseTransformList = (val: unknown, label: string): string[] => {
        if (val === undefined) return [];
        if (!Array.isArray(val)) {
          throw new Error(`Invalid ${label}: expected an array of transform ID strings.`);
        }
        return val.map((item, idx) => assertSafeId(item, `${label}[${idx}]`));
      };

      const startTransforms = parseTransformList(
        args["start_transforms"],
        "start_transforms"
      );

      const onHandlers: MachineOnHandlerInput[] = [];
      if (args["on_handlers"] !== undefined) {
        if (!Array.isArray(args["on_handlers"])) {
          throw new Error("Invalid on_handlers: expected an array.");
        }
        for (let i = 0; i < args["on_handlers"].length; i++) {
          const item = args["on_handlers"][i];
          if (!item || typeof item !== "object" || Array.isArray(item)) {
            throw new Error(`Invalid on_handlers[${i}]: expected an object.`);
          }
          const rec = item as Record<string, unknown>;
          const event = assertNonEmptyString(rec["event"], `on_handlers[${i}].event`, 128);
          const transforms = parseTransformList(
            rec["transforms"],
            `on_handlers[${i}].transforms`
          );
          if (transforms.length === 0) {
            throw new Error(`Invalid on_handlers[${i}]: transforms must not be empty.`);
          }
          onHandlers.push({ event, transforms });
        }
      }

      const paths: MachinePathInput[] = [];
      if (args["paths"] !== undefined) {
        if (!Array.isArray(args["paths"])) {
          throw new Error("Invalid paths: expected an array.");
        }
        for (let i = 0; i < args["paths"].length; i++) {
          const item = args["paths"][i];
          if (!item || typeof item !== "object" || Array.isArray(item)) {
            throw new Error(`Invalid paths[${i}]: expected an object.`);
          }
          const rec = item as Record<string, unknown>;
          const transforms = parseTransformList(
            rec["transforms"],
            `paths[${i}].transforms`
          );
          if (transforms.length === 0) {
            throw new Error(`Invalid paths[${i}]: transforms must not be empty.`);
          }
          paths.push({ transforms });
        }
      }

      if (startTransforms.length === 0 && onHandlers.length === 0 && paths.length === 0) {
        throw new Error(
          "Provide at least one transform in 'start_transforms', 'on_handlers', or 'paths'."
        );
      }

      rawDsl = buildMachineDslFromSpec({
        id,
        ...(displayName !== undefined ? { displayName } : {}),
        ...(author !== undefined ? { author } : {}),
        ...(description !== undefined ? { description } : {}),
        startTransforms,
        onHandlers,
        paths,
      });
    }

    const formatted = formatMachineDslSource(rawDsl);
    const parsed = parseMachineScript(formatted);
    if (!parsed.valid) {
      throw new Error(`Invalid .machine DSL: ${parsed.errors.join("; ")}`);
    }

    let writtenPath: string | undefined;
    if (write) {
      const baseDir =
        targetRaw === "maltego_home"
          ? path.join(context.config.maltegoHome, "config", "Maltego", "Machines")
          : context.config.workspaceDir;

      const defaultFileName = `${parsed.id ?? "machine"}.machine`;
      const requestedOut =
        args["output_path"] !== undefined ? args["output_path"] : defaultFileName;

      writtenPath = assertSafePath(requestedOut, {
        baseDir,
        fieldName: "output_path",
        allowedExtensions: [".machine"],
      });
      if (!isInsideDir(writtenPath, baseDir)) {
        throw new Error(
          "Invalid output_path: resolved path escapes target directory."
        );
      }

      if (!overwrite && (await pathExists(writtenPath))) {
        throw new Error(
          `Target machine file already exists (${writtenPath}); pass overwrite=true to replace.`
        );
      }
      await fs.mkdir(path.dirname(writtenPath), { recursive: true });
      await fs.writeFile(writtenPath, formatted, "utf8");
    }

    return {
      written: write,
      ...(writtenPath ? { path: writtenPath } : {}),
      source: formatted,
      parsed,
    };
  },
};

const maltegoAutomationPushTool: McpTool<MaltegoServerContext> = {
  name: "maltego_automation_push",
  description:
    "Push a validated UTF-8 GraphML (<graphml>...</graphml>) payload over TCP to a running Maltego Desktop AutomationServer (--automationPort), closing write side (EOF) to trigger PasteRequestHandler.",
  inputSchema: {
    type: "object",
    properties: {
      graphml: {
        type: "string",
        description: "Valid <graphml>...</graphml> XML payload to merge into the active Maltego UI graph.",
      },
      port: {
        type: "integer",
        minimum: 1,
        maximum: 65535,
        description: "TCP port started with Maltego --automationPort.",
      },
      host: {
        type: "string",
        description: "Target host (default: 127.0.0.1; restricted to loopback unless allow_remote=true).",
      },
      allow_remote: {
        type: "boolean",
        description: "Explicitly allow non-localhost TCP targets (default: false).",
      },
      timeout_ms: {
        type: "integer",
        minimum: 100,
        maximum: 120000,
        description: "TCP connect/write/close timeout in milliseconds (default: 10000).",
      },
    },
    required: ["graphml", "port"],
    additionalProperties: false,
  },
  handler: async (args, context) => {
    const port = assertValidPort(args["port"], "port");
    const host =
      args["host"] === undefined
        ? "127.0.0.1"
        : assertNonEmptyString(args["host"], "host", 255);
    const allowRemote = args["allow_remote"] === true;
    if (!allowRemote && !LOCALHOST_HOSTS.has(host.toLowerCase())) {
      throw new Error(
        `Refusing non-localhost AutomationServer host "${host}" unless allow_remote=true.`
      );
    }

    const timeoutMs = assertPositiveInt(args["timeout_ms"], "timeout_ms", 10_000);
    if (timeoutMs < 100 || timeoutMs > 120_000) {
      throw new Error("Invalid timeout_ms: must be between 100 and 120000.");
    }

    if (typeof args["graphml"] !== "string" || !args["graphml"].trim()) {
      throw new Error("Invalid graphml: must be a non-empty XML string.");
    }
    const graphml = args["graphml"];

    const doc = parseXml(graphml, {
      maxInputBytes: context.config.maxGraphBytes,
    });
    const localRootName = doc.root.name.includes(":")
      ? doc.root.name.split(":").pop()
      : doc.root.name;
    if (localRootName !== "graphml") {
      throw new Error(
        `Invalid GraphML root element <${doc.root.name}>: expected <graphml>.`
      );
    }

    const { nodeCount, edgeCount } = countGraphElements(doc.root);

    const pushResult = await pushGraphmlOverTcp({
      host,
      port,
      payload: graphml,
      timeoutMs,
    });

    return {
      pushed: true,
      host,
      port,
      bytesSent: pushResult.bytesSent,
      durationMs: pushResult.durationMs,
      nodeCount,
      edgeCount,
      ...(pushResult.responseText ? { responseText: pushResult.responseText } : {}),
    };
  },
};

const maltegoCliLaunchTool: McpTool<MaltegoServerContext> = {
  name: "maltego_cli_launch",
  description:
    "Build and optionally execute a validated shell-free argv invocation of Maltego CLI (/usr/bin/maltego) supporting --nosplash, --nogui, --open, --import, --machine, --automationPort, --userdir, --cachedir, --serverHttpAllowed, and --help. Defaults to dry_run=true.",
  inputSchema: {
    type: "object",
    properties: {
      dry_run: {
        type: "boolean",
        description: "When true (default), validate and return the exact argv without spawning Maltego.",
      },
      nosplash: {
        type: "boolean",
        description: "Pass --nosplash.",
      },
      nogui: {
        type: "boolean",
        description: "Pass --nogui.",
      },
      help: {
        type: "boolean",
        description: "Pass --help.",
      },
      open_file: {
        type: "string",
        description: "Pass --open <file> (.mtgx, .mtgl, or .graphml).",
      },
      import_file: {
        type: "string",
        description: "Pass --import <file> (.mtgx, .mtgl, .mtz, .tas, .machine, .seed, .entity, .transform).",
      },
      machine: {
        type: "string",
        description: "Pass --machine <name>.",
      },
      automation_port: {
        type: "integer",
        minimum: 1,
        maximum: 65535,
        description: "Pass --automationPort <port>.",
      },
      userdir: {
        type: "string",
        description: "Pass --userdir <dir>.",
      },
      cachedir: {
        type: "string",
        description: "Pass --cachedir <dir>.",
      },
      server_http_allowed: {
        type: "boolean",
        description: "Pass --serverHttpAllowed.",
      },
      v3_protocol_disabled: {
        type: "boolean",
        description: "Pass --v3ProtocolDisabled.",
      },
      detached: {
        type: "boolean",
        description:
          "When dry_run=false, spawn detached for long-lived GUI/AutomationServer mode (default: false).",
      },
      timeout_ms: {
        type: "integer",
        minimum: 100,
        maximum: 120000,
        description:
          "Timeout in ms for bounded non-detached execution when dry_run=false (default: 15000).",
      },
    },
    additionalProperties: false,
  },
  handler: async (args, context) => {
    const dryRun = optionalBoolean(args["dry_run"], "dry_run", true);
    const detached = optionalBoolean(args["detached"], "detached", false);
    const timeoutMs = assertPositiveInt(args["timeout_ms"], "timeout_ms", 15_000);
    if (timeoutMs < 100 || timeoutMs > 120_000) {
      throw new Error("Invalid timeout_ms: must be between 100 and 120000.");
    }

    const help = optionalBoolean(args["help"], "help", false);
    const nosplash = optionalBoolean(args["nosplash"], "nosplash", false);
    const nogui = optionalBoolean(args["nogui"], "nogui", false);
    const serverHttpAllowed = optionalBoolean(
      args["server_http_allowed"],
      "server_http_allowed",
      false
    );
    const v3ProtocolDisabled = optionalBoolean(
      args["v3_protocol_disabled"],
      "v3_protocol_disabled",
      false
    );

    const argv: string[] = [];

    if (help) argv.push("--help");
    if (nosplash) argv.push("--nosplash");
    if (nogui) argv.push("--nogui");
    if (serverHttpAllowed) argv.push("--serverHttpAllowed");
    if (v3ProtocolDisabled) argv.push("--v3ProtocolDisabled");

    if (args["userdir"] !== undefined) {
      let userdir: string;
      try {
        userdir = assertSafePath(args["userdir"], {
          baseDir: context.config.workspaceDir,
          fieldName: "userdir",
        });
      } catch (wsErr) {
        if (
          typeof args["userdir"] === "string" &&
          path.isAbsolute(args["userdir"].trim())
        ) {
          userdir = assertSafePath(args["userdir"], {
            baseDir: context.config.maltegoHome,
            fieldName: "userdir",
          });
        } else {
          throw wsErr;
        }
      }
      argv.push("--userdir", userdir);
    }
    if (args["cachedir"] !== undefined) {
      const cachedir = assertSafePath(args["cachedir"], {
        baseDir: context.config.workspaceDir,
        fieldName: "cachedir",
      });
      argv.push("--cachedir", cachedir);
    }
    if (args["open_file"] !== undefined) {
      const openFile = assertSafePath(args["open_file"], {
        baseDir: context.config.workspaceDir,
        fieldName: "open_file",
        allowedExtensions: [".mtgx", ".mtgl", ".graphml"],
      });
      await assertExistingRegularFile(openFile, "open_file");
      argv.push("--open", openFile);
    }
    if (args["import_file"] !== undefined) {
      const importFile = assertSafePath(args["import_file"], {
        baseDir: context.config.workspaceDir,
        fieldName: "import_file",
        allowedExtensions: [
          ".mtgx",
          ".mtgl",
          ".mtz",
          ".tas",
          ".machine",
          ".seed",
          ".entity",
          ".transform",
        ],
      });
      await assertExistingRegularFile(importFile, "import_file");
      argv.push("--import", importFile);
    }
    if (args["machine"] !== undefined) {
      const machineName = assertSafeId(args["machine"], "machine");
      argv.push("--machine", machineName);
    }
    if (args["automation_port"] !== undefined) {
      const port = assertValidPort(args["automation_port"], "automation_port");
      argv.push("--automationPort", String(port));
    }

    const bin = context.config.maltegoBin;

    if (dryRun) {
      return {
        dryRun: true,
        launched: false,
        bin,
        argv,
      };
    }

    if (!(await isExecutable(bin))) {
      throw new Error(`Maltego binary is missing or not executable: ${bin}`);
    }

    if (detached) {
      const child = spawn(bin, argv, {
        shell: false,
        detached: true,
        stdio: "ignore",
      });
      child.unref();
      return {
        dryRun: false,
        launched: true,
        detached: true,
        pid: child.pid ?? null,
        bin,
        argv,
      };
    }

    const execRes = await execBounded(bin, argv, timeoutMs);
    return {
      dryRun: false,
      launched: true,
      detached: false,
      bin,
      argv,
      ...execRes,
    };
  },
};

export const DESKTOP_TOOLS: McpTool[] = [
  maltegoEnvironmentInfoTool,
  maltegoListServersAndMachinesTool,
  maltegoParseMachineTool,
  maltegoCreateMachineTool,
  maltegoAutomationPushTool,
  maltegoCliLaunchTool,
];
