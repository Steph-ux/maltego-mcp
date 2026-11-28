/**
 * Maltego MCP – Local Transform & TDS/TRX Remote Protocol Engine
 *
 * Implements Maltego v4.13.0 transform protocols:
 * - Local Transform CLI execution (`transform_run_local`) with `shell: false`,
 *   Maltego `\\`, `\=`, `\#` field escaping, timeout & output caps, and XML parsing.
 * - Local/installed transform, set, and server discovery (`transform_list_local`).
 * - TDS v2 XML & TRX v3 JSON discovery and execution (`transform_discover_tds`,
 *   `transform_run_tds`, `transform_build_request`, `transform_parse_response`),
 *   gated by `context.config.allowExternalTransforms`.
 * - Local Python 3 / Node.js transform + `.transform` XML template generator
 *   (`transform_create_local_template`).
 */

import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { gunzipSync } from "node:zlib";

import type {
  MaltegoDisplayInfoEntry,
  MaltegoEntity,
  MaltegoLink,
  MaltegoMatchingRule,
  MaltegoProperty,
  MaltegoServerContext,
  MaltegoTransformDefinition,
  MaltegoTransformLimits,
  MaltegoTransformRequest,
  MaltegoTransformResponse,
  MaltegoUiMessage,
  MaltegoUiMessageType,
  McpTool,
} from "../types.js";
import { mergeGraphIntoMtgx, writeMtgxFile } from "./mtgx.js";
import {
  buildXml,
  findChildElement,
  findChildElements,
  getElementText,
  parseXml,
  xmlCdata,
  xmlElement,
  type XmlChildNode,
  type XmlElement,
} from "../utils/xml.js";
import {
  assertNonEmptyString,
  assertNonNegativeInt,
  assertPositiveInt,
  assertSafeId,
  assertSafePath,
  assertValidHttpUrl,
} from "../utils/validation.js";

const DEFAULT_MAX_OUTPUT_BYTES = 4 * 1024 * 1024;
const DEFAULT_STDERR_SNIPPET_BYTES = 4096;
const MAX_XML_PARSE_BYTES = 16 * 1024 * 1024;

// ── Domain & Protocol Types ───────────────────────────────────────────────────

export interface MaltegoTransformButton {
  id: string;
  text: string;
  url?: string;
}

export interface MaltegoTransformExceptionEntry {
  code?: string;
  message: string;
}

export interface ParsedMaltegoTransformResponse extends MaltegoTransformResponse {
  kind: "response" | "exception";
  buttons?: MaltegoTransformButton[];
  exceptionCodes?: MaltegoTransformExceptionEntry[];
}

export interface MaltegoV2InputRequirement {
  name: string;
  display: string;
  type: string;
  optional: boolean;
  popup: boolean;
  defaultValue?: string;
  auth: boolean;
}

export interface MaltegoDiscoveredTransform {
  name: string;
  displayName: string;
  description?: string;
  author?: string;
  owner?: string;
  disclaimer?: string;
  locationRelevance?: string;
  version?: string;
  inputEntityType: string;
  outputEntityTypes: string[];
  maxEntityInputCount?: number;
  maxEntityOutputCount?: number;
  authenticator?: string;
  inputs?: MaltegoV2InputRequirement[];
  sets?: string[];
}

export interface MaltegoV2DiscoveryResult {
  kind: "list" | "seed";
  transforms: MaltegoDiscoveredTransform[];
  authenticators: Array<{ name?: string; displayName?: string }>;
  seedApplications: Array<{
    name: string;
    url: string;
    v3Url?: string;
    requireApiKey?: boolean;
    version?: string;
  }>;
  otherSeedServers: string[];
}

export interface DiscoveredLocalTransformRecord {
  name: string;
  displayName?: string;
  description?: string;
  inputEntityType?: string;
  outputEntityTypes?: string[];
  command?: string;
  parameters?: string;
  workingDir?: string;
  debug?: boolean;
  source: "local" | "remote" | "custom";
  format: "xml" | "json" | "maltego-binary-cache";
  path: string;
  settingsPath?: string;
  enabled?: boolean;
  favorite?: boolean;
  sets?: string[];
  properties?: Record<string, string>;
}

export interface DiscoveredTransformSetRecord {
  name: string;
  description?: string;
  custom?: boolean;
  format: "directory" | "xml";
  path: string;
  transforms: string[];
}

export interface DiscoveredServerRecord {
  name: string;
  description?: string;
  url?: string;
  v3Url?: string;
  enabled?: boolean;
  protocolVersion?: string;
  authType?: string;
  format: "xml" | "maltego-binary-cache";
  path: string;
}

// ── Small Validation & Conversion Helpers ─────────────────────────────────────

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function optionalString(value: unknown, fieldName: string): string | undefined {
  if (value === undefined || value === null) return undefined;
  return assertNonEmptyString(value, fieldName, 16_384);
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

function parseMatchingRule(value: unknown): MaltegoMatchingRule | undefined {
  if (typeof value !== "string") return undefined;
  const lowered = value.trim().toLowerCase();
  if (lowered === "strict" || lowered === "loose") {
    return lowered;
  }
  return undefined;
}

function parseUiMessageType(value: unknown): MaltegoUiMessageType {
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (
      trimmed === "FatalError" ||
      trimmed === "PartialError" ||
      trimmed === "Inform" ||
      trimmed === "Debug"
    ) {
      return trimmed;
    }
    const lowered = trimmed.toLowerCase();
    if (lowered === "fatalerror" || lowered === "error" || lowered === "fatal") {
      return "FatalError";
    }
    if (lowered === "partialerror" || lowered === "warning" || lowered === "warn") {
      return "PartialError";
    }
    if (lowered === "debug") {
      return "Debug";
    }
  }
  return "Inform";
}

function parseEntityInput(
  args: Record<string, unknown>
): MaltegoEntity {
  const rawEntity = args["entity"];
  if (isPlainObject(rawEntity)) {
    const type = assertNonEmptyString(rawEntity["type"], "entity.type", 512);
    const value =
      typeof rawEntity["value"] === "string"
        ? rawEntity["value"]
        : rawEntity["value"] === undefined || rawEntity["value"] === null
          ? ""
          : String(rawEntity["value"]);

    let weight: number | undefined;
    if (rawEntity["weight"] !== undefined && rawEntity["weight"] !== null) {
      if (typeof rawEntity["weight"] !== "number" || !Number.isFinite(rawEntity["weight"])) {
        throw new Error("Invalid entity.weight: expected a finite number.");
      }
      weight = rawEntity["weight"];
    }

    const iconUrl =
      typeof rawEntity["iconUrl"] === "string" && rawEntity["iconUrl"].trim()
        ? rawEntity["iconUrl"].trim()
        : undefined;

    const properties: MaltegoProperty[] = [];
    if (rawEntity["properties"] !== undefined) {
      if (!Array.isArray(rawEntity["properties"])) {
        throw new Error("Invalid entity.properties: expected an array.");
      }
      for (let i = 0; i < rawEntity["properties"].length; i++) {
        const entry = rawEntity["properties"][i];
        if (!isPlainObject(entry)) {
          throw new Error(`Invalid entity.properties[${i}]: expected an object.`);
        }
        const propName = assertNonEmptyString(
          entry["name"],
          `entity.properties[${i}].name`,
          512
        );
        const propValue =
          entry["value"] === undefined || entry["value"] === null
            ? ""
            : String(entry["value"]);
        const propType =
          typeof entry["type"] === "string" && entry["type"].trim()
            ? entry["type"].trim()
            : "string";
        const displayName =
          typeof entry["displayName"] === "string"
            ? entry["displayName"]
            : undefined;
        const matchingRule = parseMatchingRule(entry["matchingRule"]);
        properties.push({
          name: propName,
          type: propType,
          value: propValue,
          ...(displayName !== undefined ? { displayName } : {}),
          ...(matchingRule !== undefined ? { matchingRule } : {}),
        });
      }
    }

    const displayInformation: MaltegoDisplayInfoEntry[] = [];
    if (rawEntity["displayInformation"] !== undefined) {
      if (!Array.isArray(rawEntity["displayInformation"])) {
        throw new Error("Invalid entity.displayInformation: expected an array.");
      }
      for (let i = 0; i < rawEntity["displayInformation"].length; i++) {
        const entry = rawEntity["displayInformation"][i];
        if (!isPlainObject(entry)) {
          throw new Error(
            `Invalid entity.displayInformation[${i}]: expected an object.`
          );
        }
        displayInformation.push({
          name: assertNonEmptyString(
            entry["name"],
            `entity.displayInformation[${i}].name`,
            512
          ),
          content:
            entry["content"] === undefined || entry["content"] === null
              ? ""
              : String(entry["content"]),
        });
      }
    }

    return {
      ...(typeof rawEntity["id"] === "string" && rawEntity["id"].trim()
        ? { id: rawEntity["id"].trim() }
        : {}),
      type,
      value,
      ...(weight !== undefined ? { weight } : {}),
      ...(iconUrl !== undefined ? { iconUrl } : {}),
      properties,
      ...(displayInformation.length > 0 ? { displayInformation } : {}),
    };
  }

  const entityType = args["entity_type"];
  const entityValue = args["entity_value"];
  if (typeof entityType === "string" && entityValue !== undefined) {
    return {
      type: assertNonEmptyString(entityType, "entity_type", 512),
      value: typeof entityValue === "string" ? entityValue : String(entityValue),
      properties: [],
    };
  }

  throw new Error(
    "Missing required entity object (entity: { type, value, ... }) or entity_type + entity_value."
  );
}

function parseStringRecord(
  value: unknown,
  fieldName: string
): Record<string, string> {
  if (value === undefined || value === null) return {};
  if (!isPlainObject(value)) {
    throw new Error(`Invalid ${fieldName}: expected a key/value string object.`);
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(value)) {
    if (!k.trim()) {
      throw new Error(`Invalid ${fieldName}: property key must not be empty.`);
    }
    if (v === undefined || v === null) continue;
    out[k] = typeof v === "string" ? v : String(v);
  }
  return out;
}

function parseLimitsInput(value: unknown): MaltegoTransformLimits | undefined {
  if (value === undefined || value === null) return undefined;
  if (!isPlainObject(value)) {
    throw new Error("Invalid limits: expected an object.");
  }
  const limits: MaltegoTransformLimits = {};
  if (value["softLimit"] !== undefined || value["soft_limit"] !== undefined) {
    limits.softLimit = assertNonNegativeInt(
      value["softLimit"] ?? value["soft_limit"],
      "limits.softLimit"
    );
  }
  if (value["hardLimit"] !== undefined || value["hard_limit"] !== undefined) {
    limits.hardLimit = assertNonNegativeInt(
      value["hardLimit"] ?? value["hard_limit"],
      "limits.hardLimit"
    );
  }
  return limits;
}

function makeTraceParent(): string {
  const traceId = randomBytes(16).toString("hex");
  const spanId = randomBytes(8).toString("hex");
  return `00-${traceId}-${spanId}-01`;
}

export interface TransformMtgxMergeSummary {
  filePath: string;
  addedEntities?: number;
  skippedEntities?: number;
  addedLinks?: number;
  totalEntities?: number;
  totalLinks?: number;
  skipped?: boolean;
  reason?: string;
}

function resolveOptionalOutputMtgxPath(
  rawPath: unknown,
  context: MaltegoServerContext
): string | undefined {
  if (rawPath === undefined || rawPath === null) return undefined;
  return assertSafePath(rawPath, {
    baseDir: context.config.workspaceDir,
    fieldName: "output_mtgx",
    allowedExtensions: [".mtgx"],
  });
}

async function mergeTransformOutputIntoMtgx(options: {
  mtgxPath: string;
  inputEntity: MaltegoEntity;
  parsed: ParsedMaltegoTransformResponse;
  linkLabel: string;
  context: MaltegoServerContext;
}): Promise<TransformMtgxMergeSummary> {
  if (options.parsed.kind === "exception") {
    return {
      filePath: options.mtgxPath,
      skipped: true,
      reason: "Transform returned an exception message",
    };
  }

  try {
    await fs.access(options.mtgxPath);
  } catch (err) {
    if (
      err instanceof Error &&
      (err as NodeJS.ErrnoException).code === "ENOENT"
    ) {
      await fs.mkdir(path.dirname(options.mtgxPath), { recursive: true });
      await writeMtgxFile(options.mtgxPath, {
        metadata: { name: "Transform Results" },
        entities: [],
        links: [],
      });
    } else {
      throw err;
    }
  }

  const nonce = randomBytes(4).toString("hex");
  const sourceId = `tx-in-${nonce}`;
  const incomingSource: MaltegoEntity = {
    ...options.inputEntity,
    id: sourceId,
    properties: [...options.inputEntity.properties],
  };

  const incomingEntities: MaltegoEntity[] = [incomingSource];
  const incomingLinks: MaltegoLink[] = [];

  for (let i = 0; i < options.parsed.entities.length; i++) {
    const outEntity = options.parsed.entities[i]!;
    const outId = `tx-out-${i}-${nonce}`;
    incomingEntities.push({
      ...outEntity,
      id: outId,
      properties: [...outEntity.properties],
    });
    incomingLinks.push({
      sourceId,
      targetId: outId,
      label: options.linkLabel,
    });
  }

  const mergeResult = await mergeGraphIntoMtgx(
    options.mtgxPath,
    {
      entities: incomingEntities,
      links: incomingLinks,
    },
    {
      deduplicateEntities: true,
      maxGraphBytes: options.context.config.maxGraphBytes,
    }
  );

  return {
    filePath: mergeResult.filePath,
    addedEntities: mergeResult.addedEntities.length,
    skippedEntities: mergeResult.skippedEntities,
    addedLinks: mergeResult.addedLinks.length,
    totalEntities: mergeResult.graph.entities.length,
    totalLinks: mergeResult.graph.links.length,
  };
}

// ── External Host Guard ───────────────────────────────────────────────────────

const LOCALHOST_NAMES = new Set([
  "localhost",
  "127.0.0.1",
  "::1",
  "0:0:0:0:0:0:0:1",
]);

/** Return true if URL targets a loopback/localhost endpoint. */
export function isLocalhostUrl(urlString: string): boolean {
  const parsed = new URL(assertValidHttpUrl(urlString));
  let host = parsed.hostname.toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) {
    host = host.slice(1, -1);
  }
  if (LOCALHOST_NAMES.has(host) || host.endsWith(".localhost")) {
    return true;
  }
  return false;
}

/**
 * Validate an HTTP(S) transform endpoint and enforce `allowExternalTransforms`
 * for non-localhost targets.
 */
export function assertTransformUrlAllowed(
  urlString: string,
  allowExternalTransforms: boolean
): URL {
  const validated = assertValidHttpUrl(urlString, "url");
  const parsed = new URL(validated);
  if (!isLocalhostUrl(validated) && !allowExternalTransforms) {
    throw new Error(
      `External transform host "${parsed.hostname}" is blocked because allowExternalTransforms is false. ` +
        `Set MALTEGO_ALLOW_EXTERNAL_TRANSFORMS=true in your environment to allow remote TDS/TRX calls to external servers.`
    );
  }
  return parsed;
}

// ── Local Transform CLI Escaping & Parameter Tokenizing ───────────────────────

/**
 * Escape `\`, `=`, and `#` with backslashes to match Maltego's
 * `DefaultLocalTransformExecutor` / `LocalTransformRunner` protocol.
 */
export function escapeLocalTransformFieldPart(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/=/g, "\\=").replace(/#/g, "\\#");
}

/** Reverse Maltego local transform field escaping (`\\`, `\=`, `\#`). */
export function unescapeLocalTransformFieldPart(value: string): string {
  return value.replace(/\\([\\=#])/g, "$1");
}

/**
 * Serialize additional entity fields as `k1=v1#k2=v2` with `\\`, `\=`, `\#`
 * escaping. Returns `""` when there are no fields.
 */
export function serializeLocalTransformFields(
  fields?: Record<string, string> | ReadonlyArray<MaltegoProperty>
): string {
  if (!fields) return "";
  const pairs: string[] = [];
  if (Array.isArray(fields)) {
    for (const prop of fields) {
      if (!prop.name) continue;
      pairs.push(
        `${escapeLocalTransformFieldPart(prop.name)}=${escapeLocalTransformFieldPart(prop.value)}`
      );
    }
  } else {
    for (const [key, val] of Object.entries(fields as Record<string, string>)) {
      if (!key) continue;
      pairs.push(
        `${escapeLocalTransformFieldPart(key)}=${escapeLocalTransformFieldPart(val)}`
      );
    }
  }
  return pairs.join("#");
}

/**
 * Tokenize Maltego local transform parameters string (respecting quotes and
 * backslash escapes) into an argv array.
 */
export function parseLocalTransformParams(params?: string | string[]): string[] {
  if (params === undefined || params === null) return [];
  if (Array.isArray(params)) {
    return params.map((item, idx) => {
      if (typeof item !== "string") {
        throw new Error(`Invalid parameters[${idx}]: expected a string.`);
      }
      if (item.includes("\0")) {
        throw new Error(`Invalid parameters[${idx}]: null byte is disallowed.`);
      }
      return item;
    });
  }
  if (typeof params !== "string") {
    throw new Error("Invalid parameters: expected a string or string array.");
  }
  if (params.includes("\0")) {
    throw new Error("Invalid parameters: null byte is disallowed.");
  }

  const tokens: string[] = [];
  let current = "";
  let inToken = false;
  let quote: '"' | "'" | null = null;

  for (let i = 0; i < params.length; i++) {
    const ch = params[i]!;
    if (quote !== null) {
      if (ch === "\\" && quote === '"' && i + 1 < params.length) {
        const next = params[i + 1]!;
        if (next === '"' || next === "\\" || next === "$" || next === "`") {
          current += next;
          i += 1;
          continue;
        }
      }
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }

    if (ch === '"' || ch === "'") {
      quote = ch;
      inToken = true;
      continue;
    }

    if (ch === "\\" && i + 1 < params.length) {
      current += params[i + 1]!;
      inToken = true;
      i += 1;
      continue;
    }

    if (/\s/.test(ch)) {
      if (inToken) {
        tokens.push(current);
        current = "";
        inToken = false;
      }
      continue;
    }

    current += ch;
    inToken = true;
  }

  if (quote !== null) {
    throw new Error("Invalid parameters: unterminated quote in transform parameters.");
  }
  if (inToken) {
    tokens.push(current);
  }
  return tokens;
}

/**
 * Build the exact Maltego local transform argument vector:
 * `[...parsedParams, entityValue, serializedAdditionalFields]`
 * (omitting the additionalFields argument if empty).
 */
export function buildLocalTransformArgv(options: {
  parameters?: string | string[];
  entityValue: string;
  additionalFields?: Record<string, string> | ReadonlyArray<MaltegoProperty>;
}): string[] {
  if (options.entityValue.includes("\0")) {
    throw new Error("Invalid entity_value: null byte is disallowed.");
  }
  const argv = [...parseLocalTransformParams(options.parameters), options.entityValue];
  const serializedFields = serializeLocalTransformFields(options.additionalFields);
  if (serializedFields.length > 0) {
    argv.push(serializedFields);
  }
  return argv;
}

export interface LocalTransformExecOptions {
  command: string;
  argv: string[];
  workingDir?: string;
  timeoutMs: number;
  maxOutputBytes?: number;
}

export interface LocalTransformExecResult {
  stdout: string;
  stderr: string;
  exitCode: number;
  durationMs: number;
}

/**
 * Spawn a local transform directly with `shell: false`, enforcing timeout and
 * stdout/stderr byte caps.
 */
export function spawnLocalTransform(
  options: LocalTransformExecOptions
): Promise<LocalTransformExecResult> {
  const command = assertSafePath(options.command, { fieldName: "command" });
  const workingDir =
    options.workingDir !== undefined
      ? assertSafePath(options.workingDir, { fieldName: "working_dir" })
      : undefined;
  if (workingDir !== undefined) {
    let st: fsSync.Stats;
    try {
      st = fsSync.statSync(workingDir);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENOENT" || code === "ENOTDIR") {
        return Promise.reject(
          new Error(`Invalid working_dir ("${workingDir}"): directory does not exist.`)
        );
      }
      return Promise.reject(err);
    }
    if (!st.isDirectory()) {
      return Promise.reject(
        new Error(`Invalid working_dir ("${workingDir}"): path is not a directory.`)
      );
    }
  }
  const timeoutMs = assertPositiveInt(options.timeoutMs, "timeout_ms");
  const maxOutputBytes = assertPositiveInt(
    options.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES,
    "max_output_bytes"
  );

  return new Promise((resolve, reject) => {
    const startedAt = Date.now();
    let settled = false;
    let timedOut = false;
    let overflowed = false;
    let totalBytes = 0;

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];

    const child = spawn(command, options.argv, {
      cwd: workingDir,
      shell: false,
      stdio: ["ignore", "pipe", "pipe"],
    });

    const killChild = () => {
      if (child.killed) return;
      child.kill("SIGTERM");
      const forceTimer = setTimeout(() => {
        if (!settled) {
          child.kill("SIGKILL");
        }
      }, 250);
      forceTimer.unref();
    };

    const timer = setTimeout(() => {
      timedOut = true;
      killChild();
    }, timeoutMs);
    timer.unref();

    const finishError = (err: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    };

    const handleChunk = (target: Buffer[], chunk: Buffer) => {
      totalBytes += chunk.length;
      if (totalBytes > maxOutputBytes) {
        overflowed = true;
        killChild();
        return;
      }
      target.push(chunk);
    };

    child.stdout.on("data", (chunk: Buffer) => handleChunk(stdoutChunks, chunk));
    child.stderr.on("data", (chunk: Buffer) => handleChunk(stderrChunks, chunk));

    child.on("error", (err) => {
      const errNo = err as NodeJS.ErrnoException;
      if (workingDir && errNo.code === "ENOENT" && !fsSync.existsSync(workingDir)) {
        finishError(
          new Error(`Invalid working_dir ("${workingDir}"): directory does not exist.`)
        );
        return;
      }
      finishError(
        new Error(`Failed to spawn local transform "${command}": ${err.message}`)
      );
    });

    child.on("close", (code, signal) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);

      const durationMs = Date.now() - startedAt;
      const stdout = Buffer.concat(stdoutChunks).toString("utf8");
      const stderr = Buffer.concat(stderrChunks).toString("utf8");
      const stderrSnippet = stderr.slice(0, DEFAULT_STDERR_SNIPPET_BYTES).trim();

      if (timedOut) {
        reject(
          new Error(
            `Local transform "${command}" timed out after ${timeoutMs}ms` +
              (stderrSnippet ? ` (stderr: ${stderrSnippet})` : "")
          )
        );
        return;
      }

      if (overflowed) {
        reject(
          new Error(
            `Local transform "${command}" output exceeded maximum allowed size (${maxOutputBytes} bytes)`
          )
        );
        return;
      }

      if (code !== 0) {
        const reason =
          code !== null ? `exit code ${code}` : `signal ${signal ?? "unknown"}`;
        reject(
          new Error(
            `Local transform "${command}" failed with ${reason}` +
              (stderrSnippet ? `: ${stderrSnippet}` : "")
          )
        );
        return;
      }

      resolve({
        stdout,
        stderr,
        exitCode: 0,
        durationMs,
      });
    });
  });
}

// ── XML Builders & Parsers (Maltego v2 & Local Protocol) ──────────────────────

function entityToXmlElement(entity: MaltegoEntity): XmlElement {
  const attrs: Record<string, string> = { Type: entity.type };
  if (entity.bookmark !== undefined) {
    attrs["Bookmark"] = String(entity.bookmark);
  }

  const children: XmlChildNode[] = [
    xmlElement("Value", {}, [entity.value]),
  ];

  if (entity.iconUrl !== undefined) {
    children.push(xmlElement("IconURL", {}, [entity.iconUrl]));
  }
  if (entity.weight !== undefined) {
    children.push(xmlElement("Weight", {}, [String(entity.weight)]));
  }
  if (entity.properties.length > 0) {
    const fieldElements = entity.properties.map((prop) => {
      const fieldAttrs: Record<string, string> = { Name: prop.name };
      if (prop.displayName !== undefined) {
        fieldAttrs["DisplayName"] = prop.displayName;
      }
      if (prop.matchingRule !== undefined) {
        fieldAttrs["MatchingRule"] = prop.matchingRule;
      }
      return xmlElement("Field", fieldAttrs, [prop.value]);
    });
    children.push(xmlElement("AdditionalFields", {}, fieldElements));
  }
  if (entity.displayInformation && entity.displayInformation.length > 0) {
    const labelElements = entity.displayInformation.map((entry) =>
      xmlElement(
        "Label",
        { Name: entry.name, Type: "text/plain" },
        [entry.content]
      )
    );
    children.push(xmlElement("DisplayInformation", {}, labelElements));
  }

  return xmlElement("Entity", attrs, children);
}

/** Build a `<MaltegoMessage><MaltegoTransformRequestMessage>` XML string (TDS v2). */
export function buildMaltegoV2RequestXml(
  request: MaltegoTransformRequest,
  includeDeclaration = true
): string {
  const reqChildren: XmlChildNode[] = [
    xmlElement("Entities", {}, [entityToXmlElement(request.entity)]),
  ];

  const paramEntries = Object.entries(request.parameters ?? {});
  if (paramEntries.length > 0) {
    reqChildren.push(
      xmlElement(
        "TransformFields",
        {},
        paramEntries.map(([name, value]) =>
          xmlElement("Field", { Name: name }, [value])
        )
      )
    );
  }

  if (request.limits !== undefined) {
    const soft = request.limits.softLimit ?? 0;
    const hard = request.limits.hardLimit ?? 0;
    reqChildren.push(
      xmlElement("Limits", {
        SoftLimit: String(soft),
        HardLimit: String(hard),
      })
    );
  }

  const root = xmlElement("MaltegoMessage", {}, [
    xmlElement("MaltegoTransformRequestMessage", {}, reqChildren),
  ]);

  return buildXml(
    includeDeclaration
      ? { declaration: { version: "1.0", encoding: "UTF-8" }, root }
      : root,
    { includeDeclaration, indent: 2 }
  );
}

function parseXmlEntityElement(entityEl: XmlElement): MaltegoEntity {
  const type = entityEl.attributes["Type"] ?? "";
  if (!type) {
    throw new Error("Maltego XML <Entity> is missing required Type attribute.");
  }

  const valueEl = findChildElement(entityEl, "Value");
  const value = valueEl ? getElementText(valueEl, true) : "";

  const weightEl = findChildElement(entityEl, "Weight");
  let weight: number | undefined;
  if (weightEl) {
    const rawWeight = getElementText(weightEl, true).trim();
    if (rawWeight !== "") {
      const parsedWeight = Number(rawWeight);
      if (Number.isFinite(parsedWeight)) {
        weight = parsedWeight;
      }
    }
  }

  const iconEl = findChildElement(entityEl, "IconURL");
  const iconUrl = iconEl ? getElementText(iconEl, true).trim() || undefined : undefined;

  let bookmark: number | undefined;
  const rawBookmark = entityEl.attributes["Bookmark"];
  if (rawBookmark !== undefined && rawBookmark.trim() !== "") {
    const parsedBookmark = Number.parseInt(rawBookmark.trim(), 10);
    if (Number.isFinite(parsedBookmark)) {
      bookmark = parsedBookmark;
    }
  }

  const properties: MaltegoProperty[] = [];
  const addFieldsEl = findChildElement(entityEl, "AdditionalFields");
  if (addFieldsEl) {
    for (const fieldEl of findChildElements(addFieldsEl, "Field")) {
      const name = fieldEl.attributes["Name"] ?? "";
      if (!name) continue;
      const displayName = fieldEl.attributes["DisplayName"];
      const matchingRule = parseMatchingRule(fieldEl.attributes["MatchingRule"]);
      properties.push({
        name,
        type: "string",
        value: getElementText(fieldEl, true),
        ...(displayName !== undefined ? { displayName } : {}),
        ...(matchingRule !== undefined ? { matchingRule } : {}),
      });
    }
  }

  const displayInformation: MaltegoDisplayInfoEntry[] = [];
  const displayInfoEl = findChildElement(entityEl, "DisplayInformation");
  if (displayInfoEl) {
    for (const child of displayInfoEl.children) {
      if (
        child.kind === "element" &&
        (child.name === "Label" || child.name === "Field")
      ) {
        displayInformation.push({
          name: child.attributes["Name"] ?? "",
          content: getElementText(child, true),
        });
      }
    }
  }

  return {
    type,
    value,
    ...(weight !== undefined ? { weight } : {}),
    ...(iconUrl !== undefined ? { iconUrl } : {}),
    ...(bookmark !== undefined ? { bookmark } : {}),
    properties,
    ...(displayInformation.length > 0 ? { displayInformation } : {}),
  };
}

/**
 * Parse a Maltego XML transform response (`<MaltegoTransformResponseMessage>`)
 * or exception (`<MaltegoTransformExceptionMessage>`).
 */
export function parseMaltegoXmlResponse(
  xmlText: string
): ParsedMaltegoTransformResponse {
  const trimmed = xmlText.trim();
  if (!trimmed) {
    throw new Error("Empty Maltego XML response.");
  }

  const doc = parseXml(trimmed, { maxInputBytes: MAX_XML_PARSE_BYTES });
  const root = doc.root;

  let responseEl: XmlElement | undefined;
  let exceptionEl: XmlElement | undefined;

  if (root.name === "MaltegoMessage") {
    responseEl = findChildElement(root, "MaltegoTransformResponseMessage");
    exceptionEl = findChildElement(root, "MaltegoTransformExceptionMessage");
  } else if (root.name === "MaltegoTransformResponseMessage") {
    responseEl = root;
  } else if (root.name === "MaltegoTransformExceptionMessage") {
    exceptionEl = root;
  } else {
    throw new Error(
      `Unexpected root element <${root.name}>; expected <MaltegoMessage>.`
    );
  }

  if (exceptionEl) {
    const exceptionsEl = findChildElement(exceptionEl, "Exceptions");
    const exceptionNodes = exceptionsEl
      ? findChildElements(exceptionsEl, "Exception")
      : [];
    const exceptionCodes: MaltegoTransformExceptionEntry[] = exceptionNodes.map(
      (node) => {
        const code = node.attributes["code"];
        const message = getElementText(node, true).trim();
        return {
          ...(code !== undefined ? { code } : {}),
          message,
        };
      }
    );
    const exceptions = exceptionCodes.map((entry) =>
      entry.code !== undefined ? `[${entry.code}] ${entry.message}` : entry.message
    );
    return {
      kind: "exception",
      entities: [],
      uiMessages: [],
      exceptions,
      exceptionCodes,
    };
  }

  if (!responseEl) {
    throw new Error(
      "Maltego XML message does not contain MaltegoTransformResponseMessage or MaltegoTransformExceptionMessage."
    );
  }

  const entitiesEl = findChildElement(responseEl, "Entities");
  const entities: MaltegoEntity[] = entitiesEl
    ? findChildElements(entitiesEl, "Entity").map(parseXmlEntityElement)
    : [];

  const uiMessagesEl = findChildElement(responseEl, "UIMessages");
  const uiMessages: MaltegoUiMessage[] = uiMessagesEl
    ? findChildElements(uiMessagesEl, "UIMessage").map((msgEl) => ({
        type: parseUiMessageType(msgEl.attributes["MessageType"]),
        text: getElementText(msgEl, true).trim(),
      }))
    : [];

  const buttons: MaltegoTransformButton[] = [];
  const addInfoEl = findChildElement(responseEl, "AdditionalInfo");
  if (addInfoEl) {
    const buttonsEl = findChildElement(addInfoEl, "Buttons");
    if (buttonsEl) {
      for (const btnEl of findChildElements(buttonsEl, "Button")) {
        const id = btnEl.attributes["id"] ?? "";
        const text = btnEl.attributes["text"] ?? "";
        const url = btnEl.attributes["url"];
        buttons.push({
          id,
          text,
          ...(url !== undefined ? { url } : {}),
        });
      }
    }
  }

  return {
    kind: "response",
    entities,
    uiMessages,
    ...(buttons.length > 0 ? { buttons } : {}),
  };
}

/**
 * Parse TDS v2 discovery XML (`<MaltegoTransformListMessage>` or
 * `<MaltegoTransformDiscoveryMessage>`).
 */
export function parseMaltegoV2DiscoveryXml(
  xmlText: string
): MaltegoV2DiscoveryResult {
  const doc = parseXml(xmlText.trim(), { maxInputBytes: MAX_XML_PARSE_BYTES });
  const root = doc.root;

  const listEl =
    root.name === "MaltegoTransformListMessage"
      ? root
      : root.name === "MaltegoMessage"
        ? findChildElement(root, "MaltegoTransformListMessage")
        : undefined;

  const discoveryEl =
    root.name === "MaltegoTransformDiscoveryMessage"
      ? root
      : root.name === "MaltegoMessage"
        ? findChildElement(root, "MaltegoTransformDiscoveryMessage")
        : undefined;

  if (!listEl && !discoveryEl) {
    throw new Error(
      `Unexpected TDS v2 discovery XML root <${root.name}>; expected MaltegoTransformListMessage or MaltegoTransformDiscoveryMessage.`
    );
  }

  const transforms: MaltegoDiscoveredTransform[] = [];
  const authenticators: Array<{ name?: string; displayName?: string }> = [];
  const seedApplications: MaltegoV2DiscoveryResult["seedApplications"] = [];
  const otherSeedServers: string[] = [];

  if (listEl) {
    const transformsEl = findChildElement(listEl, "Transforms");
    if (transformsEl) {
      for (const tEl of findChildElements(transformsEl, "Transform")) {
        const name = tEl.attributes["TransformName"] ?? "";
        const displayName = tEl.attributes["UIDisplayName"] ?? name;
        const inputEl = findChildElement(tEl, "InputEntity");
        const inputEntityType = inputEl ? getElementText(inputEl, true).trim() : "";

        const outputsEl = findChildElement(tEl, "OutputEntities");
        const outputEntityTypes = outputsEl
          ? findChildElements(outputsEl, "OutputEntity")
              .map((o) => getElementText(o, true).trim())
              .filter(Boolean)
          : [];

        const uiInputsEl = findChildElement(tEl, "UIInputRequirements");
        const inputs: MaltegoV2InputRequirement[] = uiInputsEl
          ? findChildElements(uiInputsEl, "Input").map((inEl) => ({
              name: inEl.attributes["Name"] ?? "",
              display: inEl.attributes["Display"] ?? "",
              type: inEl.attributes["Type"] ?? "string",
              optional: inEl.attributes["Optional"] === "true",
              popup: inEl.attributes["Popup"] === "true",
              ...(inEl.attributes["DefaultValue"] !== undefined
                ? { defaultValue: inEl.attributes["DefaultValue"] }
                : {}),
              auth: inEl.attributes["Auth"] === "true",
            }))
          : [];

        const maxInRaw = tEl.attributes["MaxEntityInputCount"];
        const maxOutRaw = tEl.attributes["MaxEntityOutputCount"];
        const maxIn =
          maxInRaw !== undefined ? Number.parseInt(maxInRaw, 10) : undefined;
        const maxOut =
          maxOutRaw !== undefined ? Number.parseInt(maxOutRaw, 10) : undefined;

        transforms.push({
          name,
          displayName,
          ...(tEl.attributes["Description"] !== undefined
            ? { description: tEl.attributes["Description"] }
            : {}),
          ...(tEl.attributes["Author"] !== undefined
            ? { author: tEl.attributes["Author"] }
            : {}),
          ...(tEl.attributes["Owner"] !== undefined
            ? { owner: tEl.attributes["Owner"] }
            : {}),
          ...(tEl.attributes["Disclaimer"] !== undefined
            ? { disclaimer: tEl.attributes["Disclaimer"] }
            : {}),
          ...(tEl.attributes["LocationRelevance"] !== undefined
            ? { locationRelevance: tEl.attributes["LocationRelevance"] }
            : {}),
          ...(tEl.attributes["Version"] !== undefined
            ? { version: tEl.attributes["Version"] }
            : {}),
          inputEntityType,
          outputEntityTypes,
          ...(maxIn !== undefined && Number.isFinite(maxIn)
            ? { maxEntityInputCount: maxIn }
            : {}),
          ...(maxOut !== undefined && Number.isFinite(maxOut)
            ? { maxEntityOutputCount: maxOut }
            : {}),
          ...(tEl.attributes["Authenticator"] !== undefined
            ? { authenticator: tEl.attributes["Authenticator"] }
            : {}),
          ...(inputs.length > 0 ? { inputs } : {}),
        });
      }
    }

    const authsEl = findChildElement(listEl, "Authenticators");
    const oauthListEl = authsEl
      ? findChildElement(authsEl, "OAuthAuthenticators")
      : undefined;
    if (oauthListEl) {
      for (const aEl of findChildElements(oauthListEl, "OAuthAuthenticator")) {
        authenticators.push({
          ...(aEl.attributes["Name"] !== undefined
            ? { name: aEl.attributes["Name"] }
            : {}),
          ...(aEl.attributes["DisplayName"] !== undefined
            ? { displayName: aEl.attributes["DisplayName"] }
            : {}),
        });
      }
    }

    return {
      kind: "list",
      transforms,
      authenticators,
      seedApplications,
      otherSeedServers,
    };
  }

  // MaltegoTransformDiscoveryMessage
  const appsEl = findChildElement(discoveryEl!, "TransformApplications");
  if (appsEl) {
    for (const appEl of findChildElements(appsEl, "TransformApplication")) {
      seedApplications.push({
        name: appEl.attributes["name"] ?? "Unknown",
        url: appEl.attributes["URL"] ?? "",
        ...(appEl.attributes["V3URL"] !== undefined
          ? { v3Url: appEl.attributes["V3URL"] }
          : {}),
        ...(appEl.attributes["requireAPIKey"] !== undefined
          ? { requireApiKey: appEl.attributes["requireAPIKey"] === "true" }
          : {}),
        ...(appEl.attributes["version"] !== undefined
          ? { version: appEl.attributes["version"] }
          : {}),
      });
    }
  }
  const seedsEl = findChildElement(discoveryEl!, "OtherSeedServers");
  if (seedsEl) {
    for (const seedEl of findChildElements(seedsEl, "OtherSeedServer")) {
      const seedUrl = seedEl.attributes["URL"];
      if (seedUrl) otherSeedServers.push(seedUrl);
    }
  }

  return {
    kind: "seed",
    transforms,
    authenticators,
    seedApplications,
    otherSeedServers,
  };
}

// ── TRX v3 JSON Builders & Parsers ────────────────────────────────────────────

/**
 * Build a TRX v3 JSON `TransformRunRequest` body matching
 * `com.maltego.tx3.java.api.execution.TransformRunRequest`.
 */
export function buildMaltegoV3RequestJson(
  request: MaltegoTransformRequest
): Record<string, unknown> {
  const entity = request.entity;
  const entityId = entity.id ?? "e0";

  const properties: Array<Record<string, unknown>> = entity.properties.map(
    (prop) => ({
      name: prop.name,
      value: prop.value,
      type: prop.type.toUpperCase() || "STRING",
      ...(prop.displayName !== undefined
        ? { displayName: prop.displayName }
        : {}),
      ...(prop.matchingRule !== undefined
        ? { matchingRule: prop.matchingRule.toUpperCase() }
        : {}),
    })
  );

  // Preserve primary value in both a standard value property (if none set) and valueRef
  const primaryPropName = properties[0]?.["name"];
  const valueRef =
    typeof primaryPropName === "string" && primaryPropName.length > 0
      ? primaryPropName
      : "value";

  if (properties.length === 0) {
    properties.push({
      name: "value",
      value: entity.value,
      type: "STRING",
      matchingRule: "STRICT",
    });
  }

  const v3Entity: Record<string, unknown> = {
    id: entityId,
    type: entity.type,
    valueRef,
    value: entity.value,
    ...(entity.weight !== undefined ? { weight: entity.weight } : {}),
    ...(entity.iconUrl !== undefined ? { iconUrl: entity.iconUrl } : {}),
    properties,
    displayInformation: (entity.displayInformation ?? []).map((entry) => ({
      name: entry.name,
      content: entry.content,
    })),
  };

  const transformSettings = Object.entries(request.parameters ?? {}).map(
    ([name, value]) => ({ name, value })
  );

  const limit =
    request.limits?.hardLimit ?? request.limits?.softLimit ?? 100;

  return {
    input: {
      metadata: {
        entitiesTypesStat: { [entity.type]: 1 },
        entitiesTotalCount: 1,
        linksTotalCount: 0,
        rootEntitiesCount: 1,
      },
      graph: {
        entities: [v3Entity],
        links: [],
      },
    },
    limit,
    transformSettings,
    runExecutionContext: {
      runSource: "MANUAL",
    },
  };
}

function parseV3EntityObject(raw: Record<string, unknown>): MaltegoEntity {
  const type = assertNonEmptyString(raw["type"], "v3.entity.type", 512);
  const properties: MaltegoProperty[] = [];
  if (Array.isArray(raw["properties"])) {
    for (const item of raw["properties"]) {
      if (!isPlainObject(item)) continue;
      const name = typeof item["name"] === "string" ? item["name"] : "";
      if (!name) continue;
      const value =
        item["value"] === undefined || item["value"] === null
          ? ""
          : String(item["value"]);
      const propType =
        typeof item["type"] === "string" ? item["type"].toLowerCase() : "string";
      const displayName =
        typeof item["displayName"] === "string"
          ? item["displayName"]
          : undefined;
      const matchingRule = parseMatchingRule(item["matchingRule"]);
      properties.push({
        name,
        type: propType,
        value,
        ...(displayName !== undefined ? { displayName } : {}),
        ...(matchingRule !== undefined ? { matchingRule } : {}),
      });
    }
  }

  let value = "";
  if (typeof raw["value"] === "string") {
    value = raw["value"];
  } else if (typeof raw["valueRef"] === "string") {
    const matched = properties.find((p) => p.name === raw["valueRef"]);
    if (matched) {
      value = matched.value;
    }
  } else if (properties[0]) {
    value = properties[0].value;
  }

  const displayInformation: MaltegoDisplayInfoEntry[] = [];
  if (Array.isArray(raw["displayInformation"])) {
    for (const item of raw["displayInformation"]) {
      if (!isPlainObject(item)) continue;
      displayInformation.push({
        name: typeof item["name"] === "string" ? item["name"] : "",
        content:
          typeof item["content"] === "string"
            ? item["content"]
            : typeof item["value"] === "string"
              ? item["value"]
              : "",
      });
    }
  }

  const weight =
    typeof raw["weight"] === "number" && Number.isFinite(raw["weight"])
      ? raw["weight"]
      : undefined;
  const iconUrl =
    typeof raw["iconUrl"] === "string" && raw["iconUrl"].trim()
      ? raw["iconUrl"].trim()
      : undefined;
  const id =
    typeof raw["id"] === "string" && raw["id"].trim()
      ? raw["id"].trim()
      : undefined;

  return {
    ...(id !== undefined ? { id } : {}),
    type,
    value,
    ...(weight !== undefined ? { weight } : {}),
    ...(iconUrl !== undefined ? { iconUrl } : {}),
    properties,
    ...(displayInformation.length > 0 ? { displayInformation } : {}),
  };
}

/**
 * Parse a TRX v3 JSON `TransformRunResponse` (supporting both `tx3` event-stream
 * responses `{ result: { events }, status: { uiMessages, code } }` and direct
 * `{ entities, uiMessages }` responses).
 */
export function parseMaltegoV3ResponseJson(
  jsonData: unknown
): ParsedMaltegoTransformResponse {
  if (!isPlainObject(jsonData)) {
    throw new Error("Invalid TRX v3 JSON response: expected a JSON object.");
  }

  const entities: MaltegoEntity[] = [];
  const uiMessages: MaltegoUiMessage[] = [];
  const exceptions: string[] = [];
  const buttons: MaltegoTransformButton[] = [];

  const resultObj = isPlainObject(jsonData["result"])
    ? jsonData["result"]
    : undefined;
  const statusObj = isPlainObject(jsonData["status"])
    ? jsonData["status"]
    : undefined;

  // Event-stream shape: result.events[].data
  if (resultObj && Array.isArray(resultObj["events"])) {
    for (const ev of resultObj["events"]) {
      if (!isPlainObject(ev)) continue;
      const data = isPlainObject(ev["data"]) ? ev["data"] : ev;
      if (isPlainObject(data["entity"])) {
        entities.push(parseV3EntityObject(data["entity"]));
      }
      if (isPlainObject(data["statusMessage"])) {
        const sm = data["statusMessage"];
        const text =
          typeof sm["message"] === "string"
            ? sm["message"]
            : typeof sm["text"] === "string"
              ? sm["text"]
              : "";
        if (text) {
          uiMessages.push({
            type: parseUiMessageType(sm["type"] ?? sm["statusType"]),
            text,
          });
        }
      }
    }
  }

  // Direct entities array (either top-level or inside result)
  const directEntities = Array.isArray(jsonData["entities"])
    ? jsonData["entities"]
    : resultObj && Array.isArray(resultObj["entities"])
      ? resultObj["entities"]
      : [];
  for (const item of directEntities) {
    if (isPlainObject(item)) {
      entities.push(parseV3EntityObject(item));
    }
  }

  const rawUiMessages = [
    ...(Array.isArray(jsonData["uiMessages"]) ? jsonData["uiMessages"] : []),
    ...(statusObj && Array.isArray(statusObj["uiMessages"])
      ? statusObj["uiMessages"]
      : []),
  ];
  for (const msg of rawUiMessages) {
    if (!isPlainObject(msg)) continue;
    const text = typeof msg["text"] === "string" ? msg["text"] : "";
    uiMessages.push({
      type: parseUiMessageType(msg["type"]),
      text,
    });
    if (Array.isArray(msg["buttons"])) {
      for (const btn of msg["buttons"]) {
        if (!isPlainObject(btn)) continue;
        buttons.push({
          id: typeof btn["id"] === "string" ? btn["id"] : "",
          text: typeof btn["text"] === "string" ? btn["text"] : "",
          ...(typeof btn["url"] === "string" ? { url: btn["url"] } : {}),
        });
      }
    }
  }

  if (Array.isArray(jsonData["exceptions"])) {
    for (const ex of jsonData["exceptions"]) {
      if (typeof ex === "string") {
        exceptions.push(ex);
      } else if (isPlainObject(ex) && typeof ex["message"] === "string") {
        exceptions.push(ex["message"]);
      }
    }
  }

  if (
    statusObj &&
    typeof statusObj["code"] === "number" &&
    statusObj["code"] >= 400 &&
    exceptions.length === 0
  ) {
    const errTexts = uiMessages.map((m) => m.text).filter(Boolean);
    exceptions.push(
      errTexts.length > 0
        ? `TRX v3 status ${statusObj["code"]}: ${errTexts.join("; ")}`
        : `TRX v3 transform returned error status code ${statusObj["code"]}`
    );
  }

  return {
    kind: exceptions.length > 0 && entities.length === 0 ? "exception" : "response",
    entities,
    uiMessages,
    ...(buttons.length > 0 ? { buttons } : {}),
    ...(exceptions.length > 0 ? { exceptions } : {}),
  };
}

// ── HTTP Transport Helpers (Gzip + Timeout + Size Caps) ───────────────────────

async function fetchBounded(
  url: string,
  init: RequestInit,
  timeoutMs: number,
  maxBytes = MAX_XML_PARSE_BYTES
): Promise<{
  status: number;
  statusText: string;
  headers: Headers;
  bodyBuffer: Buffer;
}> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref();

  try {
    const res = await fetch(url, { ...init, signal: controller.signal });
    const rawArrayBuf = await res.arrayBuffer();
    if (rawArrayBuf.byteLength > maxBytes) {
      throw new Error(
        `Response from ${url} (${rawArrayBuf.byteLength} bytes) exceeds maximum allowed size (${maxBytes} bytes).`
      );
    }
    let bodyBuffer = Buffer.from(rawArrayBuf);

    // Handle gzip payload if server sent gzip bytes without auto-decompression
    const isGzipMagic =
      bodyBuffer.length >= 2 && bodyBuffer[0] === 0x1f && bodyBuffer[1] === 0x8b;
    if (isGzipMagic) {
      bodyBuffer = gunzipSync(bodyBuffer, { maxOutputLength: maxBytes });
    }

    return {
      status: res.status,
      statusText: res.statusText,
      headers: res.headers,
      bodyBuffer,
    };
  } catch (err) {
    if (err instanceof Error && err.name === "AbortError") {
      throw new Error(`HTTP request to ${url} timed out after ${timeoutMs}ms.`);
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

function buildV2CommandUrl(
  baseUrl: string,
  command: string,
  extraParams: Record<string, string | undefined> = {}
): string {
  const parsed = new URL(baseUrl);
  parsed.searchParams.set("Command", command);
  for (const [k, v] of Object.entries(extraParams)) {
    if (v !== undefined && v !== "") {
      parsed.searchParams.set(k, v);
    }
  }
  return parsed.toString();
}

function buildV3EndpointUrl(baseUrl: string, suffix: string): string {
  const parsed = new URL(baseUrl);
  const cleanBasePath = parsed.pathname.replace(/\/+$/, "");
  const cleanSuffix = suffix.startsWith("/") ? suffix : `/${suffix}`;
  parsed.pathname = `${cleanBasePath}${cleanSuffix}`;
  parsed.search = "";
  return parsed.toString();
}

// ── Local Config & Installed Transform Discovery ──────────────────────────────

const SECRET_FILE_RE =
  /(activation|license|licence|secret|private|keystore|credentials)/i;
const SECRET_EXTS = new Set([".key", ".pem", ".p12", ".pfx", ".jks", ".crt", ".cer"]);

function isSafeNonSecretFilename(filename: string): boolean {
  const ext = path.extname(filename).toLowerCase();
  if (SECRET_EXTS.has(ext)) return false;
  if (SECRET_FILE_RE.test(filename)) return false;
  return true;
}

function looksLikeXmlBuffer(buf: Buffer): boolean {
  let i = 0;
  // Skip UTF-8 BOM if present
  if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) {
    i = 3;
  }
  while (i < buf.length) {
    const b = buf[i]!;
    if (b === 0x20 || b === 0x09 || b === 0x0a || b === 0x0d) {
      i += 1;
      continue;
    }
    return b === 0x3c; // '<'
  }
  return false;
}

async function readDirSafe(dirPath: string): Promise<string[]> {
  try {
    return await fs.readdir(dirPath);
  } catch {
    return [];
  }
}

function parseTransformSettingsXml(
  xmlText: string
): {
  enabled?: boolean;
  favorite?: boolean;
  properties: Record<string, string>;
} {
  const root = parseXml(xmlText, { maxInputBytes: 2 * 1024 * 1024 }).root;
  if (root.name !== "TransformSettings") {
    return { properties: {} };
  }
  const properties: Record<string, string> = {};
  const propsEl = findChildElement(root, "Properties");
  if (propsEl) {
    for (const pEl of findChildElements(propsEl, "Property")) {
      const pName = pEl.attributes["name"];
      if (pName) {
        properties[pName] = getElementText(pEl, true);
      }
    }
  }
  return {
    ...(root.attributes["enabled"] !== undefined
      ? { enabled: root.attributes["enabled"] === "true" }
      : {}),
    ...(root.attributes["favorite"] !== undefined
      ? { favorite: root.attributes["favorite"] === "true" }
      : {}),
    properties,
  };
}

function parseTransformDescriptorXml(
  xmlText: string,
  filePath: string,
  source: "local" | "remote" | "custom"
): DiscoveredLocalTransformRecord {
  const root = parseXml(xmlText, { maxInputBytes: 2 * 1024 * 1024 }).root;
  if (root.name !== "MaltegoTransform") {
    throw new Error(`Unexpected root <${root.name}> in ${filePath}`);
  }

  const name =
    root.attributes["name"] ?? path.basename(filePath, ".transform");
  const displayName = root.attributes["displayName"] ?? name;
  const description = root.attributes["description"];

  const properties: Record<string, string> = {};
  const propsEl = findChildElement(root, "Properties");
  const fieldsEl = propsEl ? findChildElement(propsEl, "Fields") : undefined;
  if (fieldsEl) {
    for (const fEl of findChildElements(fieldsEl, "Property")) {
      const fName = fEl.attributes["name"];
      if (!fName) continue;
      const defEl = findChildElement(fEl, "DefaultValue");
      const val = defEl
        ? getElementText(defEl, true)
        : getElementText(fEl, true);
      if (val !== "") {
        properties[fName] = val;
      }
    }
  }

  const inputConstraintsEl = findChildElement(root, "InputConstraints");
  const inputEntities = inputConstraintsEl
    ? findChildElements(inputConstraintsEl, "Entity")
        .map((e) => e.attributes["type"] ?? "")
        .filter(Boolean)
    : [];
  const inputTypeEl = findChildElement(root, "InputType");
  const inputEntityType =
    inputEntities[0] ??
    (inputTypeEl ? getElementText(inputTypeEl, true).trim() || undefined : undefined);

  const outputEntitiesEl = findChildElement(root, "OutputEntities");
  const outputEntityTypes = outputEntitiesEl
    ? findChildElements(outputEntitiesEl, "Entity")
        .map((e) => e.attributes["type"] ?? "")
        .filter(Boolean)
    : [];

  const defaultSetsEl = findChildElement(root, "defaultSets");
  const sets = defaultSetsEl
    ? findChildElements(defaultSetsEl, "Set")
        .map((s) => s.attributes["name"] ?? "")
        .filter(Boolean)
    : [];

  const command = properties["transform.local.command"];
  const parameters = properties["transform.local.parameters"];
  const workingDir = properties["transform.local.working-directory"];
  const debug =
    properties["transform.local.debug"] !== undefined
      ? properties["transform.local.debug"] === "true"
      : undefined;

  return {
    name,
    displayName,
    ...(description !== undefined ? { description } : {}),
    ...(inputEntityType !== undefined ? { inputEntityType } : {}),
    ...(outputEntityTypes.length > 0 ? { outputEntityTypes } : {}),
    ...(command !== undefined ? { command } : {}),
    ...(parameters !== undefined ? { parameters } : {}),
    ...(workingDir !== undefined ? { workingDir } : {}),
    ...(debug !== undefined ? { debug } : {}),
    source,
    format: "xml",
    path: filePath,
    ...(sets.length > 0 ? { sets } : {}),
    ...(Object.keys(properties).length > 0 ? { properties } : {}),
  };
}

async function scanTransformDirectory(
  dirPath: string,
  source: "local" | "remote" | "custom",
  results: DiscoveredLocalTransformRecord[]
): Promise<void> {
  const entries = await readDirSafe(dirPath);
  entries.sort();

  const settingsCache = new Map<
    string,
    {
      path: string;
      enabled?: boolean;
      favorite?: boolean;
      properties: Record<string, string>;
    }
  >();

  // First pass: collect readable XML .transformsettings
  for (const entry of entries) {
    if (!entry.endsWith(".transformsettings") || !isSafeNonSecretFilename(entry)) {
      continue;
    }
    const fullPath = path.join(dirPath, entry);
    try {
      const buf = await fs.readFile(fullPath);
      if (looksLikeXmlBuffer(buf)) {
        const parsed = parseTransformSettingsXml(buf.toString("utf8"));
        const base = entry.slice(0, -".transformsettings".length);
        settingsCache.set(base, { path: fullPath, ...parsed });
      }
    } catch {
      // Ignore unreadable settings files
    }
  }

  for (const entry of entries) {
    if (!isSafeNonSecretFilename(entry)) continue;
    const fullPath = path.join(dirPath, entry);

    if (entry.endsWith(".transform")) {
      const base = entry.slice(0, -".transform".length);
      try {
        const stat = await fs.stat(fullPath);
        if (!stat.isFile()) continue;
        const buf = await fs.readFile(fullPath);
        if (looksLikeXmlBuffer(buf)) {
          const rec = parseTransformDescriptorXml(
            buf.toString("utf8"),
            fullPath,
            source
          );
          const settings = settingsCache.get(base);
          if (settings) {
            rec.settingsPath = settings.path;
            if (settings.enabled !== undefined) rec.enabled = settings.enabled;
            if (settings.favorite !== undefined) rec.favorite = settings.favorite;
            const mergedProps = {
              ...(rec.properties ?? {}),
              ...settings.properties,
            };
            if (Object.keys(mergedProps).length > 0) {
              rec.properties = mergedProps;
            }
            if (mergedProps["transform.local.command"] !== undefined) {
              rec.command = mergedProps["transform.local.command"];
            }
            if (mergedProps["transform.local.parameters"] !== undefined) {
              rec.parameters = mergedProps["transform.local.parameters"];
            }
            if (mergedProps["transform.local.working-directory"] !== undefined) {
              rec.workingDir = mergedProps["transform.local.working-directory"];
            }
            if (mergedProps["transform.local.debug"] !== undefined) {
              rec.debug = mergedProps["transform.local.debug"] === "true";
            }
          }
          results.push(rec);
        } else {
          results.push({
            name: base,
            source,
            format: "maltego-binary-cache",
            path: fullPath,
          });
        }
      } catch {
        results.push({
          name: base,
          source,
          format: "maltego-binary-cache",
          path: fullPath,
        });
      }
      continue;
    }

    if (
      source === "custom" &&
      (entry.endsWith(".transform.json") || entry === "maltego-transforms.json")
    ) {
      try {
        const raw = await fs.readFile(fullPath, "utf8");
        const parsed = JSON.parse(raw) as unknown;
        const list = Array.isArray(parsed)
          ? parsed
          : isPlainObject(parsed) && Array.isArray(parsed["transforms"])
            ? parsed["transforms"]
            : isPlainObject(parsed)
              ? [parsed]
              : [];
        for (const item of list) {
          if (!isPlainObject(item) || typeof item["name"] !== "string") continue;
          results.push({
            name: item["name"],
            ...(typeof item["displayName"] === "string"
              ? { displayName: item["displayName"] }
              : {}),
            ...(typeof item["description"] === "string"
              ? { description: item["description"] }
              : {}),
            ...(typeof item["inputEntityType"] === "string"
              ? { inputEntityType: item["inputEntityType"] }
              : {}),
            ...(Array.isArray(item["outputEntityTypes"])
              ? {
                  outputEntityTypes: item["outputEntityTypes"].filter(
                    (x): x is string => typeof x === "string"
                  ),
                }
              : {}),
            ...(typeof item["command"] === "string"
              ? { command: item["command"] }
              : {}),
            ...(typeof item["parameters"] === "string"
              ? { parameters: item["parameters"] }
              : {}),
            ...(typeof item["workingDir"] === "string"
              ? { workingDir: item["workingDir"] }
              : {}),
            source,
            format: "json",
            path: fullPath,
          });
        }
      } catch {
        // Ignore malformed custom JSON manifests
      }
    }
  }
}

async function scanTransformSets(
  setsDir: string
): Promise<DiscoveredTransformSetRecord[]> {
  const entries = await readDirSafe(setsDir);
  entries.sort();
  const sets: DiscoveredTransformSetRecord[] = [];

  for (const entry of entries) {
    if (!isSafeNonSecretFilename(entry)) continue;
    const fullPath = path.join(setsDir, entry);
    try {
      const stat = await fs.stat(fullPath);
      if (stat.isDirectory()) {
        const children = await readDirSafe(fullPath);
        children.sort();
        sets.push({
          name: entry,
          format: "directory",
          path: fullPath,
          transforms: children.filter(isSafeNonSecretFilename),
        });
      } else if (stat.isFile() && entry.endsWith(".set")) {
        const buf = await fs.readFile(fullPath);
        if (looksLikeXmlBuffer(buf)) {
          const root = parseXml(buf.toString("utf8"), {
            maxInputBytes: 2 * 1024 * 1024,
          }).root;
          if (root.name === "TransformSet") {
            const transformsEl = findChildElement(root, "Transforms");
            const names = transformsEl
              ? findChildElements(transformsEl, "Transform")
                  .map((t) => t.attributes["name"] ?? "")
                  .filter(Boolean)
              : [];
            sets.push({
              name: root.attributes["name"] ?? entry.slice(0, -4),
              ...(root.attributes["description"] !== undefined
                ? { description: root.attributes["description"] }
                : {}),
              ...(root.attributes["custom"] !== undefined
                ? { custom: root.attributes["custom"] === "true" }
                : {}),
              format: "xml",
              path: fullPath,
              transforms: names,
            });
          }
        }
      }
    } catch {
      // Ignore unreadable set entry
    }
  }

  return sets;
}

async function scanServers(
  serversDir: string
): Promise<DiscoveredServerRecord[]> {
  const entries = await readDirSafe(serversDir);
  entries.sort();
  const servers: DiscoveredServerRecord[] = [];

  for (const entry of entries) {
    if (!entry.endsWith(".tas") || !isSafeNonSecretFilename(entry)) continue;
    const fullPath = path.join(serversDir, entry);
    const baseName = entry.slice(0, -".tas".length);
    try {
      const buf = await fs.readFile(fullPath);
      if (looksLikeXmlBuffer(buf)) {
        const root = parseXml(buf.toString("utf8"), {
          maxInputBytes: 2 * 1024 * 1024,
        }).root;
        if (root.name === "MaltegoServer") {
          const protoEl = findChildElement(root, "Protocol");
          const authEl = findChildElement(root, "Authentication");
          servers.push({
            name: root.attributes["name"] ?? baseName,
            ...(root.attributes["description"] !== undefined
              ? { description: root.attributes["description"] }
              : {}),
            ...(root.attributes["url"] !== undefined
              ? { url: root.attributes["url"] }
              : {}),
            ...(root.attributes["v3url"] !== undefined
              ? { v3Url: root.attributes["v3url"] }
              : {}),
            ...(root.attributes["enabled"] !== undefined
              ? { enabled: root.attributes["enabled"] === "true" }
              : {}),
            ...(protoEl?.attributes["version"] !== undefined
              ? { protocolVersion: protoEl.attributes["version"] }
              : {}),
            ...(authEl?.attributes["type"] !== undefined
              ? { authType: authEl.attributes["type"] }
              : {}),
            format: "xml",
            path: fullPath,
          });
          continue;
        }
      }
      servers.push({
        name: baseName,
        format: "maltego-binary-cache",
        path: fullPath,
      });
    } catch {
      servers.push({
        name: baseName,
        format: "maltego-binary-cache",
        path: fullPath,
      });
    }
  }

  return servers;
}

// ── Local Transform Template Generator ────────────────────────────────────────

function sanitizeSingleLineComment(text: string): string {
  return text
    .replace(/[\r\n\u0085\u2028\u2029]+/g, " ")
    .replace(/"""|'''|\/\*|\*\//g, " ")
    .trim();
}

function buildPythonTemplateScript(options: {
  name: string;
  displayName: string;
  inputEntityType: string;
  outputEntityType: string;
}): string {
  const safeDisplay = sanitizeSingleLineComment(options.displayName);
  const safeName = sanitizeSingleLineComment(options.name);
  const safeInType = sanitizeSingleLineComment(options.inputEntityType);
  const safeOutType = sanitizeSingleLineComment(options.outputEntityType);
  return `#!/usr/bin/env python3
# Maltego Local Transform: ${safeDisplay} (${safeName})
# Input entity : ${safeInType}
# Output entity: ${safeOutType}
# CLI invocation (Maltego DefaultLocalTransformExecutor):
#   argv[1] = entity primary value
#   argv[2] = optional k1=v1#k2=v2 additional fields (with \\, \=, \# escaping)

import sys
import xml.etree.ElementTree as ET

TRANSFORM_NAME = ${JSON.stringify(options.name)}
TRANSFORM_DISPLAY_NAME = ${JSON.stringify(options.displayName)}


def parse_additional_fields(raw: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    if not raw:
        return fields
    parts: list[str] = []
    cur: list[str] = []
    escaped = False
    for ch in raw:
        if escaped:
            cur.append("\\\\" + ch)
            escaped = False
        elif ch == "\\\\":
            escaped = True
        elif ch == "#":
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if escaped:
        cur.append("\\\\")
    parts.append("".join(cur))

    for part in parts:
        key: list[str] = []
        val: list[str] = []
        seen_eq = False
        esc = False
        for ch in part:
            if esc:
                if seen_eq:
                    val.append(ch)
                else:
                    key.append(ch)
                esc = False
            elif ch == "\\\\":
                esc = True
            elif ch == "=" and not seen_eq:
                seen_eq = True
            else:
                if seen_eq:
                    val.append(ch)
                else:
                    key.append(ch)
        if seen_eq and key:
            fields["".join(key)] = "".join(val)
    return fields


def build_response(entity_value: str, fields: dict[str, str]) -> str:
    msg = ET.Element("MaltegoMessage")
    resp = ET.SubElement(msg, "MaltegoTransformResponseMessage")
    entities = ET.SubElement(resp, "Entities")

    out_entity = ET.SubElement(entities, "Entity", {"Type": ${JSON.stringify(options.outputEntityType)}})
    val_el = ET.SubElement(out_entity, "Value")
    val_el.text = f"result:{entity_value}"
    weight_el = ET.SubElement(out_entity, "Weight")
    weight_el.text = "100"

    if fields:
        add_fields = ET.SubElement(out_entity, "AdditionalFields")
        for k, v in fields.items():
            f_el = ET.SubElement(
                add_fields,
                "Field",
                {"Name": k, "DisplayName": k, "MatchingRule": "loose"},
            )
            f_el.text = v

    ui_messages = ET.SubElement(resp, "UIMessages")
    info = ET.SubElement(ui_messages, "UIMessage", {"MessageType": "Inform"})
    info.text = ${JSON.stringify(`Executed ${options.name}`)}

    return '<?xml version="1.0" encoding="UTF-8"?>\\n' + ET.tostring(msg, encoding="unicode")


def main() -> int:
    if len(sys.argv) < 2:
        sys.stderr.write("Usage: transform.py <entity_value> [additional_fields]\\n")
        return 2
    entity_value = sys.argv[1]
    raw_fields = sys.argv[2] if len(sys.argv) > 2 else ""
    fields = parse_additional_fields(raw_fields)
    sys.stdout.write(build_response(entity_value, fields))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
`;
}

function buildNodeTemplateScript(options: {
  name: string;
  displayName: string;
  inputEntityType: string;
  outputEntityType: string;
}): string {
  const safeDisplay = sanitizeSingleLineComment(options.displayName);
  const safeName = sanitizeSingleLineComment(options.name);
  const safeInType = sanitizeSingleLineComment(options.inputEntityType);
  const safeOutType = sanitizeSingleLineComment(options.outputEntityType);
  return `#!/usr/bin/env node
// Maltego Local Transform: ${safeDisplay} (${safeName})
// Input entity : ${safeInType}
// Output entity: ${safeOutType}

const TRANSFORM_NAME = ${JSON.stringify(options.name)};
const TRANSFORM_DISPLAY_NAME = ${JSON.stringify(options.displayName)};

function escapeXml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function parseAdditionalFields(raw) {
  const fields = {};
  if (!raw) return fields;
  const parts = [];
  let cur = "";
  let escaped = false;
  for (const ch of raw) {
    if (escaped) {
      cur += "\\\\" + ch;
      escaped = false;
    } else if (ch === "\\\\") {
      escaped = true;
    } else if (ch === "#") {
      parts.push(cur);
      cur = "";
    } else {
      cur += ch;
    }
  }
  if (escaped) cur += "\\\\";
  parts.push(cur);

  for (const part of parts) {
    let key = "";
    let val = "";
    let seenEq = false;
    let esc = false;
    for (const ch of part) {
      if (esc) {
        if (seenEq) val += ch;
        else key += ch;
        esc = false;
      } else if (ch === "\\\\") {
        esc = true;
      } else if (ch === "=" && !seenEq) {
        seenEq = true;
      } else {
        if (seenEq) val += ch;
        else key += ch;
      }
    }
    if (seenEq && key) fields[key] = val;
  }
  return fields;
}

const args = process.argv.slice(2);
if (args.length < 1) {
  process.stderr.write("Usage: transform.mjs <entity_value> [additional_fields]\\n");
  process.exit(2);
}

const entityValue = args[0];
const fields = parseAdditionalFields(args[1] ?? "");

const fieldXml = Object.entries(fields)
  .map(
    ([k, v]) =>
      \`        <Field Name="\${escapeXml(k)}" DisplayName="\${escapeXml(k)}" MatchingRule="loose">\${escapeXml(v)}</Field>\`
  )
  .join("\\n");

const additionalBlock = fieldXml
  ? \`      <AdditionalFields>\\n\${fieldXml}\\n      </AdditionalFields>\\n\`
  : "";

const xml = \`<?xml version="1.0" encoding="UTF-8"?>
<MaltegoMessage>
  <MaltegoTransformResponseMessage>
    <Entities>
      <Entity Type="\${escapeXml(${JSON.stringify(options.outputEntityType)})}">
        <Value>\${escapeXml("result:" + entityValue)}</Value>
        <Weight>100</Weight>
\${additionalBlock}      </Entity>
    </Entities>
    <UIMessages>
      <UIMessage MessageType="Inform">\${escapeXml(${JSON.stringify(`Executed ${options.name}`)})}</UIMessage>
    </UIMessages>
  </MaltegoTransformResponseMessage>
</MaltegoMessage>
\`;

process.stdout.write(xml);
`;
}

function buildLocalTransformXml(options: {
  name: string;
  displayName: string;
  description: string;
  author: string;
  inputEntityType: string;
  outputEntityType: string;
  command: string;
  parameters: string;
  workingDir: string;
}): string {
  const makeProperty = (
    name: string,
    displayName: string,
    defaultValue: string,
    type = "string"
  ) =>
    xmlElement(
      "Property",
      {
        name,
        type,
        nullable: "true",
        hidden: "false",
        readonly: "false",
        displayName,
        popup: "false",
        abstract: "false",
        persistence: "normal",
        visibility: "public",
        auth: "false",
        global: "false",
      },
      [xmlElement("DefaultValue", {}, [defaultValue])]
    );

  const root = xmlElement(
    "MaltegoTransform",
    {
      name: options.name,
      displayName: options.displayName,
      abstract: "false",
      template: "false",
      visibility: "public",
      description: options.description,
      author: options.author,
      requireDisplayInfo: "false",
      version: "1.0",
    },
    [
      xmlElement("TransformAdapter", {}, [
        "com.paterva.maltego.transform.protocol.v2.LocalTransformAdapterV2",
      ]),
      xmlElement("Properties", {}, [
        xmlElement("Fields", {}, [
          makeProperty(
            "transform.local.command",
            "Command line",
            options.command
          ),
          makeProperty(
            "transform.local.parameters",
            "Command parameters",
            options.parameters
          ),
          makeProperty(
            "transform.local.working-directory",
            "Working directory",
            options.workingDir
          ),
          makeProperty(
            "transform.local.debug",
            "Show debug info",
            "false",
            "boolean"
          ),
        ]),
      ]),
      xmlElement("InputConstraints", {}, [
        xmlElement("Entity", { type: options.inputEntityType }),
      ]),
      xmlElement("OutputEntities", {}, [
        xmlElement("Entity", { type: options.outputEntityType }),
      ]),
      xmlElement("StealthLevel", {}, ["0"]),
      xmlElement("Help", {}, [xmlCdata(options.description)]),
    ]
  );

  return (
    buildXml(
      { declaration: { version: "1.0", encoding: "UTF-8" }, root },
      { includeDeclaration: true, indent: 2 }
    ) + "\n"
  );
}

// ── MCP Tools ─────────────────────────────────────────────────────────────────

const transformRunLocalTool: McpTool<MaltegoServerContext> = {
  name: "transform_run_local",
  description:
    "Execute a local Maltego transform binary/script directly (shell: false) using the Maltego v4.13.0 CLI protocol (`[...params, entityValue, escapedAdditionalFields]`) and parse its XML response or exception message.",
  inputSchema: {
    type: "object",
    required: ["command", "entity_value"],
    additionalProperties: false,
    properties: {
      command: {
        type: "string",
        description:
          "Executable or interpreter path (e.g., python3 or /path/to/transform.py).",
      },
      parameters: {
        description:
          "Optional transform parameters as a command-line string or array of string tokens placed before entity_value.",
        oneOf: [
          { type: "string" },
          { type: "array", items: { type: "string" } },
        ],
      },
      entity_value: {
        type: "string",
        description: "Primary value of the input Maltego entity.",
      },
      entity_type: {
        type: "string",
        description: "Optional input Maltego entity type metadata (e.g., maltego.Domain).",
      },
      additional_fields: {
        description:
          "Optional entity properties serialized as `k1=v1#k2=v2` with `\\\\`, `\\=`, `\\#` escaping (omitted from argv if empty).",
        oneOf: [
          { type: "object", additionalProperties: { type: "string" } },
          {
            type: "array",
            items: {
              type: "object",
              required: ["name", "value"],
              properties: {
                name: { type: "string" },
                value: { type: "string" },
              },
            },
          },
        ],
      },
      working_dir: {
        type: "string",
        description: "Optional working directory for the local transform process.",
      },
      timeout_ms: {
        type: "integer",
        minimum: 1,
        description: "Execution timeout in milliseconds (defaults to server config transformTimeoutMs).",
      },
      max_output_bytes: {
        type: "integer",
        minimum: 1024,
        description: "Maximum combined stdout/stderr bytes before terminating the transform.",
      },
      parse_xml: {
        type: "boolean",
        description: "Whether to parse stdout as Maltego XML (default: true).",
      },
      output_mtgx: {
        type: "string",
        description:
          "Optional workspace-relative or confined .mtgx archive path to merge input/output entities and directed links into.",
      },
    },
  },
  async handler(args, context) {
    const command = assertNonEmptyString(args["command"], "command", 4096);
    if (typeof args["entity_value"] !== "string") {
      throw new Error("Invalid entity_value: expected a string.");
    }
    const entityValue = args["entity_value"];
    const entityType = optionalString(args["entity_type"], "entity_type");
    const outputMtgxPath = resolveOptionalOutputMtgxPath(
      args["output_mtgx"],
      context
    );

    let parametersInput: string | string[] | undefined;
    if (args["parameters"] !== undefined && args["parameters"] !== null) {
      if (typeof args["parameters"] === "string") {
        parametersInput = args["parameters"];
      } else if (Array.isArray(args["parameters"])) {
        parametersInput = args["parameters"].map((item, i) => {
          if (typeof item !== "string") {
            throw new Error(`Invalid parameters[${i}]: expected a string.`);
          }
          return item;
        });
      } else {
        throw new Error("Invalid parameters: expected a string or string array.");
      }
    }

    let additionalFields: Record<string, string> | MaltegoProperty[] | undefined;
    if (args["additional_fields"] !== undefined && args["additional_fields"] !== null) {
      if (Array.isArray(args["additional_fields"])) {
        additionalFields = args["additional_fields"].map((item, i) => {
          if (!isPlainObject(item)) {
            throw new Error(`Invalid additional_fields[${i}]: expected an object.`);
          }
          return {
            name: assertNonEmptyString(
              item["name"],
              `additional_fields[${i}].name`,
              512
            ),
            type: typeof item["type"] === "string" ? item["type"] : "string",
            value:
              item["value"] === undefined || item["value"] === null
                ? ""
                : String(item["value"]),
          };
        });
      } else {
        additionalFields = parseStringRecord(
          args["additional_fields"],
          "additional_fields"
        );
      }
    }

    const workingDir = optionalString(args["working_dir"], "working_dir");
    const timeoutMs =
      args["timeout_ms"] !== undefined
        ? assertPositiveInt(args["timeout_ms"], "timeout_ms")
        : context.config.transformTimeoutMs;
    const maxOutputBytes =
      args["max_output_bytes"] !== undefined
        ? assertPositiveInt(args["max_output_bytes"], "max_output_bytes")
        : DEFAULT_MAX_OUTPUT_BYTES;
    if (maxOutputBytes < 1024) {
      throw new Error(
        `Invalid max_output_bytes (${maxOutputBytes}): must be an integer >= 1024.`
      );
    }
    const parseXmlFlag = optionalBoolean(args["parse_xml"], "parse_xml", true);
    if (outputMtgxPath !== undefined && !parseXmlFlag) {
      throw new Error("Cannot write output_mtgx when parse_xml is false.");
    }

    const argv = buildLocalTransformArgv({
      parameters: parametersInput,
      entityValue,
      additionalFields,
    });

    const execResult = await spawnLocalTransform({
      command,
      argv,
      workingDir,
      timeoutMs,
      maxOutputBytes,
    });

    const parsed = parseXmlFlag
      ? parseMaltegoXmlResponse(execResult.stdout)
      : undefined;

    let mtgxSummary: TransformMtgxMergeSummary | undefined;
    if (outputMtgxPath !== undefined && parsed !== undefined) {
      const inputProps: MaltegoProperty[] = Array.isArray(additionalFields)
        ? additionalFields
        : Object.entries(additionalFields ?? {}).map(([name, value]) => ({
            name,
            type: "string",
            value,
          }));
      const inputEntity: MaltegoEntity = {
        type: entityType ?? "maltego.Phrase",
        value: entityValue,
        properties: inputProps,
      };
      mtgxSummary = await mergeTransformOutputIntoMtgx({
        mtgxPath: outputMtgxPath,
        inputEntity,
        parsed,
        linkLabel: path.basename(command),
        context,
      });
    }

    return {
      command,
      argv,
      ...(entityType !== undefined ? { entityType } : {}),
      exitCode: execResult.exitCode,
      durationMs: execResult.durationMs,
      ...(execResult.stderr.trim()
        ? { stderr: execResult.stderr.slice(0, DEFAULT_STDERR_SNIPPET_BYTES) }
        : {}),
      ...(parsed !== undefined ? { parsed } : {}),
      ...(mtgxSummary !== undefined ? { mtgx: mtgxSummary } : {}),
      rawXml: execResult.stdout,
    };
  },
};

const transformListLocalTool: McpTool<MaltegoServerContext> = {
  name: "transform_list_local",
  description:
    "Discover local and installed Maltego transforms, transform sets, and server definitions from Maltego v4.13.0 config directories (`TransformRepositories/`, `TransformSets/`, `Servers/`) plus an optional custom workspace directory, without reading secret keys or activation files.",
  inputSchema: {
    type: "object",
    additionalProperties: false,
    properties: {
      maltego_home: {
        type: "string",
        description:
          "Override Maltego user directory (defaults to server config maltegoHome, e.g., ~/.maltego/v4.13.0).",
      },
      custom_dir: {
        type: "string",
        description:
          "Optional custom directory containing `.transform`, `.transformsettings`, or `.transform.json` manifests.",
      },
      include_remote: {
        type: "boolean",
        description: "Include cached transforms in TransformRepositories/Remote (default: true).",
      },
      include_sets: {
        type: "boolean",
        description: "Include TransformSets entries (default: true).",
      },
      include_servers: {
        type: "boolean",
        description: "Include Servers/*.tas entries (default: true).",
      },
      filter: {
        type: "string",
        description: "Optional case-insensitive substring filter on transform name/displayName.",
      },
      limit: {
        type: "integer",
        minimum: 1,
        description: "Maximum transform entries to return (default: 200).",
      },
    },
  },
  async handler(args, context) {
    const maltegoHome =
      args["maltego_home"] !== undefined
        ? assertSafePath(args["maltego_home"], { fieldName: "maltego_home" })
        : context.config.maltegoHome;
    const customDir =
      args["custom_dir"] !== undefined
        ? assertSafePath(args["custom_dir"], { fieldName: "custom_dir" })
        : undefined;
    const includeRemote = optionalBoolean(
      args["include_remote"],
      "include_remote",
      true
    );
    const includeSets = optionalBoolean(args["include_sets"], "include_sets", true);
    const includeServers = optionalBoolean(
      args["include_servers"],
      "include_servers",
      true
    );
    const filter = optionalString(args["filter"], "filter")?.toLowerCase();
    const limit = assertPositiveInt(args["limit"], "limit", 200);

    const maltegoConfigRoot = path.join(maltegoHome, "config", "Maltego");
    const repoDir = path.join(maltegoConfigRoot, "TransformRepositories");

    const allTransforms: DiscoveredLocalTransformRecord[] = [];
    await scanTransformDirectory(
      path.join(repoDir, "Local"),
      "local",
      allTransforms
    );
    if (includeRemote) {
      await scanTransformDirectory(
        path.join(repoDir, "Remote"),
        "remote",
        allTransforms
      );
    }
    if (customDir) {
      await scanTransformDirectory(customDir, "custom", allTransforms);
    }

    const filteredTransforms = filter
      ? allTransforms.filter(
          (t) =>
            t.name.toLowerCase().includes(filter) ||
            (t.displayName?.toLowerCase().includes(filter) ?? false) ||
            (t.description?.toLowerCase().includes(filter) ?? false)
        )
      : allTransforms;

    const sets = includeSets
      ? await scanTransformSets(path.join(maltegoConfigRoot, "TransformSets"))
      : [];
    const servers = includeServers
      ? await scanServers(path.join(maltegoConfigRoot, "Servers"))
      : [];

    const definitions: MaltegoTransformDefinition[] = filteredTransforms
      .slice(0, limit)
      .map((t) => ({
        name: t.name,
        displayName: t.displayName ?? t.name,
        ...(t.description !== undefined ? { description: t.description } : {}),
        inputEntityType: t.inputEntityType ?? "maltego.Unknown",
        ...(t.outputEntityTypes !== undefined
          ? { outputEntityTypes: t.outputEntityTypes }
          : {}),
        ...(t.command !== undefined ? { command: t.command } : {}),
        ...(t.workingDir !== undefined ? { workingDir: t.workingDir } : {}),
        ...(t.properties !== undefined ? { parameters: t.properties } : {}),
      }));

    return {
      maltegoHome,
      ...(customDir !== undefined ? { customDir } : {}),
      totalTransforms: filteredTransforms.length,
      returnedTransforms: Math.min(filteredTransforms.length, limit),
      transforms: filteredTransforms.slice(0, limit),
      definitions,
      sets,
      servers,
    };
  },
};

const transformDiscoverTdsTool: McpTool<MaltegoServerContext> = {
  name: "transform_discover_tds",
  description:
    "Discover transforms, config/performance (TDS v2 XML) or transforms/machines/sets/entities (TRX v3 JSON) from a TDS/TRX server URL. Always permits localhost/127.0.0.1/::1; external hosts require MALTEGO_ALLOW_EXTERNAL_TRANSFORMS=true.",
  inputSchema: {
    type: "object",
    required: ["url"],
    additionalProperties: false,
    properties: {
      url: {
        type: "string",
        description: "TDS v2 or TRX v3 server base URL (http:// or https://).",
      },
      protocol: {
        type: "string",
        enum: ["v2", "v3", "auto"],
        description: "Protocol version to query (default: auto).",
      },
      command: {
        type: "string",
        enum: ["_TRANSFORMS", "_CONFIG", "_PERFORMANCE"],
        description: "TDS v2 discovery command (default: _TRANSFORMS).",
      },
      include_machines: {
        type: "boolean",
        description: "For TRX v3, also fetch GET <base>/assets/machines (default: true).",
      },
      include_sets: {
        type: "boolean",
        description: "For TRX v3, also fetch GET <base>/assets/sets (default: false).",
      },
      include_entities: {
        type: "boolean",
        description: "For TRX v3, also fetch GET <base>/assets/entities (default: false).",
      },
      api_key: {
        type: "string",
        description: "Optional Maltego-API-Key header value.",
      },
      timeout_ms: {
        type: "integer",
        minimum: 1,
        description: "Request timeout in milliseconds.",
      },
    },
  },
  async handler(args, context) {
    const rawUrl = assertValidHttpUrl(args["url"], "url");
    assertTransformUrlAllowed(rawUrl, context.config.allowExternalTransforms);

    const protocolRaw = optionalString(args["protocol"], "protocol") ?? "auto";
    if (protocolRaw !== "v2" && protocolRaw !== "v3" && protocolRaw !== "auto") {
      throw new Error(`Invalid protocol "${protocolRaw}": must be v2, v3, or auto.`);
    }

    const commandRaw = optionalString(args["command"], "command") ?? "_TRANSFORMS";
    if (
      commandRaw !== "_TRANSFORMS" &&
      commandRaw !== "_CONFIG" &&
      commandRaw !== "_PERFORMANCE"
    ) {
      throw new Error(
        `Invalid command "${commandRaw}": must be _TRANSFORMS, _CONFIG, or _PERFORMANCE.`
      );
    }

    const includeMachines = optionalBoolean(
      args["include_machines"],
      "include_machines",
      true
    );
    const includeSets = optionalBoolean(args["include_sets"], "include_sets", false);
    const includeEntities = optionalBoolean(
      args["include_entities"],
      "include_entities",
      false
    );
    const apiKey = optionalString(args["api_key"], "api_key");
    const timeoutMs =
      args["timeout_ms"] !== undefined
        ? assertPositiveInt(args["timeout_ms"], "timeout_ms")
        : context.config.transformTimeoutMs;

    const runV2Discovery = async () => {
      const targetUrl = buildV2CommandUrl(rawUrl, commandRaw);
      const headers: Record<string, string> = {
        "maltego-protocol-version": "2.0",
        "Accept-Encoding": "gzip",
        traceparent: makeTraceParent(),
      };
      if (apiKey !== undefined) {
        headers["Maltego-API-Key"] = apiKey;
      }
      const res = await fetchBounded(
        targetUrl,
        { method: "GET", headers },
        timeoutMs
      );
      if (res.status < 200 || res.status >= 300) {
        const snippet = res.bodyBuffer.toString("utf8").slice(0, 512);
        throw new Error(
          `TDS v2 discovery failed with HTTP ${res.status} ${res.statusText}: ${snippet}`
        );
      }

      if (commandRaw === "_PERFORMANCE") {
        const rawText = res.bodyBuffer.toString("utf8").trim();
        const load = Number.parseInt(rawText, 10);
        return {
          protocol: "v2",
          command: commandRaw,
          url: targetUrl,
          load: Number.isFinite(load) ? load : rawText,
        };
      }

      if (commandRaw === "_CONFIG") {
        return {
          protocol: "v2",
          command: commandRaw,
          url: targetUrl,
          contentType: res.headers.get("content-type") ?? "application/octet-stream",
          byteLength: res.bodyBuffer.length,
          sha256PreviewHex: res.bodyBuffer.subarray(0, 16).toString("hex"),
        };
      }

      const xmlText = res.bodyBuffer.toString("utf8");
      const discovery = parseMaltegoV2DiscoveryXml(xmlText);
      return {
        protocol: "v2",
        command: commandRaw,
        url: targetUrl,
        ...discovery,
      };
    };

    const runV3Discovery = async () => {
      const headers: Record<string, string> = {
        Accept: "application/json",
        "maltego-protocol-version": "3.1",
        traceparent: makeTraceParent(),
      };
      if (apiKey !== undefined) {
        headers["Maltego-API-Key"] = apiKey;
      }

      const transformsUrl = buildV3EndpointUrl(rawUrl, "/transforms");
      const tRes = await fetchBounded(
        transformsUrl,
        { method: "GET", headers },
        timeoutMs
      );
      if (tRes.status < 200 || tRes.status >= 300) {
        const snippet = tRes.bodyBuffer.toString("utf8").slice(0, 512);
        throw new Error(
          `TRX v3 discovery failed at ${transformsUrl} with HTTP ${tRes.status} ${tRes.statusText}: ${snippet}`
        );
      }

      let transformsJson: unknown;
      try {
        transformsJson = JSON.parse(tRes.bodyBuffer.toString("utf8"));
      } catch {
        throw new Error(
          `TRX v3 response from ${transformsUrl} is not valid JSON.`
        );
      }

      const out: Record<string, unknown> = {
        protocol: "v3",
        baseUrl: rawUrl,
        transformsEndpoint: transformsUrl,
        transforms: isPlainObject(transformsJson) && Array.isArray(transformsJson["transforms"])
          ? transformsJson["transforms"]
          : transformsJson,
      };

      if (isPlainObject(transformsJson) && Array.isArray(transformsJson["oauth"])) {
        out["oauth"] = transformsJson["oauth"];
      }

      const fetchAsset = async (assetPath: string, key: string) => {
        const assetUrl = buildV3EndpointUrl(rawUrl, assetPath);
        const aRes = await fetchBounded(
          assetUrl,
          { method: "GET", headers },
          timeoutMs
        );
        if (aRes.status >= 200 && aRes.status < 300) {
          out[key] = JSON.parse(aRes.bodyBuffer.toString("utf8")) as unknown;
        } else {
          out[`${key}Error`] = `HTTP ${aRes.status} ${aRes.statusText}`;
        }
      };

      if (includeMachines) {
        await fetchAsset("/assets/machines", "machines");
      }
      if (includeSets) {
        await fetchAsset("/assets/sets", "sets");
      }
      if (includeEntities) {
        await fetchAsset("/assets/entities", "entities");
      }

      return out;
    };

    if (protocolRaw === "v2") {
      return await runV2Discovery();
    }
    if (protocolRaw === "v3") {
      return await runV3Discovery();
    }

    // "auto": try v3 JSON if no v2 Command query was requested, fallback to v2 XML
    const parsedUrl = new URL(rawUrl);
    if (
      parsedUrl.searchParams.has("Command") ||
      parsedUrl.pathname.endsWith(".aspx")
    ) {
      return await runV2Discovery();
    }

    try {
      return await runV3Discovery();
    } catch {
      return await runV2Discovery();
    }
  },
};

const transformRunTdsTool: McpTool<MaltegoServerContext> = {
  name: "transform_run_tds",
  description:
    "Execute a remote transform via TDS v2 XML (`POST ?Command=_RUN&TransformToRun=...`) or TRX v3 JSON (`POST <base>/transforms/<id>/run`). Always permits localhost/127.0.0.1/::1; external hosts require MALTEGO_ALLOW_EXTERNAL_TRANSFORMS=true.",
  inputSchema: {
    type: "object",
    required: ["url", "transform_name"],
    additionalProperties: false,
    properties: {
      url: {
        type: "string",
        description: "TDS v2 endpoint URL or TRX v3 base URL.",
      },
      transform_name: {
        type: "string",
        description: "TDS v2 TransformToRun name or TRX v3 transform ID.",
      },
      protocol: {
        type: "string",
        enum: ["v2", "v3"],
        description: "Transform protocol version (default: v2).",
      },
      entity: {
        type: "object",
        description: "Input Maltego entity ({ type, value, weight?, iconUrl?, properties? }).",
        required: ["type", "value"],
        properties: {
          id: { type: "string" },
          type: { type: "string" },
          value: { type: "string" },
          weight: { type: "number" },
          iconUrl: { type: "string" },
          properties: { type: "array", items: { type: "object" } },
          displayInformation: { type: "array", items: { type: "object" } },
        },
      },
      entity_type: {
        type: "string",
        description: "Shorthand input entity type if `entity` object is omitted.",
      },
      entity_value: {
        type: "string",
        description: "Shorthand input entity value if `entity` object is omitted.",
      },
      parameters: {
        type: "object",
        additionalProperties: { type: "string" },
        description: "Transform settings / fields map.",
      },
      limits: {
        type: "object",
        properties: {
          softLimit: { type: "integer", minimum: 0 },
          hardLimit: { type: "integer", minimum: 0 },
        },
      },
      api_key: {
        type: "string",
        description: "Optional API key (sent via Maltego-API-Key header and v2 Key query param if set).",
      },
      oem: {
        type: "string",
        description: "Optional OEM identifier for TDS v2 query string.",
      },
      timeout_ms: {
        type: "integer",
        minimum: 1,
        description: "HTTP request timeout in milliseconds.",
      },
      output_mtgx: {
        type: "string",
        description:
          "Optional workspace-relative or confined .mtgx archive path to merge input/output entities and directed links into.",
      },
    },
  },
  async handler(args, context) {
    const rawUrl = assertValidHttpUrl(args["url"], "url");
    assertTransformUrlAllowed(rawUrl, context.config.allowExternalTransforms);
    const outputMtgxPath = resolveOptionalOutputMtgxPath(
      args["output_mtgx"],
      context
    );

    const transformName = assertSafeId(args["transform_name"], "transform_name");
    const protocol = optionalString(args["protocol"], "protocol") ?? "v2";
    if (protocol !== "v2" && protocol !== "v3") {
      throw new Error(`Invalid protocol "${protocol}": must be v2 or v3.`);
    }

    const entity = parseEntityInput(args);
    const parameters = parseStringRecord(args["parameters"], "parameters");
    const limits = parseLimitsInput(args["limits"]);
    const apiKey = optionalString(args["api_key"], "api_key");
    const oem = optionalString(args["oem"], "oem");
    const timeoutMs =
      args["timeout_ms"] !== undefined
        ? assertPositiveInt(args["timeout_ms"], "timeout_ms")
        : context.config.transformTimeoutMs;

    const reqObj: MaltegoTransformRequest = {
      entity,
      parameters,
      ...(limits !== undefined ? { limits } : {}),
    };

    if (protocol === "v2") {
      const targetUrl = buildV2CommandUrl(rawUrl, "_RUN", {
        TransformToRun: transformName,
        Key: apiKey,
        OEM: oem,
      });
      const bodyXml = buildMaltegoV2RequestXml(reqObj, true);
      const headers: Record<string, string> = {
        "Content-Type": "application/xml; charset=utf-8",
        "maltego-protocol-version": "2.0",
        "Accept-Encoding": "gzip",
        traceparent: makeTraceParent(),
      };
      if (apiKey !== undefined) {
        headers["Maltego-API-Key"] = apiKey;
      }

      const res = await fetchBounded(
        targetUrl,
        { method: "POST", headers, body: bodyXml },
        timeoutMs
      );
      if (res.status < 200 || res.status >= 300) {
        const snippet = res.bodyBuffer.toString("utf8").slice(0, 512);
        throw new Error(
          `TDS v2 transform "${transformName}" failed with HTTP ${res.status} ${res.statusText}: ${snippet}`
        );
      }

      const rawXml = res.bodyBuffer.toString("utf8");
      const parsed = parseMaltegoXmlResponse(rawXml);
      const mtgxSummary =
        outputMtgxPath !== undefined
          ? await mergeTransformOutputIntoMtgx({
              mtgxPath: outputMtgxPath,
              inputEntity: entity,
              parsed,
              linkLabel: transformName,
              context,
            })
          : undefined;
      return {
        protocol: "v2",
        transformName,
        url: targetUrl,
        status: res.status,
        parsed,
        ...(mtgxSummary !== undefined ? { mtgx: mtgxSummary } : {}),
        rawXml,
      };
    }

    // protocol === "v3"
    const targetUrl = buildV3EndpointUrl(
      rawUrl,
      `/transforms/${encodeURIComponent(transformName)}/run`
    );
    const bodyJson = buildMaltegoV3RequestJson(reqObj);
    const headers: Record<string, string> = {
      Accept: "application/json",
      "Content-Type": "application/json; charset=utf-8",
      "maltego-protocol-version": "3.1",
      traceparent: makeTraceParent(),
    };
    if (apiKey !== undefined) {
      headers["Maltego-API-Key"] = apiKey;
    }

    const res = await fetchBounded(
      targetUrl,
      { method: "POST", headers, body: JSON.stringify(bodyJson) },
      timeoutMs
    );
    if (res.status < 200 || res.status >= 300) {
      const snippet = res.bodyBuffer.toString("utf8").slice(0, 512);
      throw new Error(
        `TRX v3 transform "${transformName}" failed with HTTP ${res.status} ${res.statusText}: ${snippet}`
      );
    }

    let rawJson: unknown;
    try {
      rawJson = JSON.parse(res.bodyBuffer.toString("utf8"));
    } catch {
      throw new Error(`TRX v3 response from ${targetUrl} is not valid JSON.`);
    }

    const parsed = parseMaltegoV3ResponseJson(rawJson);
    const mtgxSummary =
      outputMtgxPath !== undefined
        ? await mergeTransformOutputIntoMtgx({
            mtgxPath: outputMtgxPath,
            inputEntity: entity,
            parsed,
            linkLabel: transformName,
            context,
          })
        : undefined;
    return {
      protocol: "v3",
      transformName,
      url: targetUrl,
      status: res.status,
      parsed,
      ...(mtgxSummary !== undefined ? { mtgx: mtgxSummary } : {}),
      rawJson,
    };
  },
};

const transformBuildRequestTool: McpTool<MaltegoServerContext> = {
  name: "transform_build_request",
  description:
    "Build a Maltego TDS v2 XML (`<MaltegoTransformRequestMessage>`) or TRX v3 JSON (`TransformRunRequest`) transform request payload without making network calls.",
  inputSchema: {
    type: "object",
    additionalProperties: false,
    properties: {
      protocol: {
        type: "string",
        enum: ["v2", "v3"],
        description: "Target protocol format (default: v2).",
      },
      entity: {
        type: "object",
        description: "Input Maltego entity ({ type, value, weight?, iconUrl?, properties? }).",
        required: ["type", "value"],
        properties: {
          id: { type: "string" },
          type: { type: "string" },
          value: { type: "string" },
          weight: { type: "number" },
          iconUrl: { type: "string" },
          properties: { type: "array", items: { type: "object" } },
          displayInformation: { type: "array", items: { type: "object" } },
        },
      },
      entity_type: {
        type: "string",
        description: "Shorthand input entity type if `entity` object is omitted.",
      },
      entity_value: {
        type: "string",
        description: "Shorthand input entity value if `entity` object is omitted.",
      },
      parameters: {
        type: "object",
        additionalProperties: { type: "string" },
        description: "Transform parameters / settings.",
      },
      limits: {
        type: "object",
        properties: {
          softLimit: { type: "integer", minimum: 0 },
          hardLimit: { type: "integer", minimum: 0 },
        },
      },
      include_declaration: {
        type: "boolean",
        description: "For v2 XML, include `<?xml version=\"1.0\" encoding=\"UTF-8\"?>` (default: true).",
      },
    },
  },
  async handler(args) {
    const protocol = optionalString(args["protocol"], "protocol") ?? "v2";
    if (protocol !== "v2" && protocol !== "v3") {
      throw new Error(`Invalid protocol "${protocol}": must be v2 or v3.`);
    }
    const entity = parseEntityInput(args);
    const parameters = parseStringRecord(args["parameters"], "parameters");
    const limits = parseLimitsInput(args["limits"]);
    const includeDeclaration = optionalBoolean(
      args["include_declaration"],
      "include_declaration",
      true
    );

    const request: MaltegoTransformRequest = {
      entity,
      parameters,
      ...(limits !== undefined ? { limits } : {}),
    };

    if (protocol === "v2") {
      return {
        protocol: "v2",
        contentType: "application/xml",
        xml: buildMaltegoV2RequestXml(request, includeDeclaration),
      };
    }

    return {
      protocol: "v3",
      contentType: "application/json",
      json: buildMaltegoV3RequestJson(request),
    };
  },
};

const transformParseResponseTool: McpTool<MaltegoServerContext> = {
  name: "transform_parse_response",
  description:
    "Parse a Maltego TDS v2 / local XML (`<MaltegoTransformResponseMessage>` or `<MaltegoTransformExceptionMessage>`) or TRX v3 JSON response string into structured entities, UI messages, buttons, and exceptions.",
  inputSchema: {
    type: "object",
    required: ["payload"],
    additionalProperties: false,
    properties: {
      payload: {
        type: "string",
        description: "Raw XML or JSON response string.",
      },
      protocol: {
        type: "string",
        enum: ["v2", "v3", "auto"],
        description: "Response format (default: auto).",
      },
    },
  },
  async handler(args) {
    if (typeof args["payload"] !== "string" || !args["payload"].trim()) {
      throw new Error("Invalid payload: expected a non-empty XML or JSON string.");
    }
    const payload = args["payload"];
    const protocol = optionalString(args["protocol"], "protocol") ?? "auto";
    if (protocol !== "v2" && protocol !== "v3" && protocol !== "auto") {
      throw new Error(`Invalid protocol "${protocol}": must be v2, v3, or auto.`);
    }

    const trimmed = payload.trim();
    const resolvedProtocol =
      protocol === "auto"
        ? trimmed.startsWith("<")
          ? "v2"
          : "v3"
        : protocol;

    if (resolvedProtocol === "v2") {
      return {
        protocol: "v2",
        parsed: parseMaltegoXmlResponse(trimmed),
      };
    }

    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(trimmed);
    } catch {
      throw new Error("Invalid TRX v3 JSON payload.");
    }
    return {
      protocol: "v3",
      parsed: parseMaltegoV3ResponseJson(parsedJson),
    };
  },
};

const transformCreateLocalTemplateTool: McpTool<MaltegoServerContext> = {
  name: "transform_create_local_template",
  description:
    "Generate a ready-to-run local Maltego transform script (Python 3 or Node.js) with executable permissions plus a matching `.transform` XML descriptor file.",
  inputSchema: {
    type: "object",
    required: ["name", "language"],
    additionalProperties: false,
    properties: {
      name: {
        type: "string",
        description: "Transform identifier (e.g., my.local.DomainWhois).",
      },
      language: {
        type: "string",
        enum: ["python", "node"],
        description: "Target runtime for the local transform script.",
      },
      display_name: {
        type: "string",
        description: "Human-readable transform display name.",
      },
      description: {
        type: "string",
        description: "Transform description.",
      },
      input_entity_type: {
        type: "string",
        description: "Input Maltego entity type (default: maltego.Domain).",
      },
      output_entity_type: {
        type: "string",
        description: "Output Maltego entity type (default: maltego.IPv4Address).",
      },
      output_dir: {
        type: "string",
        description: "Destination directory (defaults to server config workspaceDir).",
      },
      author: {
        type: "string",
        description: "Author metadata for `.transform` XML.",
      },
      overwrite: {
        type: "boolean",
        description: "Overwrite existing files if present (default: false).",
      },
    },
  },
  async handler(args, context) {
    const name = assertSafeId(args["name"], "name");
    const language = assertNonEmptyString(args["language"], "language", 32);
    if (language !== "python" && language !== "node") {
      throw new Error(`Invalid language "${language}": must be "python" or "node".`);
    }

    const displayName =
      optionalString(args["display_name"], "display_name") ?? name;
    const description =
      optionalString(args["description"], "description") ??
      `Local ${language} transform ${displayName}`;
    const inputEntityType = assertSafeId(
      optionalString(args["input_entity_type"], "input_entity_type") ??
        "maltego.Domain",
      "input_entity_type"
    );
    const outputEntityType = assertSafeId(
      optionalString(args["output_entity_type"], "output_entity_type") ??
        "maltego.IPv4Address",
      "output_entity_type"
    );
    const author =
      optionalString(args["author"], "author") ?? os.userInfo().username;
    const overwrite = optionalBoolean(args["overwrite"], "overwrite", false);

    const outputDir =
      args["output_dir"] !== undefined
        ? path.resolve(
            assertSafePath(args["output_dir"], {
              baseDir: context.config.workspaceDir,
              fieldName: "output_dir",
            })
          )
        : path.resolve(context.config.workspaceDir);

    const safeBase = name.replace(/[^A-Za-z0-9._-]/g, "_");
    const scriptFilename =
      language === "python" ? `${safeBase}.py` : `${safeBase}.mjs`;
    const xmlFilename = `${safeBase}.transform`;

    const scriptPath = assertSafePath(scriptFilename, {
      baseDir: outputDir,
      fieldName: "scriptPath",
    });
    const transformXmlPath = assertSafePath(xmlFilename, {
      baseDir: outputDir,
      fieldName: "transformXmlPath",
    });

    await fs.mkdir(outputDir, { recursive: true });

    if (!overwrite) {
      for (const target of [scriptPath, transformXmlPath]) {
        try {
          await fs.access(target);
          throw new Error(
            `Target file already exists: ${target} (pass overwrite: true to replace).`
          );
        } catch (err) {
          if (
            err instanceof Error &&
            (err as NodeJS.ErrnoException).code !== "ENOENT"
          ) {
            throw err;
          }
        }
      }
    }

    const scriptContent =
      language === "python"
        ? buildPythonTemplateScript({
            name,
            displayName,
            inputEntityType,
            outputEntityType,
          })
        : buildNodeTemplateScript({
            name,
            displayName,
            inputEntityType,
            outputEntityType,
          });

    const command =
      language === "python" ? context.config.pythonBin : process.execPath;
    const parameters = scriptPath;
    const transformXmlContent = buildLocalTransformXml({
      name,
      displayName,
      description,
      author,
      inputEntityType,
      outputEntityType,
      command,
      parameters,
      workingDir: outputDir,
    });

    await fs.writeFile(scriptPath, scriptContent, { encoding: "utf8", mode: 0o755 });
    await fs.chmod(scriptPath, 0o755);
    await fs.writeFile(transformXmlPath, transformXmlContent, {
      encoding: "utf8",
      mode: 0o644,
    });

    return {
      name,
      displayName,
      language,
      scriptPath,
      transformXmlPath,
      executable: true,
      command,
      parameters,
      workingDir: outputDir,
    };
  },
};

export const TRANSFORM_TOOLS: McpTool<MaltegoServerContext>[] = [
  transformRunLocalTool,
  transformListLocalTool,
  transformDiscoverTdsTool,
  transformRunTdsTool,
  transformBuildRequestTool,
  transformParseResponseTool,
  transformCreateLocalTemplateTool,
];
