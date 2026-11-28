#!/usr/bin/env node
/**
 * Maltego MCP – Main Entry Point
 *
 * Starts an MCP server over stdio (default) or Streamable HTTP (--http [port])
 * with optional Bearer authentication, modular tool registration, and bounded
 * transport payloads (<= 4 MiB).
 */

import "dotenv/config";

import { realpathSync } from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { randomUUID, timingSafeEqual } from "node:crypto";
import { pathToFileURL } from "node:url";

import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import {
  CallToolRequestSchema,
  ErrorCode,
  ListToolsRequestSchema,
  McpError,
} from "@modelcontextprotocol/sdk/types.js";

import type {
  MaltegoServerConfig,
  MaltegoServerContext,
  McpTool,
  McpToolRawResponse,
} from "./types.js";
import { DESKTOP_TOOLS } from "./modules/desktop.js";
import { ENTITY_TOOLS } from "./modules/entities.js";
import { MTGX_TOOLS } from "./modules/mtgx.js";
import { OSINT_TOOLS } from "./modules/osint.js";
import { TRANSFORM_TOOLS } from "./modules/transforms.js";
import {
  assertPositiveInt,
  assertValidPort,
  boundToolPayloadForTransport,
} from "./utils/validation.js";

export const SERVER_NAME = "maltego-mcp";
export const SERVER_VERSION = "0.1.0";

// ── Modular tool registry ─────────────────────────────────────────────────────
const TOOL_MODULES: ReadonlyArray<ReadonlyArray<McpTool>> = [
  MTGX_TOOLS,
  ENTITY_TOOLS,
  TRANSFORM_TOOLS,
  OSINT_TOOLS,
  DESKTOP_TOOLS,
];

export function collectRegisteredTools(
  modules: ReadonlyArray<ReadonlyArray<McpTool>> = TOOL_MODULES
): McpTool[] {
  const seen = new Set<string>();
  const tools: McpTool[] = [];
  for (const mod of modules) {
    for (const tool of mod) {
      if (seen.has(tool.name)) {
        throw new Error(`Duplicate MCP tool name registered: ${tool.name}`);
      }
      seen.add(tool.name);
      tools.push(tool);
    }
  }
  return tools;
}

export const ALL_TOOLS: McpTool[] = collectRegisteredTools();

// ── Logging (stderr only, preserving stdout for stdio JSON-RPC) ───────────────

function logInfo(message: string): void {
  process.stderr.write(`[maltego-mcp] [INFO] ${message}\n`);
}

function logWarn(message: string): void {
  process.stderr.write(`[maltego-mcp] [WARN] ${message}\n`);
}

function logError(message: string): void {
  process.stderr.write(`[maltego-mcp] [ERROR] ${message}\n`);
}

// ── CLI & Config parsing ──────────────────────────────────────────────────────

export interface CliOptions {
  transport: "stdio" | "http";
  httpHost: string;
  httpPort: number;
  httpToken: string;
  showHelp: boolean;
}

export function parseCliOptions(
  argv: string[],
  env: NodeJS.ProcessEnv = process.env
): CliOptions {
  let transport: "stdio" | "http" =
    env.MCP_TRANSPORT === "http" ? "http" : "stdio";
  let httpHost = env.MCP_HTTP_HOST ?? "127.0.0.1";
  let httpPort = assertValidPort(
    Number.parseInt(env.MCP_HTTP_PORT ?? "3000", 10),
    "MCP_HTTP_PORT"
  );
  let httpToken = env.MCP_HTTP_TOKEN ?? "";
  let showHelp = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--http") {
      transport = "http";
      const maybePort = argv[i + 1];
      if (maybePort && /^[0-9]+$/.test(maybePort)) {
        httpPort = assertValidPort(Number.parseInt(maybePort, 10), "--http");
        i += 1;
      }
    } else if (arg.startsWith("--http=")) {
      transport = "http";
      const rawPort = arg.slice("--http=".length);
      if (rawPort) {
        httpPort = assertValidPort(Number.parseInt(rawPort, 10), "--http");
      }
    } else if (arg === "--stdio") {
      transport = "stdio";
    } else if (arg === "--host" && argv[i + 1]) {
      httpHost = argv[++i]!;
    } else if (arg.startsWith("--host=")) {
      httpHost = arg.slice("--host=".length);
    } else if (arg === "--port" && argv[i + 1]) {
      httpPort = assertValidPort(Number.parseInt(argv[++i]!, 10), "--port");
    } else if (arg.startsWith("--port=")) {
      httpPort = assertValidPort(
        Number.parseInt(arg.slice("--port=".length), 10),
        "--port"
      );
    } else if (arg === "--token" && argv[i + 1]) {
      httpToken = argv[++i]!;
    } else if (arg.startsWith("--token=")) {
      httpToken = arg.slice("--token=".length);
    } else if (arg === "--help" || arg === "-h") {
      showHelp = true;
    } else {
      throw new Error(`Unknown CLI argument: ${arg}`);
    }
  }

  return { transport, httpHost, httpPort, httpToken, showHelp };
}

export function loadConfig(
  env: NodeJS.ProcessEnv = process.env
): MaltegoServerConfig {
  const homeDir = os.homedir();
  const rawTimeout = env.MALTEGO_TRANSFORM_TIMEOUT_MS
    ? Number.parseInt(env.MALTEGO_TRANSFORM_TIMEOUT_MS, 10)
    : 30_000;
  const rawMaxGraph = env.MALTEGO_MAX_GRAPH_BYTES
    ? Number.parseInt(env.MALTEGO_MAX_GRAPH_BYTES, 10)
    : 32 * 1024 * 1024;

  return {
    maltegoBin: env.MALTEGO_BIN ?? "/usr/bin/maltego",
    maltegoHome:
      env.MALTEGO_HOME ?? path.join(homeDir, ".maltego", "v4.13.0"),
    workspaceDir: env.MALTEGO_WORKSPACE_DIR ?? process.cwd(),
    pythonBin: env.MALTEGO_PYTHON_BIN ?? "python3",
    transformTimeoutMs: assertPositiveInt(
      rawTimeout,
      "MALTEGO_TRANSFORM_TIMEOUT_MS"
    ),
    maxGraphBytes: assertPositiveInt(rawMaxGraph, "MALTEGO_MAX_GRAPH_BYTES"),
    allowExternalTransforms: env.MALTEGO_ALLOW_EXTERNAL_TRANSFORMS === "true",
  };
}

export function createServerContext(
  config: MaltegoServerConfig = loadConfig()
): MaltegoServerContext {
  return {
    config,
    startedAt: new Date().toISOString(),
  };
}

// ── MCP Server factory ────────────────────────────────────────────────────────

function isRawMcpToolResponse(value: unknown): value is McpToolRawResponse {
  if (value === null || typeof value !== "object") return false;
  const candidate = value as { content?: unknown };
  if (!Array.isArray(candidate.content)) return false;
  return candidate.content.every(
    (entry) =>
      entry !== null &&
      typeof entry === "object" &&
      (entry as { type?: unknown }).type === "text" &&
      typeof (entry as { text?: unknown }).text === "string"
  );
}

export function createMcpServer(
  context: MaltegoServerContext = createServerContext(),
  tools: ReadonlyArray<McpTool> = ALL_TOOLS
): Server {
  const toolMap = new Map<string, McpTool>(tools.map((t) => [t.name, t]));

  const server = new Server(
    { name: SERVER_NAME, version: SERVER_VERSION },
    {
      capabilities: {
        tools: {},
      },
    }
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: tools.map((tool) => ({
      name: tool.name,
      description: tool.description,
      inputSchema: tool.inputSchema,
    })),
  }));

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const { name, arguments: args } = request.params;
    const tool = toolMap.get(name);
    if (!tool) {
      const available =
        toolMap.size > 0 ? [...toolMap.keys()].join(", ") : "(none)";
      throw new McpError(
        ErrorCode.MethodNotFound,
        `Unknown tool: ${name}. Available tools: ${available}`
      );
    }

    logInfo(`Calling tool: ${name}`);

    try {
      const safeArgs: Record<string, unknown> =
        args && typeof args === "object" && !Array.isArray(args)
          ? (args as Record<string, unknown>)
          : {};

      const requiredKeys = Array.isArray(tool.inputSchema.required)
        ? tool.inputSchema.required
        : [];
      for (const key of requiredKeys) {
        if (
          typeof key === "string" &&
          (safeArgs[key] === undefined || safeArgs[key] === null)
        ) {
          throw new Error(`Missing required parameter: ${key}`);
        }
      }

      const result = await tool.handler(safeArgs, context);

      if (isRawMcpToolResponse(result)) {
        return {
          content: result.content.map((item) => {
            const bounded = boundToolPayloadForTransport(item.text);
            return { type: "text", text: bounded.text };
          }),
          ...(result.isError !== undefined ? { isError: result.isError } : {}),
        };
      }

      const wrapped = boundToolPayloadForTransport(result);
      if (wrapped.truncated) {
        logWarn(
          `Tool ${name} output truncated from ${wrapped.originalBytes} bytes to fit MCP transport limit`
        );
      }

      return {
        content: [
          {
            type: "text",
            text: wrapped.text,
          },
        ],
      };
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      logError(`Tool ${name} failed: ${message}`);

      return {
        content: [
          {
            type: "text",
            text: `Error executing ${name}: ${message}`,
          },
        ],
        isError: true,
      };
    }
  });

  server.onerror = (err) => {
    logError(`MCP server error: ${err.message}`);
  };

  return server;
}

// ── Streamable HTTP Transport helpers ─────────────────────────────────────────

const MAX_HTTP_BODY_BYTES = 10 * 1024 * 1024;

function readJsonBody(req: http.IncomingMessage): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    req.on("data", (chunk: Buffer) => {
      totalBytes += chunk.length;
      if (totalBytes > MAX_HTTP_BODY_BYTES) {
        req.destroy();
        reject(new Error("Request body too large"));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (!raw) {
        resolve(undefined);
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error("Invalid JSON request body"));
      }
    });
    req.on("error", reject);
  });
}

export function isValidBearerToken(
  authHeader: string | undefined,
  expectedToken: string
): boolean {
  if (!expectedToken) return true;
  if (!authHeader || !authHeader.startsWith("Bearer ")) return false;
  const provided = authHeader.slice("Bearer ".length);
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(expectedToken, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

function isInitializeMessage(body: unknown): boolean {
  if (Array.isArray(body)) {
    return body.some(
      (msg) =>
        msg !== null &&
        typeof msg === "object" &&
        (msg as { method?: unknown }).method === "initialize"
    );
  }
  return Boolean(
    body !== null &&
      typeof body === "object" &&
      (body as { method?: unknown }).method === "initialize"
  );
}

function sendJsonError(
  res: http.ServerResponse,
  status: number,
  code: number,
  message: string
): void {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(
    JSON.stringify({
      jsonrpc: "2.0",
      error: { code, message },
      id: null,
    })
  );
}

export interface RunningHttpServer {
  httpServer: http.Server;
  port: number;
  close: () => Promise<void>;
}

export async function startHttpServer(
  context: MaltegoServerContext,
  opts: CliOptions,
  tools: ReadonlyArray<McpTool> = ALL_TOOLS
): Promise<RunningHttpServer> {
  if (
    opts.httpHost !== "127.0.0.1" &&
    opts.httpHost !== "localhost" &&
    opts.httpHost !== "::1" &&
    !opts.httpToken
  ) {
    logWarn(
      `Binding Streamable HTTP to ${opts.httpHost} without MCP_HTTP_TOKEN (--token). Set a Bearer token when exposing beyond localhost.`
    );
  }

  const sessions = new Map<
    string,
    { server: Server; transport: StreamableHTTPServerTransport }
  >();

  const httpServer = http.createServer(async (req, res) => {
    const reqUrl = new URL(
      req.url ?? "/",
      `http://${opts.httpHost}:${opts.httpPort}`
    );

    if (reqUrl.pathname === "/health" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          status: "ok",
          server: SERVER_NAME,
          version: SERVER_VERSION,
          transport: "streamable-http",
          tools: tools.length,
          active_sessions: sessions.size,
        })
      );
      return;
    }

    if (reqUrl.pathname !== "/mcp") {
      sendJsonError(res, 404, -32004, "Not found. Use /mcp or /health.");
      return;
    }

    if (!isValidBearerToken(req.headers.authorization, opts.httpToken)) {
      sendJsonError(
        res,
        401,
        -32001,
        "Unauthorized: invalid or missing Bearer token"
      );
      return;
    }

    const sessionIdHeader = req.headers["mcp-session-id"];
    const sessionId = Array.isArray(sessionIdHeader)
      ? sessionIdHeader[0]
      : sessionIdHeader;

    try {
      if (req.method === "POST") {
        let parsedBody: unknown;
        try {
          parsedBody = await readJsonBody(req);
        } catch (err) {
          sendJsonError(
            res,
            400,
            -32700,
            err instanceof Error ? err.message : "Invalid request body"
          );
          return;
        }

        if (sessionId) {
          const existing = sessions.get(sessionId);
          if (!existing) {
            sendJsonError(res, 404, -32001, `Unknown session ID: ${sessionId}`);
            return;
          }
          await existing.transport.handleRequest(req, res, parsedBody);
          return;
        }

        if (!isInitializeMessage(parsedBody)) {
          sendJsonError(
            res,
            400,
            -32000,
            "Bad Request: missing mcp-session-id header for non-initialize request"
          );
          return;
        }

        const sessionServer = createMcpServer(context, tools);
        const transport = new StreamableHTTPServerTransport({
          sessionIdGenerator: () => randomUUID(),
          onsessioninitialized: (sid) => {
            sessions.set(sid, { server: sessionServer, transport });
          },
          onsessionclosed: (sid) => {
            sessions.delete(sid);
          },
        });

        transport.onclose = () => {
          if (transport.sessionId) {
            sessions.delete(transport.sessionId);
          }
        };

        await sessionServer.connect(transport);
        await transport.handleRequest(req, res, parsedBody);
        return;
      }

      if (req.method === "GET" || req.method === "DELETE") {
        if (!sessionId || !sessions.has(sessionId)) {
          sendJsonError(
            res,
            sessionId ? 404 : 400,
            -32001,
            sessionId
              ? `Unknown session ID: ${sessionId}`
              : "Missing mcp-session-id header"
          );
          return;
        }
        const existing = sessions.get(sessionId)!;
        await existing.transport.handleRequest(req, res);
        return;
      }

      res.writeHead(405, { Allow: "GET, POST, DELETE" });
      res.end();
    } catch (err) {
      logError(
        `HTTP transport error: ${err instanceof Error ? err.message : String(err)}`
      );
      if (!res.headersSent) {
        sendJsonError(res, 500, -32603, "Internal server error");
      }
    }
  });

  await new Promise<void>((resolve, reject) => {
    httpServer.once("error", reject);
    httpServer.listen(opts.httpPort, opts.httpHost, () => {
      httpServer.off("error", reject);
      resolve();
    });
  });

  const addr = httpServer.address();
  const actualPort =
    addr && typeof addr === "object" ? addr.port : opts.httpPort;

  logInfo(
    `Maltego MCP Streamable HTTP server ready – listening on http://${opts.httpHost}:${actualPort}/mcp`
  );

  const close = async () => {
    for (const { server: s, transport: t } of sessions.values()) {
      await t.close().catch(() => undefined);
      await s.close().catch(() => undefined);
    }
    sessions.clear();
    await new Promise<void>((resolve) => httpServer.close(() => resolve()));
  };

  return { httpServer, port: actualPort, close };
}

// ── Server bootstrap ──────────────────────────────────────────────────────────

export async function main(): Promise<void> {
  const cli = parseCliOptions(process.argv.slice(2));
  if (cli.showHelp) {
    process.stderr.write(
      [
        "Usage: maltego-mcp [options]",
        "",
        "Options:",
        "  --stdio             Use stdio MCP transport (default)",
        "  --http [port]       Use Streamable HTTP MCP transport (/mcp and /health)",
        "  --host <addr>       HTTP bind host (default: 127.0.0.1 or MCP_HTTP_HOST)",
        "  --port <port>       HTTP listen port (default: 3000 or MCP_HTTP_PORT)",
        "  --token <secret>    Require Authorization: Bearer <secret> on HTTP mode",
        "  -h, --help          Show this help message",
        "",
      ].join("\n")
    );
    process.exit(0);
  }

  const config = loadConfig();
  const context = createServerContext(config);

  logInfo(
    `Maltego MCP starting – bin=${config.maltegoBin}, home=${config.maltegoHome}, tools=${ALL_TOOLS.length}`
  );

  if (cli.transport === "http") {
    const running = await startHttpServer(context, cli);
    const shutdown = async () => {
      logInfo("Shutting down Maltego MCP HTTP server…");
      await running.close();
      process.exit(0);
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
    return;
  }

  const server = createMcpServer(context);

  const shutdownStdio = async () => {
    logInfo("Shutting down Maltego MCP stdio server…");
    await server.close();
    process.exit(0);
  };
  process.on("SIGINT", shutdownStdio);
  process.on("SIGTERM", shutdownStdio);

  const transport = new StdioServerTransport();
  await server.connect(transport);
  logInfo("Maltego MCP server ready – listening on stdio");
}

function isMainEntrypoint(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    const resolvedEntry = realpathSync(entry);
    return import.meta.url === pathToFileURL(resolvedEntry).href;
  } catch {
    return import.meta.url === pathToFileURL(path.resolve(entry)).href;
  }
}

if (isMainEntrypoint()) {
  main().catch((err) => {
    logError(`Fatal: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  });
}
