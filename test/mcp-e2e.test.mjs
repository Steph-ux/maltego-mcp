import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs/promises";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

import { DEFAULT_MAX_TRANSPORT_BYTES } from "../dist/utils/validation.js";
import {
  ALL_TOOLS,
  createServerContext,
  loadConfig,
  startHttpServer,
} from "../dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");

const EXPECTED_TOOLS = [
  // mtgx (8)
  "mtgx_inspect",
  "mtgx_create",
  "mtgx_add_entities",
  "mtgx_add_links",
  "mtgx_query_graph",
  "mtgx_update_entity",
  "mtgx_remove_entities",
  "mtgx_export_graphml",
  // entities (5)
  "entity_list_types",
  "entity_get_schema",
  "entity_build",
  "entity_parse_xml",
  "entity_create_definition",
  // transforms (7)
  "transform_run_local",
  "transform_list_local",
  "transform_discover_tds",
  "transform_run_tds",
  "transform_build_request",
  "transform_parse_response",
  "transform_create_local_template",
  // osint (5)
  "osint_domain_to_dns",
  "osint_ip_analyze",
  "osint_website_and_tls",
  "osint_extract_entities",
  "osint_run_pipeline",
  // desktop (6)
  "maltego_environment_info",
  "maltego_list_servers_and_machines",
  "maltego_parse_machine",
  "maltego_create_machine",
  "maltego_automation_push",
  "maltego_cli_launch",
];

const cleanups = [];
afterEach(async () => {
  while (cleanups.length > 0) {
    const fn = cleanups.pop();
    await fn();
  }
});

async function makeTempDir(prefix) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  cleanups.push(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });
  return dir;
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

async function spawnStdioServer(envOverrides = {}) {
  const proc = spawn("node", ["dist/index.js"], {
    cwd: PROJECT_ROOT,
    env: { ...process.env, ...envOverrides },
    stdio: ["pipe", "pipe", "pipe"],
  });
  cleanups.push(async () => {
    if (!proc.killed) {
      proc.kill("SIGTERM");
    }
  });

  let stdoutBuf = "";
  let stderrBuf = "";
  const pending = new Map();
  let nextId = 1;

  proc.stdout.on("data", (chunk) => {
    stdoutBuf += chunk.toString("utf8");
    const lines = stdoutBuf.split("\n");
    stdoutBuf = lines.pop() ?? "";
    for (const line of lines) {
      if (!line.trim()) continue;
      const msg = JSON.parse(line);
      if (msg.id !== undefined && pending.has(msg.id)) {
        pending.get(msg.id)(msg);
        pending.delete(msg.id);
      }
    }
  });
  proc.stderr.on("data", (chunk) => {
    stderrBuf += chunk.toString("utf8");
  });

  const rpc = (method, params) => {
    const id = nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(
        () =>
          reject(
            new Error(
              `Stdio RPC timeout for ${method} (id=${id}). stderr=${stderrBuf}`
            )
          ),
        10_000
      );
      pending.set(id, (msg) => {
        clearTimeout(timer);
        resolve(msg);
      });
      proc.stdin.write(
        JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n"
      );
    });
  };

  const initResp = await rpc("initialize", {
    protocolVersion: "2024-11-05",
    capabilities: {},
    clientInfo: { name: "maltego-e2e-stdio", version: "0.1.0" },
  });

  return { proc, rpc, initResp, getStderr: () => stderrBuf };
}

async function spawnHttpServer(port, token, envOverrides = {}) {
  const proc = spawn(
    "node",
    ["dist/index.js", "--http", String(port), "--token", token],
    {
      cwd: PROJECT_ROOT,
      env: { ...process.env, ...envOverrides },
      stdio: ["ignore", "pipe", "pipe"],
    }
  );
  cleanups.push(async () => {
    if (!proc.killed) {
      proc.kill("SIGTERM");
    }
  });

  let stderrBuf = "";
  proc.stderr.on("data", (chunk) => {
    stderrBuf += chunk.toString("utf8");
  });

  const baseUrl = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline) {
    if (proc.exitCode !== null) {
      throw new Error(
        `HTTP server exited early (${proc.exitCode}): ${stderrBuf}`
      );
    }
    try {
      const res = await fetch(`${baseUrl}/health`);
      if (res.ok) {
        return { proc, baseUrl, getStderr: () => stderrBuf };
      }
    } catch {
      // Wait for socket bind
    }
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`HTTP server did not become healthy in time: ${stderrBuf}`);
}

function parseToolJson(callResp) {
  assert.ok(
    !callResp.result?.isError,
    `Expected tool success, got error: ${JSON.stringify(callResp)}`
  );
  return JSON.parse(callResp.result.content[0].text);
}

describe("MCP Server End-to-End Integration (stdio & Streamable HTTP)", () => {
  it("registers all 31 unique tools with valid schemas", () => {
    assert.equal(ALL_TOOLS.length, 31);
    const names = ALL_TOOLS.map((t) => t.name);
    assert.equal(new Set(names).size, 31);
    for (const expected of EXPECTED_TOOLS) {
      assert.ok(names.includes(expected), `Missing registered tool: ${expected}`);
    }
  });

  it("runs full stdio JSON-RPC workflow across all 5 modules and enforces error handling", async () => {
    const workDir = await makeTempDir("maltego-e2e-stdio-");
    const { rpc, initResp } = await spawnStdioServer({
      MALTEGO_WORKSPACE_DIR: workDir,
    });

    assert.equal(initResp.result.serverInfo.name, "maltego-mcp");

    const listResp = await rpc("tools/list", {});
    const toolNames = listResp.result.tools.map((t) => t.name);
    assert.equal(toolNames.length, 31);
    for (const expected of EXPECTED_TOOLS) {
      assert.ok(toolNames.includes(expected), `tools/list missing ${expected}`);
    }

    // 1. entities module: entity_build
    const entityBuilt = parseToolJson(
      await rpc("tools/call", {
        name: "entity_build",
        arguments: {
          type: "maltego.Domain",
          value: "example.com",
          format: "all",
        },
      })
    );
    assert.equal(entityBuilt.entity.type, "maltego.Domain");
    assert.equal(entityBuilt.entity.value, "example.com");
    assert.match(entityBuilt.transformXml, /<Entity Type="maltego\.Domain">/);
    assert.match(entityBuilt.graphmlXml, /<mtg:MaltegoEntity/);

    // 2. mtgx module: mtgx_create -> mtgx_inspect -> mtgx_export_graphml
    const created = parseToolJson(
      await rpc("tools/call", {
        name: "mtgx_create",
        arguments: {
          path: "case.mtgx",
          metadata: { name: "E2E Case", author: "e2e" },
          entities: [
            { id: "d1", type: "maltego.Domain", value: "example.com" },
            { id: "ip1", type: "maltego.IPv4Address", value: "93.184.216.34" },
          ],
          links: [{ sourceId: "d1", targetId: "ip1", label: "A" }],
        },
      })
    );
    assert.equal(created.created, true);
    assert.equal(created.entityCount, 2);
    assert.equal(created.linkCount, 1);

    const inspected = parseToolJson(
      await rpc("tools/call", {
        name: "mtgx_inspect",
        arguments: { path: "case.mtgx" },
      })
    );
    assert.equal(inspected.summary.entityCount, 2);
    assert.equal(inspected.summary.linkCount, 1);

    const exported = parseToolJson(
      await rpc("tools/call", {
        name: "mtgx_export_graphml",
        arguments: { path: "case.mtgx", format: "graphml" },
      })
    );
    assert.match(exported.content, /<graphml/);
    assert.match(exported.content, /example\.com/);

    // 3. transforms module: transform_run_local
    const transformScript = path.join(workDir, "echo_transform.mjs");
    await fs.writeFile(
      transformScript,
      [
        "const val = process.argv[2] ?? '';",
        "process.stdout.write(",
        "  `<MaltegoMessage><MaltegoTransformResponseMessage><Entities>` +",
        "  `<Entity Type=\"maltego.DNSName\"><Value>www.${val}</Value><Weight>100</Weight></Entity>` +",
        "  `</Entities></MaltegoTransformResponseMessage></MaltegoMessage>`",
        ");",
      ].join("\n"),
      "utf8"
    );

    const localTx = parseToolJson(
      await rpc("tools/call", {
        name: "transform_run_local",
        arguments: {
          command: process.execPath,
          parameters: [transformScript],
          entity_type: "maltego.Domain",
          entity_value: "example.com",
        },
      })
    );
    assert.equal(localTx.exitCode, 0);
    assert.equal(localTx.parsed.entities.length, 1);
    assert.equal(localTx.parsed.entities[0].value, "www.example.com");

    // 4. osint module: osint_extract_entities
    const extracted = parseToolJson(
      await rpc("tools/call", {
        name: "osint_extract_entities",
        arguments: {
          text: "Contact sec@example.org or visit https://portal.example.org/login from 10.20.30.40",
          source_label: "Incident Note",
        },
      })
    );
    const extractedTypes = new Set(extracted.graph.entities.map((e) => e.type));
    assert.ok(extractedTypes.has("maltego.EmailAddress"));
    assert.ok(extractedTypes.has("maltego.URL"));
    assert.ok(extractedTypes.has("maltego.IPv4Address"));

    // 5. desktop module: maltego_environment_info
    const envInfo = parseToolJson(
      await rpc("tools/call", {
        name: "maltego_environment_info",
        arguments: { log_tail_lines: 5, include_jvm_version: false },
      })
    );
    assert.ok("binary" in envInfo);
    assert.ok("maltegoHome" in envInfo);
    assert.ok(Array.isArray(envInfo.securityExclusions));

    // Error handling: invalid args -> isError: true
    const invalidRes = await rpc("tools/call", {
      name: "mtgx_inspect",
      arguments: { path: "../../etc/passwd" },
    });
    assert.equal(invalidRes.result.isError, true);
    assert.match(invalidRes.result.content[0].text, /Error executing mtgx_inspect/);

    // Error handling: unknown tool -> JSON-RPC MethodNotFound (-32601)
    const unknownRes = await rpc("tools/call", {
      name: "does_not_exist",
      arguments: {},
    });
    assert.equal(unknownRes.error.code, -32601);
  });

  it("runs Streamable HTTP (--http) with Bearer auth and bounds >4 MiB tool payloads", async () => {
    const workDir = await makeTempDir("maltego-e2e-http-");
    const port = await getFreePort();
    const token = "e2e-secret-bearer-token";

    const { baseUrl } = await spawnHttpServer(port, token, {
      MALTEGO_WORKSPACE_DIR: workDir,
    });

    const healthRes = await fetch(`${baseUrl}/health`);
    assert.equal(healthRes.status, 200);
    const health = await healthRes.json();
    assert.equal(health.status, "ok");
    assert.equal(health.server, "maltego-mcp");
    assert.equal(health.tools, 31);

    // Missing or wrong Bearer token -> 401
    const noAuth = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
    });
    assert.equal(noAuth.status, 401);

    const badAuth = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer wrong-token",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
    });
    assert.equal(badAuth.status, 401);

    // Valid Streamable HTTP MCP session
    const transport = new StreamableHTTPClientTransport(
      new URL(`${baseUrl}/mcp`),
      {
        requestInit: {
          headers: { Authorization: `Bearer ${token}` },
        },
      }
    );
    const client = new Client(
      { name: "maltego-e2e-http", version: "0.1.0" },
      { capabilities: {} }
    );
    await client.connect(transport);
    cleanups.push(async () => {
      await transport.close().catch(() => undefined);
      await client.close().catch(() => undefined);
    });

    const listed = await client.listTools();
    assert.equal(listed.tools.length, 31);

    const built = await client.callTool({
      name: "entity_build",
      arguments: { type: "maltego.IPv4Address", value: "127.0.0.1" },
    });
    assert.equal(JSON.parse(built.content[0].text).entity.value, "127.0.0.1");

    const badCall = await client.callTool({
      name: "osint_ip_analyze",
      arguments: { ip: "999.999.999.999" },
    });
    assert.equal(badCall.isError, true);

    // Verify >4 MiB tool response bounding over Streamable HTTP transport
    const ctx = createServerContext(loadConfig({ MALTEGO_WORKSPACE_DIR: workDir }));
    const boundedServer = await startHttpServer(
      ctx,
      {
        transport: "http",
        httpHost: "127.0.0.1",
        httpPort: 0,
        httpToken: token,
        showHelp: false,
      },
      [
        {
          name: "oversized_payload_probe",
          description: "Returns > 4 MiB string",
          inputSchema: { type: "object", properties: {} },
          handler: async () => "X".repeat(DEFAULT_MAX_TRANSPORT_BYTES + 100_000),
        },
      ]
    );
    cleanups.push(() => boundedServer.close());

    const probeTransport = new StreamableHTTPClientTransport(
      new URL(`http://127.0.0.1:${boundedServer.port}/mcp`),
      {
        requestInit: {
          headers: { Authorization: `Bearer ${token}` },
        },
      }
    );
    const probeClient = new Client(
      { name: "maltego-size-probe", version: "0.1.0" },
      { capabilities: {} }
    );
    await probeClient.connect(probeTransport);
    cleanups.push(async () => {
      await probeTransport.close().catch(() => undefined);
      await probeClient.close().catch(() => undefined);
    });

    const probeRes = await probeClient.callTool({
      name: "oversized_payload_probe",
      arguments: {},
    });
    const probeText = probeRes.content[0].text;
    assert.ok(Buffer.byteLength(probeText, "utf8") <= DEFAULT_MAX_TRANSPORT_BYTES);
    assert.match(probeText, /Truncated from/);
  });
});
