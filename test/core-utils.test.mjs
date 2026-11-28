import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");
const DIST_DIR = process.env.MALTEGO_TEST_DIST
  ? path.resolve(__dirname, process.env.MALTEGO_TEST_DIST)
  : path.resolve(PROJECT_ROOT, "dist");

const distImport = (rel) => import(pathToFileURL(path.join(DIST_DIR, rel)).href);

const {
  XmlParseError,
  XmlSecurityError,
  buildXml,
  decodeXmlEntities,
  escapeXmlAttr,
  escapeXmlText,
  findChildElement,
  findChildElements,
  getElementText,
  parseXml,
  parseXmlElement,
  wrapCdata,
  xmlCdata,
  xmlElement,
} = await distImport("utils/xml.js");
const {
  DEFAULT_MAX_TRANSPORT_BYTES,
  assertNonEmptyString,
  assertNonNegativeInt,
  assertPositiveInt,
  assertSafeId,
  assertSafePath,
  assertValidDomain,
  assertValidEmail,
  assertValidHttpUrl,
  assertValidIpv4,
  assertValidPort,
  boundToolPayloadForTransport,
} = await distImport("utils/validation.js");
const {
  collectRegisteredTools,
  createMcpServer,
  createServerContext,
  isValidBearerToken,
  loadConfig,
  parseCliOptions,
  startHttpServer,
} = await distImport("index.js");

const cleanups = [];
afterEach(async () => {
  while (cleanups.length > 0) {
    const fn = cleanups.pop();
    await fn();
  }
});

describe("xml.ts – strict XML parser and builder", () => {
  it("round-trips XML declaration, attributes, entities, comments, and CDATA", () => {
    const original = xmlElement(
      "MaltegoMessage",
      { version: "1.0", note: 'a&b "quoted" \'single\'\nline2\ttab' },
      [
        xmlElement("MaltegoTransformResponseMessage", {}, [
          xmlElement("Entities", {}, [
            xmlElement(
              "Entity",
              { Type: "maltego.Domain" },
              [
                xmlElement("Value", {}, ["example.com"]),
                xmlElement("Weight", {}, ["100"]),
                xmlElement("AdditionalFields", {}, [
                  xmlElement(
                    "Field",
                    { Name: "notes", DisplayName: "Notes" },
                    [xmlCdata("<tag> & ]]> raw payload")]
                  ),
                ]),
              ]
            ),
          ]),
        ]),
      ]
    );

    const serialized = buildXml(
      {
        declaration: { version: "1.0", encoding: "UTF-8" },
        root: original,
      },
      { includeDeclaration: true }
    );

    const parsed = parseXml(serialized);
    assert.deepEqual(parsed.declaration, { version: "1.0", encoding: "UTF-8" });
    assert.equal(parsed.root.name, "MaltegoMessage");
    assert.equal(
      parsed.root.attributes.note,
      'a&b "quoted" \'single\'\nline2\ttab'
    );

    const resp = findChildElement(parsed.root, "MaltegoTransformResponseMessage");
    assert.ok(resp);
    const entities = findChildElement(resp, "Entities");
    assert.ok(entities);
    const entityList = findChildElements(entities, "Entity");
    assert.equal(entityList.length, 1);
    assert.equal(entityList[0].attributes.Type, "maltego.Domain");

    const valueEl = findChildElement(entityList[0], "Value");
    assert.equal(getElementText(valueEl), "example.com");

    const fieldsEl = findChildElement(entityList[0], "AdditionalFields");
    const fieldEl = findChildElement(fieldsEl, "Field");
    assert.equal(getElementText(fieldEl), "<tag> & ]]> raw payload");

    // Re-serialize compactly and verify identical XML string
    const reserialized = buildXml(parsed, { includeDeclaration: true });
    assert.equal(reserialized, serialized);
  });

  it("pretty-prints element-only trees without corrupting mixed/CDATA nodes", () => {
    const doc = parseXml(
      '<!-- header --><Root><A k="1">text &amp; &#x41;&#66;</A><B/></Root>'
    );
    const pretty = buildXml(doc, { indent: 2, includeDeclaration: true });
    const reparsed = parseXml(pretty);
    assert.equal(
      getElementText(findChildElement(reparsed.root, "A")),
      "text & AB"
    );
    assert.equal(findChildElement(reparsed.root, "B").children.length, 0);
  });

  it("escapes and wraps CDATA safely", () => {
    assert.equal(escapeXmlText("a < b & c > d"), "a &lt; b &amp; c &gt; d");
    assert.equal(
      escapeXmlAttr(`"'\t\n\r&<>`),
      "&quot;&apos;&#x9;&#xA;&#xD;&amp;&lt;&gt;"
    );
    assert.equal(
      wrapCdata("before]]>after"),
      "<![CDATA[before]]]]><![CDATA[>after]]>"
    );
    assert.equal(decodeXmlEntities("&amp;lt;"), "&lt;");
  });

  it("rejects XXE, DOCTYPE, billion laughs, and undefined entities", () => {
    const xxe =
      '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>';
    assert.throws(() => parseXml(xxe), XmlSecurityError);

    const billionLaughs =
      '<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]><lolz>&lol2;</lolz>';
    assert.throws(() => parseXml(billionLaughs), XmlSecurityError);

    assert.throws(
      () => parseXml("<root>&customEntity;</root>"),
      XmlSecurityError
    );
  });

  it("rejects malformed XML and enforces depth/node/size bounds", () => {
    assert.throws(() => parseXml("<a><b></a></b>"), XmlParseError);
    assert.throws(() => parseXml("<a><b></a>"), XmlParseError);
    assert.throws(() => parseXml("<a x='1' x='2'/>"), XmlParseError);
    assert.throws(() => parseXml("<a x='<'/>"), XmlParseError);
    assert.throws(() => parseXml("<a/><b/>"), XmlParseError);
    assert.throws(() => parseXml("   "), XmlParseError);
    assert.throws(() => parseXml('<a __proto__="1"/>'), XmlSecurityError);
    assert.throws(() => parseXml("<a><b/></a>", { maxDepth: 1 }), XmlSecurityError);
    assert.throws(
      () => parseXml("<a><b/><c/></a>", { maxNodes: 2 }),
      XmlSecurityError
    );
    assert.throws(
      () => parseXml("<a>hello</a>", { maxInputBytes: 5 }),
      XmlSecurityError
    );

    // Reject illegal XML 1.0 control chars inside text nodes and CDATA sections
    for (const ch of ["\x00", "\x01", "\x08", "\x0b", "\x0c", "\x1f"]) {
      assert.throws(() => parseXml(`<root>${ch}</root>`), XmlParseError);
      assert.throws(
        () => parseXml(`<root><![CDATA[${ch}]]></root>`),
        XmlParseError
      );
    }
    const allowedWs = parseXml("<root>\t\n\r<![CDATA[\t\n\r]]></root>");
    assert.equal(getElementText(allowedWs.root), "\t\n\n\t\n\n");

    const el = parseXmlElement("<Empty/>");
    assert.equal(el.name, "Empty");
  });
});

describe("validation.ts – strict validators and transport bounding", () => {
  it("validates positive and non-negative integers and ports", () => {
    assert.equal(assertPositiveInt(1, "limit"), 1);
    assert.equal(assertPositiveInt(undefined, "limit", 10), 10);
    assert.throws(() => assertPositiveInt(0, "limit"), /positive integer/);
    assert.throws(() => assertPositiveInt(-3, "limit"), /positive integer/);
    assert.throws(() => assertPositiveInt(1.5, "limit"), /positive integer/);
    assert.throws(() => assertPositiveInt(undefined, "limit"), /Missing/);

    assert.equal(assertNonNegativeInt(0, "offset"), 0);
    assert.equal(assertNonNegativeInt(undefined, "offset", 5), 5);
    assert.throws(() => assertNonNegativeInt(-1, "offset"), /non-negative/);

    assert.equal(assertValidPort(8080), 8080);
    assert.throws(() => assertValidPort(0), /1 and 65535/);
    assert.throws(() => assertValidPort(65536), /1 and 65535/);
  });

  it("validates safe IDs, paths, URLs, domains, IPv4s, and emails", () => {
    assert.equal(assertNonEmptyString("  hello  ", "name"), "hello");
    assert.throws(() => assertNonEmptyString("   ", "name"), /non-empty/);
    assert.throws(() => assertNonEmptyString("a\x00b", "name"), /control/);

    assert.equal(assertSafeId("maltego.Domain:1_a-b"), "maltego.Domain:1_a-b");
    assert.throws(() => assertSafeId("../evil"), /Invalid id/);
    assert.throws(() => assertSafeId("a/b"), /Invalid id/);

    const base = "/tmp/maltego-work";
    assert.equal(
      assertSafePath("graphs/case1.mtgx", {
        baseDir: base,
        allowedExtensions: [".mtgx"],
      }),
      path.resolve(base, "graphs/case1.mtgx")
    );
    assert.throws(
      () => assertSafePath("../../etc/passwd", { baseDir: base }),
      /escapes base directory/
    );
    assert.throws(
      () =>
        assertSafePath("graphs/case1.txt", {
          baseDir: base,
          allowedExtensions: [".mtgx"],
        }),
      /extension/
    );
    assert.throws(() => assertSafePath("foo/../bar"), /traversal/);
    assert.throws(() => assertSafePath("foo\0bar"), /null byte/);

    // Symlink escape containment check in assertSafePath
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "maltego-safe-path-"));
    cleanups.push(async () => {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    });
    const insideBase = path.join(tmpRoot, "workspace");
    const outsideDir = path.join(tmpRoot, "outside");
    fs.mkdirSync(path.join(insideBase, "real-sub"), { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.writeFileSync(path.join(outsideDir, "secret.mtgx"), "secret");
    fs.symlinkSync(outsideDir, path.join(insideBase, "symdir"));
    fs.symlinkSync(
      path.join(outsideDir, "dangling-target.mtgx"),
      path.join(insideBase, "dangling.mtgx")
    );
    fs.symlinkSync(
      path.join(insideBase, "real-sub"),
      path.join(insideBase, "internal-link")
    );

    assert.throws(
      () =>
        assertSafePath("symdir/secret.mtgx", {
          baseDir: insideBase,
          allowedExtensions: [".mtgx"],
        }),
      /symbolic link/
    );
    assert.throws(
      () =>
        assertSafePath("symdir/new-file.mtgx", {
          baseDir: insideBase,
          allowedExtensions: [".mtgx"],
        }),
      /symbolic link/
    );
    assert.throws(
      () =>
        assertSafePath("dangling.mtgx", {
          baseDir: insideBase,
          allowedExtensions: [".mtgx"],
        }),
      /symbolic link/
    );
    assert.equal(
      assertSafePath("internal-link/ok.mtgx", {
        baseDir: insideBase,
        allowedExtensions: [".mtgx"],
      }),
      path.resolve(insideBase, "internal-link/ok.mtgx")
    );
    // Shared symlinked root prefix between baseDir and target is allowed
    const symBase = path.join(tmpRoot, "workspace-alias");
    fs.symlinkSync(insideBase, symBase);
    assert.equal(
      assertSafePath("real-sub/ok.mtgx", {
        baseDir: symBase,
        allowedExtensions: [".mtgx"],
      }),
      path.resolve(symBase, "real-sub/ok.mtgx")
    );

    assert.equal(
      assertValidHttpUrl("https://tds.example.com:8443/run"),
      "https://tds.example.com:8443/run"
    );
    assert.throws(() => assertValidHttpUrl("file:///etc/passwd"), /http:\/\//);
    assert.throws(() => assertValidHttpUrl("http://bad host/"), /whitespace/);

    assert.equal(assertValidDomain("Sub.Example.COM."), "sub.example.com");
    assert.equal(assertValidDomain("xn--bcher-kva.example"), "xn--bcher-kva.example");
    assert.throws(() => assertValidDomain("localhost"), /two labels/);
    assert.throws(() => assertValidDomain("127.0.0.1"), /numeric/);

    assert.equal(assertValidIpv4("192.168.0.1"), "192.168.0.1");
    assert.throws(() => assertValidIpv4("192.168.01.1"), /octet/);
    assert.throws(() => assertValidIpv4("256.0.0.1"), /out of range/);

    assert.equal(
      assertValidEmail("Analyst@Sub.Example.COM"),
      "Analyst@sub.example.com"
    );
    assert.throws(() => assertValidEmail("bad@localhost"), /two labels/);
  });

  it("bounds string and object payloads strictly <= maxBytes (default 4 MiB)", () => {
    assert.equal(DEFAULT_MAX_TRANSPORT_BYTES, 4 * 1024 * 1024);

    const small = boundToolPayloadForTransport({ ok: true });
    assert.equal(small.truncated, false);

    // Multi-byte UTF-8 string truncation
    const emojiStr = "🔍".repeat(1500);
    const boundedStr = boundToolPayloadForTransport(emojiStr, 512);
    assert.equal(boundedStr.truncated, true);
    assert.ok(Buffer.byteLength(boundedStr.text, "utf8") <= 512);

    // Large object payload > 4 MiB
    const bigEntities = Array.from({ length: 6000 }, (_, i) => ({
      id: `e-${i}`,
      type: "maltego.Domain",
      value: `host-${i}-` + "x".repeat(800),
    }));
    const boundedObj = boundToolPayloadForTransport({ entities: bigEntities });
    assert.equal(boundedObj.truncated, true);
    assert.ok(
      Buffer.byteLength(boundedObj.text, "utf8") <= DEFAULT_MAX_TRANSPORT_BYTES
    );
    const parsed = JSON.parse(boundedObj.text);
    assert.equal(parsed.truncated, true);
  });
});

describe("index.ts – CLI, auth, Streamable HTTP, and stdio smoke tests", () => {
  it("parses CLI options and validates Bearer tokens", () => {
    const cli1 = parseCliOptions(["--http", "4123", "--token", "s3cr3t"], {});
    assert.equal(cli1.transport, "http");
    assert.equal(cli1.httpPort, 4123);
    assert.equal(cli1.httpToken, "s3cr3t");

    const cli2 = parseCliOptions(["--http", "--port=4222", "--host=0.0.0.0"], {});
    assert.equal(cli2.transport, "http");
    assert.equal(cli2.httpPort, 4222);
    assert.equal(cli2.httpHost, "0.0.0.0");

    assert.throws(() => parseCliOptions(["--bogus"], {}), /Unknown CLI/);

    assert.equal(isValidBearerToken(undefined, ""), true);
    assert.equal(isValidBearerToken(undefined, "secret"), false);
    assert.equal(isValidBearerToken("Basic secret", "secret"), false);
    assert.equal(isValidBearerToken("Bearer wrong", "secret"), false);
    assert.equal(isValidBearerToken("Bearer secret", "secret"), true);

    assert.throws(
      () =>
        collectRegisteredTools([
          [
            {
              name: "dup",
              description: "a",
              inputSchema: { type: "object" },
              handler: async () => ({}),
            },
            {
              name: "dup",
              description: "b",
              inputSchema: { type: "object" },
              handler: async () => ({}),
            },
          ],
        ]),
      /Duplicate MCP tool/
    );
  });

  it("enforces Bearer auth on Streamable HTTP, serves /health, and bounds tool output", async () => {
    const ctx = createServerContext(loadConfig({}));
    const mockTools = [
      {
        name: "echo_test",
        description: "Echo input",
        inputSchema: {
          type: "object",
          properties: { value: { type: "string" } },
          required: ["value"],
        },
        handler: async (args) => ({ echoed: args.value }),
      },
      {
        name: "huge_test",
        description: "Return > 4 MiB payload",
        inputSchema: { type: "object", properties: {} },
        handler: async () => "A".repeat(4 * 1024 * 1024 + 50_000),
      },
    ];

    const running = await startHttpServer(
      ctx,
      {
        transport: "http",
        httpHost: "127.0.0.1",
        httpPort: 0,
        httpToken: "test-bearer-token",
        showHelp: false,
      },
      mockTools
    );
    cleanups.push(() => running.close());

    const baseUrl = `http://127.0.0.1:${running.port}`;

    // /health is open and reports tool count
    const healthRes = await fetch(`${baseUrl}/health`);
    assert.equal(healthRes.status, 200);
    const healthJson = await healthRes.json();
    assert.equal(healthJson.status, "ok");
    assert.equal(healthJson.server, "maltego-mcp");
    assert.equal(healthJson.tools, 2);

    // /mcp without token or with wrong token returns 401
    const unauthRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
    });
    assert.equal(unauthRes.status, 401);

    const wrongRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer wrong-token",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
    });
    assert.equal(wrongRes.status, 401);

    // Authorized MCP client over StreamableHTTPClientTransport
    const transport = new StreamableHTTPClientTransport(
      new URL(`${baseUrl}/mcp`),
      {
        requestInit: {
          headers: { Authorization: "Bearer test-bearer-token" },
        },
      }
    );
    const client = new Client(
      { name: "maltego-test-client", version: "0.1.0" },
      { capabilities: {} }
    );
    await client.connect(transport);
    cleanups.push(async () => {
      await transport.close().catch(() => undefined);
      await client.close().catch(() => undefined);
    });

    const listed = await client.listTools();
    assert.deepEqual(
      listed.tools.map((t) => t.name),
      ["echo_test", "huge_test"]
    );

    const echoRes = await client.callTool({
      name: "echo_test",
      arguments: { value: "maltego" },
    });
    assert.equal(JSON.parse(echoRes.content[0].text).echoed, "maltego");

    const hugeRes = await client.callTool({
      name: "huge_test",
      arguments: {},
    });
    const hugeText = hugeRes.content[0].text;
    assert.ok(Buffer.byteLength(hugeText, "utf8") <= DEFAULT_MAX_TRANSPORT_BYTES);
    assert.match(hugeText, /Truncated from/);
  });

  it("boots dist/index.js over stdio and handles initialize, tools/list, and unknown tools", async () => {
    const proc = spawn("node", [path.join(DIST_DIR, "index.js")], {
      cwd: PROJECT_ROOT,
      stdio: ["pipe", "pipe", "pipe"],
    });
    cleanups.push(async () => {
      if (!proc.killed) proc.kill("SIGTERM");
    });

    let stdoutBuf = "";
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

    const rpc = (method, params) => {
      const id = nextId++;
      return new Promise((resolve, reject) => {
        const timer = setTimeout(
          () => reject(new Error(`Stdio RPC timeout for ${method}`)),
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
      clientInfo: { name: "stdio-smoke", version: "0.1.0" },
    });
    assert.equal(initResp.result.serverInfo.name, "maltego-mcp");

    const listResp = await rpc("tools/list", {});
    assert.ok(Array.isArray(listResp.result.tools));
    assert.ok(listResp.result.tools.length > 0);

    const callResp = await rpc("tools/call", {
      name: "nonexistent_tool",
      arguments: {},
    });
    assert.equal(callResp.error.code, -32601);
  });
});
