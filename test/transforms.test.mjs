import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { gzipSync } from "node:zlib";

const DIST = process.env.MALTEGO_TEST_DIST || "../dist";

const {
  TRANSFORM_TOOLS,
  assertTransformUrlAllowed,
  buildLocalTransformArgv,
  buildMaltegoV2RequestXml,
  buildMaltegoV3RequestJson,
  escapeLocalTransformFieldPart,
  isLocalhostUrl,
  parseLocalTransformParams,
  parseMaltegoV2DiscoveryXml,
  parseMaltegoV3ResponseJson,
  parseMaltegoXmlResponse,
  serializeLocalTransformFields,
  unescapeLocalTransformFieldPart,
} = await import(`${DIST}/modules/transforms.js`);
const { readMtgxFile } = await import(`${DIST}/modules/mtgx.js`);

const cleanups = [];
afterEach(async () => {
  while (cleanups.length > 0) {
    const fn = cleanups.pop();
    await fn();
  }
});

function getTool(name) {
  const tool = TRANSFORM_TOOLS.find((t) => t.name === name);
  assert.ok(tool, `Expected tool ${name} to be exported`);
  return tool;
}

function makeContext(overrides = {}) {
  return {
    startedAt: new Date().toISOString(),
    config: {
      maltegoBin: "/usr/bin/maltego",
      maltegoHome: path.join(os.homedir(), ".maltego", "v4.13.0"),
      workspaceDir: process.cwd(),
      pythonBin: "python3",
      transformTimeoutMs: 5000,
      maxGraphBytes: 32 * 1024 * 1024,
      allowExternalTransforms: false,
      ...overrides,
    },
  };
}

async function makeTempDir(prefix = "maltego-transforms-test-") {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  cleanups.push(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });
  return dir;
}

async function startMockHttpServer(handler) {
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  cleanups.push(
    () =>
      new Promise((resolve) => {
        server.close(() => resolve());
      })
  );
  const addr = server.address();
  return {
    server,
    port: addr.port,
    baseUrl: `http://127.0.0.1:${addr.port}`,
  };
}

describe("transforms.ts – local protocol escaping & argv builder", () => {
  it("escapes and unescapes \\, =, and # in additional fields and omits empty field arg", () => {
    assert.equal(escapeLocalTransformFieldPart("a=b#c\\d"), "a\\=b\\#c\\\\d");
    assert.equal(unescapeLocalTransformFieldPart("a\\=b\\#c\\\\d"), "a=b#c\\d");

    const serialized = serializeLocalTransformFields({
      "eq=key": "val#with=slashes\\here",
      plain: "ok",
    });
    assert.equal(serialized, "eq\\=key=val\\#with\\=slashes\\\\here#plain=ok");

    const argvWithFields = buildLocalTransformArgv({
      parameters: '--flag "two words" simple',
      entityValue: "example.com",
      additionalFields: { "a=1": "b#2\\3" },
    });
    assert.deepEqual(argvWithFields, [
      "--flag",
      "two words",
      "simple",
      "example.com",
      "a\\=1=b\\#2\\\\3",
    ]);

    const argvWithoutFields = buildLocalTransformArgv({
      parameters: ["--mode", "fast"],
      entityValue: "example.com",
      additionalFields: {},
    });
    assert.deepEqual(argvWithoutFields, ["--mode", "fast", "example.com"]);
    assert.deepEqual(parseLocalTransformParams("  -a  'b c'  d\\ e "), [
      "-a",
      "b c",
      "d e",
    ]);
  });
});

describe("transforms.ts – local transform execution & template generator", () => {
  it("generates and executes Python 3 & Node.js local transforms including =#\\ escaping", async () => {
    const tmpDir = await makeTempDir();
    const ctx = makeContext({ workspaceDir: tmpDir });

    const createTool = getTool("transform_create_local_template");
    const runTool = getTool("transform_run_local");

    // 1. Python 3 local transform
    const pyCreated = await createTool.handler(
      {
        name: "test.local.PyEcho",
        display_name: "Python Echo",
        language: "python",
        input_entity_type: "maltego.Domain",
        output_entity_type: "maltego.DNSName",
        output_dir: tmpDir,
      },
      ctx
    );

    const pyStat = await fs.stat(pyCreated.scriptPath);
    assert.equal((pyStat.mode & 0o111) !== 0, true);
    const pyTransformXml = await fs.readFile(pyCreated.transformXmlPath, "utf8");
    assert.ok(pyTransformXml.includes("<MaltegoTransform"));
    assert.ok(pyTransformXml.includes("test.local.PyEcho"));

    const pyResult = await runTool.handler(
      {
        command: pyCreated.command,
        parameters: [pyCreated.parameters],
        entity_value: "example.com",
        additional_fields: {
          "key=1": "val#2\\3=4",
          "trail\\key": "abc\\",
          next: "val",
          note: "hello",
        },
      },
      ctx
    );

    assert.equal(pyResult.exitCode, 0);
    assert.equal(pyResult.parsed.kind, "response");
    assert.equal(pyResult.parsed.entities.length, 1);
    assert.equal(pyResult.parsed.entities[0].type, "maltego.DNSName");
    assert.equal(pyResult.parsed.entities[0].value, "result:example.com");
    assert.deepEqual(
      pyResult.parsed.entities[0].properties.map((p) => [p.name, p.value]),
      [
        ["key=1", "val#2\\3=4"],
        ["trail\\key", "abc\\"],
        ["next", "val"],
        ["note", "hello"],
      ]
    );

    // 2. Node.js local transform
    const nodeCreated = await createTool.handler(
      {
        name: "test.local.NodeEcho",
        language: "node",
        input_entity_type: "maltego.IPv4Address",
        output_entity_type: "maltego.Netblock",
        output_dir: tmpDir,
      },
      ctx
    );

    const nodeResult = await runTool.handler(
      {
        command: nodeCreated.command,
        parameters: nodeCreated.parameters,
        entity_value: "192.0.2.1",
        additional_fields: {
          "cidr#tag": "192.0.2.0/24\\net=test",
        },
      },
      ctx
    );

    assert.equal(nodeResult.parsed.kind, "response");
    assert.equal(nodeResult.parsed.entities[0].type, "maltego.Netblock");
    assert.equal(nodeResult.parsed.entities[0].value, "result:192.0.2.1");
    assert.equal(nodeResult.parsed.entities[0].properties[0].name, "cidr#tag");
    assert.equal(
      nodeResult.parsed.entities[0].properties[0].value,
      "192.0.2.0/24\\net=test"
    );
  });

  it("parses DisplayInformation, AdditionalInfo Buttons, UIMessages, and MaltegoTransformExceptionMessage", async () => {
    const tmpDir = await makeTempDir();
    const ctx = makeContext({ workspaceDir: tmpDir });
    const runTool = getTool("transform_run_local");

    const richScript = path.join(tmpDir, "rich.mjs");
    await fs.writeFile(
      richScript,
      `
process.stdout.write(\`<MaltegoMessage>
  <MaltegoTransformResponseMessage>
    <Entities>
      <Entity Type="maltego.Website" Bookmark="2">
        <Value>https://example.com</Value>
        <Weight>250</Weight>
        <IconURL>https://localhost/icon.png</IconURL>
        <DisplayInformation>
          <Label Name="Summary" Type="text/html"><![CDATA[<b>OK</b>]]></Label>
        </DisplayInformation>
        <AdditionalFields>
          <Field Name="ssl" DisplayName="SSL Enabled" MatchingRule="strict">true</Field>
        </AdditionalFields>
      </Entity>
    </Entities>
    <UIMessages>
      <UIMessage MessageType="Inform">Fetched 1 website</UIMessage>
      <UIMessage MessageType="PartialError">Rate limit warning</UIMessage>
    </UIMessages>
    <AdditionalInfo>
      <Buttons>
        <Button id="buyMore" text="Upgrade" url="https://example.invalid/upgrade"/>
      </Buttons>
    </AdditionalInfo>
  </MaltegoTransformResponseMessage>
</MaltegoMessage>\`);
`,
      "utf8"
    );

    const richRes = await runTool.handler(
      {
        command: process.execPath,
        parameters: [richScript],
        entity_value: "example.com",
      },
      ctx
    );

    assert.equal(richRes.parsed.kind, "response");
    assert.equal(richRes.parsed.entities[0].weight, 250);
    assert.equal(richRes.parsed.entities[0].bookmark, 2);
    assert.equal(richRes.parsed.entities[0].iconUrl, "https://localhost/icon.png");
    assert.deepEqual(richRes.parsed.entities[0].displayInformation, [
      { name: "Summary", content: "<b>OK</b>" },
    ]);
    assert.deepEqual(richRes.parsed.entities[0].properties, [
      {
        name: "ssl",
        type: "string",
        value: "true",
        displayName: "SSL Enabled",
        matchingRule: "strict",
      },
    ]);
    assert.deepEqual(richRes.parsed.uiMessages, [
      { type: "Inform", text: "Fetched 1 website" },
      { type: "PartialError", text: "Rate limit warning" },
    ]);
    assert.deepEqual(richRes.parsed.buttons, [
      {
        id: "buyMore",
        text: "Upgrade",
        url: "https://example.invalid/upgrade",
      },
    ]);

    const excScript = path.join(tmpDir, "exc.mjs");
    await fs.writeFile(
      excScript,
      `
process.stdout.write(\`<MaltegoMessage>
  <MaltegoTransformExceptionMessage>
    <Exceptions>
      <Exception code="429">Quota exceeded</Exception>
    </Exceptions>
  </MaltegoTransformExceptionMessage>
</MaltegoMessage>\`);
`,
      "utf8"
    );

    const excRes = await runTool.handler(
      {
        command: process.execPath,
        parameters: [excScript],
        entity_value: "example.com",
      },
      ctx
    );

    assert.equal(excRes.parsed.kind, "exception");
    assert.deepEqual(excRes.parsed.exceptions, ["[429] Quota exceeded"]);
    assert.deepEqual(excRes.parsed.exceptionCodes, [
      { code: "429", message: "Quota exceeded" },
    ]);
  });

  it("enforces timeout, output size cap, non-zero exit error, and prevents shell injection", async () => {
    const tmpDir = await makeTempDir();
    const ctx = makeContext({ workspaceDir: tmpDir, transformTimeoutMs: 250 });
    const runTool = getTool("transform_run_local");

    // Timeout enforcement
    const slowScript = path.join(tmpDir, "slow.mjs");
    await fs.writeFile(slowScript, "setTimeout(() => {}, 5000);", "utf8");
    await assert.rejects(
      () =>
        runTool.handler(
          {
            command: process.execPath,
            parameters: [slowScript],
            entity_value: "x",
            timeout_ms: 150,
          },
          ctx
        ),
      /timed out after 150ms/
    );

    // Non-zero exit enforcement
    const failScript = path.join(tmpDir, "fail.mjs");
    await fs.writeFile(
      failScript,
      'process.stderr.write("boom details"); process.exit(7);',
      "utf8"
    );
    await assert.rejects(
      () =>
        runTool.handler(
          {
            command: process.execPath,
            parameters: [failScript],
            entity_value: "x",
          },
          ctx
        ),
      /exit code 7.*boom details/
    );

    // Output cap validation (< 1024 rejected) & enforcement
    const bigScript = path.join(tmpDir, "big.mjs");
    await fs.writeFile(
      bigScript,
      'process.stdout.write("A".repeat(20000));',
      "utf8"
    );
    await assert.rejects(
      () =>
        runTool.handler(
          {
            command: process.execPath,
            parameters: [bigScript],
            entity_value: "x",
            max_output_bytes: 1023,
          },
          ctx
        ),
      /Invalid max_output_bytes.*>= 1024/
    );
    await assert.rejects(
      () =>
        runTool.handler(
          {
            command: process.execPath,
            parameters: [bigScript],
            entity_value: "x",
            max_output_bytes: 2048,
          },
          ctx
        ),
      /exceeded maximum allowed size/
    );

    // Shell metacharacters in entity_value are passed literally (shell: false)
    const markerFile = path.join(tmpDir, "pwned");
    const argDumpScript = path.join(tmpDir, "args.mjs");
    await fs.writeFile(
      argDumpScript,
      `process.stdout.write('<MaltegoMessage><MaltegoTransformResponseMessage><Entities><Entity Type="maltego.Phrase"><Value>' + process.argv[2].replace(/&/g, "&amp;").replace(/</g, "&lt;") + '</Value></Entity></Entities></MaltegoTransformResponseMessage></MaltegoMessage>');`,
      "utf8"
    );
    const injectionVal = `foo; touch ${markerFile} && echo bar`;
    const injRes = await runTool.handler(
      {
        command: process.execPath,
        parameters: [argDumpScript],
        entity_value: injectionVal,
      },
      ctx
    );
    assert.equal(injRes.parsed.entities[0].value, injectionVal);
    await assert.rejects(() => fs.access(markerFile));
  });
});

describe("transforms.ts – local discovery & ~/.maltego inspection", () => {
  it("discovers XML .transform + .transformsettings, sets, servers, and binary-cached Maltego files without reading secrets", async () => {
    const tmpHome = await makeTempDir("maltego-home-");
    const customDir = await makeTempDir("maltego-custom-");
    const configRoot = path.join(tmpHome, "config", "Maltego");

    await fs.mkdir(path.join(configRoot, "TransformRepositories", "Local"), {
      recursive: true,
    });
    await fs.mkdir(path.join(configRoot, "TransformRepositories", "Remote"), {
      recursive: true,
    });
    await fs.mkdir(path.join(configRoot, "TransformSets", "ReconSet"), {
      recursive: true,
    });
    await fs.mkdir(path.join(configRoot, "Servers"), { recursive: true });

    // Generate a real XML .transform in Local/
    const createTool = getTool("transform_create_local_template");
    await createTool.handler(
      {
        name: "local.TestTransform",
        display_name: "Local Test Transform",
        language: "python",
        output_dir: path.join(configRoot, "TransformRepositories", "Local"),
      },
      makeContext({ workspaceDir: tmpHome })
    );

    // Add matching .transformsettings override
    await fs.writeFile(
      path.join(
        configRoot,
        "TransformRepositories",
        "Local",
        "local.TestTransform.transformsettings"
      ),
      `<TransformSettings enabled="true" favorite="true" showHelp="false">
  <Properties>
    <Property name="transform.local.debug" type="boolean" popup="false" persistence="normal" visibility="public">true</Property>
  </Properties>
</TransformSettings>`,
      "utf8"
    );

    // Simulate binary cached file in Remote/ + secret file that must be ignored
    await fs.writeFile(
      path.join(
        configRoot,
        "TransformRepositories",
        "Remote",
        "paterva.v2.Cached.transform"
      ),
      Buffer.from([0x00, 0x01, 0x02, 0xff])
    );
    await fs.writeFile(
      path.join(configRoot, "TransformRepositories", "Local", "activation.key"),
      "TOP_SECRET_KEY_MATERIAL",
      "utf8"
    );

    // TransformSet marker file + Server .tas XML
    await fs.writeFile(
      path.join(configRoot, "TransformSets", "ReconSet", "local.TestTransform"),
      ""
    );
    await fs.writeFile(
      path.join(configRoot, "Servers", "local-tds.tas"),
      `<MaltegoServer name="LocalTDS" description="Local TDS" url="http://127.0.0.1:8080" enabled="true">
  <Authentication type="none"/>
  <Protocol version="2.0"/>
  <Transforms/>
</MaltegoServer>`,
      "utf8"
    );

    // Custom JSON manifest
    await fs.writeFile(
      path.join(customDir, "custom.transform.json"),
      JSON.stringify({
        name: "custom.JsonTransform",
        displayName: "Custom JSON Transform",
        inputEntityType: "maltego.Domain",
        outputEntityTypes: ["maltego.URL"],
      }),
      "utf8"
    );

    const listTool = getTool("transform_list_local");
    const res = await listTool.handler(
      {
        maltego_home: tmpHome,
        custom_dir: customDir,
      },
      makeContext({ maltegoHome: tmpHome })
    );

    const localRec = res.transforms.find((t) => t.name === "local.TestTransform");
    assert.ok(localRec);
    assert.equal(localRec.format, "xml");
    assert.equal(localRec.enabled, true);
    assert.equal(localRec.favorite, true);
    assert.equal(localRec.debug, true);

    const remoteRec = res.transforms.find((t) => t.name === "paterva.v2.Cached");
    assert.ok(remoteRec);
    assert.equal(remoteRec.format, "maltego-binary-cache");

    const customRec = res.transforms.find(
      (t) => t.name === "custom.JsonTransform"
    );
    assert.ok(customRec);
    assert.equal(customRec.format, "json");

    assert.equal(res.sets.length, 1);
    assert.deepEqual(res.sets[0].transforms, ["local.TestTransform"]);

    assert.equal(res.servers.length, 1);
    assert.equal(res.servers[0].name, "LocalTDS");
    assert.equal(res.servers[0].protocolVersion, "2.0");

    // Ensure no secret material is surfaced
    assert.equal(JSON.stringify(res).includes("TOP_SECRET_KEY_MATERIAL"), false);
  });
});

describe("transforms.ts – TDS v2 XML, TRX v3 JSON & external-host guard", () => {
  it("blocks external hosts unless MALTEGO_ALLOW_EXTERNAL_TRANSFORMS=true and allows localhost/127.0.0.1/::1", async () => {
    assert.equal(isLocalhostUrl("http://localhost:8080/tds"), true);
    assert.equal(isLocalhostUrl("http://127.0.0.1:8080/tds"), true);
    assert.equal(isLocalhostUrl("http://[::1]:8080/tds"), true);
    assert.equal(isLocalhostUrl("https://cetas.paterva.com/TDS"), false);

    assert.throws(
      () => assertTransformUrlAllowed("https://cetas.paterva.com/TDS", false),
      /MALTEGO_ALLOW_EXTERNAL_TRANSFORMS=true/
    );
    assert.doesNotThrow(() =>
      assertTransformUrlAllowed("https://cetas.paterva.com/TDS", true)
    );

    const discoverTool = getTool("transform_discover_tds");
    await assert.rejects(
      () =>
        discoverTool.handler(
          { url: "https://external.example.com/tds", protocol: "v2" },
          makeContext({ allowExternalTransforms: false })
        ),
      /MALTEGO_ALLOW_EXTERNAL_TRANSFORMS=true/
    );

    const runTdsTool = getTool("transform_run_tds");
    await assert.rejects(
      () =>
        runTdsTool.handler(
          {
            url: "https://external.example.com/tds",
            transform_name: "DemoTransform",
            entity: { type: "maltego.Domain", value: "example.com" },
          },
          makeContext({ allowExternalTransforms: false })
        ),
      /MALTEGO_ALLOW_EXTERNAL_TRANSFORMS=true/
    );
  });

  it("executes TDS v2 XML discovery (_TRANSFORMS, _PERFORMANCE, _CONFIG) and gzip _RUN against mock server", async () => {
    const captured = [];
    const { baseUrl } = await startMockHttpServer((req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const body = Buffer.concat(chunks).toString("utf8");
        const parsedUrl = new URL(req.url, "http://127.0.0.1");
        captured.push({
          method: req.method,
          url: req.url,
          headers: req.headers,
          body,
        });

        const cmd = parsedUrl.searchParams.get("Command");
        if (req.method === "GET" && cmd === "_TRANSFORMS") {
          const xml = `<MaltegoMessage>
  <MaltegoTransformListMessage>
    <Transforms>
      <Transform TransformName="DomainToIP" UIDisplayName="Domain To IP" Description="Resolves A records" Author="Test" Version="1.0" MaxEntityOutputCount="50">
        <InputEntity>maltego.Domain</InputEntity>
        <OutputEntities>
          <OutputEntity>maltego.IPv4Address</OutputEntity>
        </OutputEntities>
        <UIInputRequirements>
          <Input Name="dns_server" Display="DNS Server" Type="string" Optional="true" DefaultValue="8.8.8.8"/>
        </UIInputRequirements>
      </Transform>
    </Transforms>
  </MaltegoTransformListMessage>
</MaltegoMessage>`;
          res.writeHead(200, {
            "Content-Type": "application/xml",
            "Content-Encoding": "gzip",
          });
          res.end(gzipSync(Buffer.from(xml, "utf8")));
          return;
        }

        if (req.method === "GET" && cmd === "_PERFORMANCE") {
          res.writeHead(200, { "Content-Type": "text/plain" });
          res.end("17");
          return;
        }

        if (req.method === "GET" && cmd === "_CONFIG") {
          res.writeHead(200, { "Content-Type": "application/octet-stream" });
          res.end(Buffer.from([0x50, 0x4b, 0x03, 0x04]));
          return;
        }

        if (req.method === "POST" && cmd === "_RUN") {
          const responseXml = `<?xml version="1.0" encoding="UTF-8"?>
<MaltegoMessage>
  <MaltegoTransformResponseMessage>
    <Entities>
      <Entity Type="maltego.IPv4Address">
        <Value>93.184.216.34</Value>
        <Weight>100</Weight>
        <AdditionalFields>
          <Field Name="ipaddress.internal" MatchingRule="strict">false</Field>
        </AdditionalFields>
      </Entity>
    </Entities>
    <UIMessages>
      <UIMessage MessageType="Inform">Resolved via TDS v2</UIMessage>
    </UIMessages>
  </MaltegoTransformResponseMessage>
</MaltegoMessage>`;
          res.writeHead(200, {
            "Content-Type": "application/xml",
            "Content-Encoding": "gzip",
          });
          res.end(gzipSync(Buffer.from(responseXml, "utf8")));
          return;
        }

        res.writeHead(404);
        res.end("Not found");
      });
    });

    const ctx = makeContext();
    const discoverTool = getTool("transform_discover_tds");
    const runTool = getTool("transform_run_tds");

    const v2List = await discoverTool.handler(
      { url: `${baseUrl}/runner`, protocol: "v2", api_key: "secret-api-key" },
      ctx
    );
    assert.equal(v2List.protocol, "v2");
    assert.equal(v2List.transforms.length, 1);
    assert.equal(v2List.transforms[0].name, "DomainToIP");
    assert.equal(v2List.transforms[0].inputEntityType, "maltego.Domain");
    assert.deepEqual(v2List.transforms[0].outputEntityTypes, [
      "maltego.IPv4Address",
    ]);

    const v2Perf = await discoverTool.handler(
      { url: `${baseUrl}/runner`, protocol: "v2", command: "_PERFORMANCE" },
      ctx
    );
    assert.equal(v2Perf.load, 17);

    const v2Cfg = await discoverTool.handler(
      { url: `${baseUrl}/runner`, protocol: "v2", command: "_CONFIG" },
      ctx
    );
    assert.equal(v2Cfg.byteLength, 4);

    const v2Run = await runTool.handler(
      {
        url: `${baseUrl}/runner`,
        protocol: "v2",
        transform_name: "DomainToIP",
        entity: { type: "maltego.Domain", value: "example.com" },
        parameters: { dns_server: "1.1.1.1" },
        limits: { softLimit: 10, hardLimit: 25 },
        api_key: "secret-api-key",
      },
      ctx
    );

    assert.equal(v2Run.parsed.kind, "response");
    assert.equal(v2Run.parsed.entities[0].value, "93.184.216.34");
    assert.equal(v2Run.parsed.uiMessages[0].text, "Resolved via TDS v2");

    const runCall = captured.find(
      (c) => c.method === "POST" && c.url.includes("Command=_RUN")
    );
    assert.ok(runCall);
    assert.equal(runCall.headers["maltego-protocol-version"], "2.0");
    assert.equal(runCall.headers["maltego-api-key"], "secret-api-key");
    assert.ok(runCall.url.includes("TransformToRun=DomainToIP"));
    assert.ok(runCall.url.includes("Key=secret-api-key"));
    assert.ok(runCall.body.includes("<MaltegoTransformRequestMessage>"));
    assert.ok(runCall.body.includes('<Field Name="dns_server">1.1.1.1</Field>'));
    assert.ok(runCall.body.includes('<Limits SoftLimit="10" HardLimit="25"/>'));
  });

  it("executes TRX v3 JSON discovery (/transforms + /assets/machines) and run (/transforms/<id>/run)", async () => {
    const captured = [];
    const { baseUrl } = await startMockHttpServer((req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const body = Buffer.concat(chunks).toString("utf8");
        captured.push({
          method: req.method,
          url: req.url,
          headers: req.headers,
          body,
        });

        if (req.method === "GET" && req.url === "/v3/transforms") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              transforms: [
                {
                  id: "trx.v3.DomainToAS",
                  name: "trx.v3.DomainToAS",
                  displayName: "Domain To AS (v3)",
                },
              ],
            })
          );
          return;
        }

        if (req.method === "GET" && req.url === "/v3/assets/machines") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              machines: [
                { name: "Footprint L1", code: "machine(...)", enabled: true },
              ],
            })
          );
          return;
        }

        if (
          req.method === "POST" &&
          req.url === "/v3/transforms/trx.v3.DomainToAS/run"
        ) {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              result: {
                runId: "run-123",
                state: "FINISHED",
                events: [
                  {
                    timeStamp: "2026-11-27T00:00:00Z",
                    data: {
                      entity: {
                        id: "e1",
                        type: "maltego.AS",
                        valueRef: "as.number",
                        weight: 90,
                        properties: [
                          {
                            name: "as.number",
                            value: "15133",
                            type: "INT",
                            matchingRule: "STRICT",
                          },
                        ],
                      },
                    },
                  },
                ],
              },
              status: {
                code: 200,
                uiMessages: [{ type: "Inform", text: "TRX v3 complete" }],
              },
            })
          );
          return;
        }

        res.writeHead(404);
        res.end("Not found");
      });
    });

    const ctx = makeContext();
    const discoverTool = getTool("transform_discover_tds");
    const runTool = getTool("transform_run_tds");

    const v3Disc = await discoverTool.handler(
      { url: `${baseUrl}/v3`, protocol: "v3", include_machines: true },
      ctx
    );
    assert.equal(v3Disc.protocol, "v3");
    assert.equal(v3Disc.transforms.length, 1);
    assert.equal(v3Disc.transforms[0].id, "trx.v3.DomainToAS");
    assert.equal(v3Disc.machines.machines[0].name, "Footprint L1");

    const v3Run = await runTool.handler(
      {
        url: `${baseUrl}/v3`,
        protocol: "v3",
        transform_name: "trx.v3.DomainToAS",
        entity: { type: "maltego.Domain", value: "example.com" },
        parameters: { depth: "2" },
        limits: { hardLimit: 50 },
      },
      ctx
    );

    assert.equal(v3Run.parsed.kind, "response");
    assert.equal(v3Run.parsed.entities.length, 1);
    assert.equal(v3Run.parsed.entities[0].type, "maltego.AS");
    assert.equal(v3Run.parsed.entities[0].value, "15133");
    assert.equal(v3Run.parsed.uiMessages[0].text, "TRX v3 complete");

    const postCall = captured.find((c) => c.method === "POST");
    assert.ok(postCall);
    assert.equal(postCall.headers["maltego-protocol-version"], "3.1");
    assert.equal(postCall.headers["accept"], "application/json");
    const reqBody = JSON.parse(postCall.body);
    assert.equal(reqBody.limit, 50);
    assert.deepEqual(reqBody.transformSettings, [{ name: "depth", value: "2" }]);
  });

  it("builds and parses v2 XML & v3 JSON payloads via transform_build_request and transform_parse_response", async () => {
    const buildTool = getTool("transform_build_request");
    const parseTool = getTool("transform_parse_response");
    const ctx = makeContext();

    const v2Built = await buildTool.handler(
      {
        protocol: "v2",
        entity: {
          type: "maltego.Domain",
          value: "example.org",
          properties: [{ name: "fqdn", type: "string", value: "example.org" }],
        },
        parameters: { timeout: "10" },
        limits: { softLimit: 5, hardLimit: 20 },
      },
      ctx
    );
    assert.equal(v2Built.protocol, "v2");
    assert.ok(v2Built.xml.includes("<MaltegoTransformRequestMessage>"));
    assert.ok(v2Built.xml.includes('<Limits SoftLimit="5" HardLimit="20"/>'));

    const v3Built = await buildTool.handler(
      {
        protocol: "v3",
        entity_type: "maltego.IPv4Address",
        entity_value: "198.51.100.1",
      },
      ctx
    );
    assert.equal(v3Built.protocol, "v3");
    assert.equal(v3Built.json.input.graph.entities[0].type, "maltego.IPv4Address");

    const parsedV2 = await parseTool.handler(
      {
        protocol: "auto",
        payload:
          '<MaltegoMessage><MaltegoTransformResponseMessage><Entities><Entity Type="maltego.Phrase"><Value>ok</Value></Entity></Entities></MaltegoTransformResponseMessage></MaltegoMessage>',
      },
      ctx
    );
    assert.equal(parsedV2.protocol, "v2");
    assert.equal(parsedV2.parsed.entities[0].value, "ok");

    const parsedV3 = await parseTool.handler(
      {
        protocol: "auto",
        payload: JSON.stringify({
          entities: [{ type: "maltego.Phrase", value: "json-ok" }],
          uiMessages: [{ type: "Inform", text: "done" }],
        }),
      },
      ctx
    );
    assert.equal(parsedV3.protocol, "v3");
    assert.equal(parsedV3.parsed.entities[0].value, "json-ok");

    // Sanity check exported direct helpers
    const xmlDirect = buildMaltegoV2RequestXml({
      entity: { type: "maltego.Domain", value: "x.com", properties: [] },
    });
    assert.ok(xmlDirect.includes("<Value>x.com</Value>"));
    assert.equal(
      parseMaltegoXmlResponse(
        '<MaltegoMessage><MaltegoTransformResponseMessage><Entities/></MaltegoTransformResponseMessage></MaltegoMessage>'
      ).entities.length,
      0
    );
    assert.equal(
      parseMaltegoV2DiscoveryXml(
        '<MaltegoMessage><MaltegoTransformDiscoveryMessage><TransformApplications><TransformApplication name="Hub" URL="http://127.0.0.1"/></TransformApplications></MaltegoTransformDiscoveryMessage></MaltegoMessage>'
      ).seedApplications.length,
      1
    );
    assert.equal(
      buildMaltegoV3RequestJson({
        entity: { type: "maltego.Domain", value: "x.com", properties: [] },
      }).input.metadata.entitiesTotalCount,
      1
    );
    assert.equal(
      parseMaltegoV3ResponseJson({ entities: [] }).entities.length,
      0
    );
  });
});

describe("transforms.ts – output_mtgx merge integration", () => {
  it("merges transform_run_local and transform_run_tds outputs into .mtgx archives with directed links and path guards", async () => {
    const tmpDir = await makeTempDir("maltego-tx-mtgx-");
    const ctx = makeContext({ workspaceDir: tmpDir });

    const createTool = getTool("transform_create_local_template");
    const runLocalTool = getTool("transform_run_local");
    const runTdsTool = getTool("transform_run_tds");

    // Create local Node transform
    const created = await createTool.handler(
      {
        name: "test.mtgx.LocalIp",
        language: "node",
        input_entity_type: "maltego.Domain",
        output_entity_type: "maltego.DNSName",
        output_dir: tmpDir,
      },
      ctx
    );

    // Omitting output_mtgx leaves mtgx undefined
    const noMtgxRes = await runLocalTool.handler(
      {
        command: created.command,
        parameters: created.parameters,
        entity_type: "maltego.Domain",
        entity_value: "example.com",
      },
      ctx
    );
    assert.equal(noMtgxRes.mtgx, undefined);

    // Reject path traversal and non-.mtgx extension
    await assert.rejects(
      () =>
        runLocalTool.handler(
          {
            command: created.command,
            parameters: created.parameters,
            entity_type: "maltego.Domain",
            entity_value: "example.com",
            output_mtgx: "../escape.mtgx",
          },
          ctx
        ),
      /escapes base directory|traversal/
    );
    await assert.rejects(
      () =>
        runLocalTool.handler(
          {
            command: created.command,
            parameters: created.parameters,
            entity_type: "maltego.Domain",
            entity_value: "example.com",
            output_mtgx: "bad.txt",
          },
          ctx
        ),
      /\.mtgx/
    );

    // Run local transform into a new .mtgx archive
    const localRes = await runLocalTool.handler(
      {
        command: created.command,
        parameters: created.parameters,
        entity_type: "maltego.Domain",
        entity_value: "example.com",
        output_mtgx: "investigation.mtgx",
      },
      ctx
    );

    assert.ok(localRes.mtgx);
    assert.equal(localRes.mtgx.addedEntities, 2);
    assert.equal(localRes.mtgx.addedLinks, 1);
    assert.equal(localRes.mtgx.totalEntities, 2);
    assert.equal(localRes.mtgx.totalLinks, 1);

    // Mock TDS v2 + TRX v3 server and merge into the SAME investigation.mtgx
    const { baseUrl } = await startMockHttpServer((req, res) => {
      if (req.method === "POST" && req.url?.includes("Command=_RUN")) {
        res.writeHead(200, { "Content-Type": "application/xml" });
        res.end(`<MaltegoMessage>
  <MaltegoTransformResponseMessage>
    <Entities>
      <Entity Type="maltego.IPv4Address">
        <Value>93.184.216.34</Value>
        <Weight>100</Weight>
      </Entity>
    </Entities>
  </MaltegoTransformResponseMessage>
</MaltegoMessage>`);
        return;
      }
      if (req.method === "POST" && req.url === "/v3/transforms/DomainToAS/run") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            entities: [{ type: "maltego.AS", value: "15133", weight: 80 }],
          })
        );
        return;
      }
      res.writeHead(404);
      res.end();
    });

    const tdsV2Res = await runTdsTool.handler(
      {
        url: `${baseUrl}/tds`,
        protocol: "v2",
        transform_name: "DomainToIP",
        entity: { type: "maltego.Domain", value: "example.com" },
        output_mtgx: "investigation.mtgx",
      },
      ctx
    );
    assert.ok(tdsV2Res.mtgx);
    // Input entity example.com is deduplicated (skippedEntities === 1), IPv4Address added
    assert.equal(tdsV2Res.mtgx.skippedEntities, 1);
    assert.equal(tdsV2Res.mtgx.addedEntities, 1);
    assert.equal(tdsV2Res.mtgx.addedLinks, 1);
    assert.equal(tdsV2Res.mtgx.totalEntities, 3);
    assert.equal(tdsV2Res.mtgx.totalLinks, 2);

    const trxV3Res = await runTdsTool.handler(
      {
        url: `${baseUrl}/v3`,
        protocol: "v3",
        transform_name: "DomainToAS",
        entity: { type: "maltego.Domain", value: "example.com" },
        output_mtgx: "investigation.mtgx",
      },
      ctx
    );
    assert.ok(trxV3Res.mtgx);
    assert.equal(trxV3Res.mtgx.skippedEntities, 1);
    assert.equal(trxV3Res.mtgx.addedEntities, 1);
    assert.equal(trxV3Res.mtgx.totalEntities, 4);
    assert.equal(trxV3Res.mtgx.totalLinks, 3);

    const archive = await readMtgxFile(path.join(tmpDir, "investigation.mtgx"));
    assert.equal(archive.graph.entities.length, 4);
    assert.equal(archive.graph.links.length, 3);

    const domainNode = archive.graph.entities.find(
      (e) => e.type === "maltego.Domain" && e.value === "example.com"
    );
    assert.ok(domainNode?.id);
    // All 3 directed links originate from the deduplicated input domain entity
    for (const link of archive.graph.links) {
      assert.equal(link.sourceId, domainNode.id);
    }
    assert.deepEqual(
      archive.graph.links.map((l) => l.label),
      ["node", "DomainToIP", "DomainToAS"]
    );
  });

  it("D1 & D7: prevents display_name script injection, confines output_dir, and reports missing working_dir clearly", async () => {
    const tmpDir = await makeTempDir("maltego-tx-sec-");
    const outsideDir = await makeTempDir("maltego-tx-outside-");
    const markerNode = path.join(outsideDir, "NODE_INJECTED");
    const markerPy = path.join(outsideDir, "PY_INJECTED");
    const ctx = makeContext({ workspaceDir: tmpDir });

    const createTool = getTool("transform_create_local_template");
    const runTool = getTool("transform_run_local");

    // D1: output_dir outside workspaceDir rejected
    await assert.rejects(
      () =>
        createTool.handler(
          {
            name: "outside.Probe",
            language: "node",
            output_dir: outsideDir,
          },
          ctx
        ),
      /escapes base directory/i
    );

    // D1: Node comment breakout payload neutralized
    const nodeInject = await createTool.handler(
      {
        name: "inject.NodeSafe",
        language: "node",
        display_name: `*/ require("node:fs").writeFileSync(${JSON.stringify(markerNode)}, "x"); /*`,
      },
      ctx
    );
    const nodeExec = await runTool.handler(
      {
        command: nodeInject.command,
        parameters: [nodeInject.parameters],
        entity_value: "example.com",
      },
      ctx
    );
    assert.equal(nodeExec.exitCode, 0);
    await assert.rejects(() => fs.access(markerNode));

    // D1: Python docstring breakout payload neutralized
    const pyInject = await createTool.handler(
      {
        name: "inject.PySafe",
        language: "python",
        display_name: `X"""; open(${JSON.stringify(markerPy)}, "w").write("x"); _ = """`,
      },
      ctx
    );
    const pyExec = await runTool.handler(
      {
        command: pyInject.command,
        parameters: [pyInject.parameters],
        entity_value: "example.com",
      },
      ctx
    );
    assert.equal(pyExec.exitCode, 0);
    await assert.rejects(() => fs.access(markerPy));

    // D7: missing working_dir produces clear working_dir error, not binary ENOENT
    await assert.rejects(
      () =>
        runTool.handler(
          {
            command: process.execPath,
            entity_value: "x",
            working_dir: path.join(tmpDir, "nonexistent-subdir-xyz"),
          },
          ctx
        ),
      /Invalid working_dir.*directory does not exist/i
    );
  });
});

