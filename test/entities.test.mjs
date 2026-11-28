import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

const DIST = process.env.MALTEGO_TEST_DIST || "../dist";

const {
  BUILTIN_ENTITY_SCHEMAS,
  ENTITY_TOOLS,
  buildEntityDefinitionXml,
  buildEntityInstance,
  parseEntityXml,
  resolveEntityInheritance,
  scanCustomEntitiesDir,
  serializeGraphmlEntityXml,
  serializeTransformEntityXml,
  validateEntityFieldValue,
} = await import(`${DIST}/modules/entities.js`);

const {
  createServerContext,
  loadConfig,
  startHttpServer,
} = await import(`${DIST}/index.js`);

const cleanups = [];
afterEach(async () => {
  while (cleanups.length > 0) {
    const fn = cleanups.pop();
    await fn();
  }
});

async function makeTempDir(prefix = "maltego-entities-test-") {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), prefix));
  cleanups.push(async () => {
    await fsp.rm(dir, { recursive: true, force: true });
  });
  return dir;
}

function getTool(name) {
  const tool = ENTITY_TOOLS.find((t) => t.name === name);
  assert.ok(tool, `Expected tool ${name} to be registered`);
  return tool;
}

describe("entities.ts – Built-in Maltego v4.13.0 catalog", () => {
  it("contains all 23 required Maltego v4.13.0 entity types with exact primary properties", () => {
    const expectedPrimary = new Map([
      ["maltego.Domain", "fqdn"],
      ["maltego.DNSName", "fqdn"],
      ["maltego.Website", "fqdn"],
      ["maltego.IPv4Address", "ipv4-address"],
      ["maltego.Netblock", "ipv4-range"],
      ["maltego.AS", "as.number"],
      ["maltego.MXRecord", "fqdn"],
      ["maltego.NSRecord", "fqdn"],
      ["maltego.URL", "url"],
      ["maltego.Person", "person.fullname"],
      ["maltego.EmailAddress", "email"],
      ["maltego.PhoneNumber", "phonenumber"],
      ["maltego.Company", "title"],
      ["maltego.Organization", "title"],
      ["maltego.Location", "location.name"],
      ["maltego.Phrase", "text"],
      ["maltego.Alias", "alias"],
      ["maltego.Hash", "hash"],
      ["maltego.Port", "port.number"],
      ["maltego.Service", "service.name"],
      ["maltego.Document", "url"],
      ["maltego.File", "description"],
      ["maltego.Affiliation", "person.name"],
    ]);

    const byId = new Map(BUILTIN_ENTITY_SCHEMAS.map((s) => [s.id, s]));
    assert.equal(BUILTIN_ENTITY_SCHEMAS.length, 23);

    for (const [id, primaryProp] of expectedPrimary.entries()) {
      const schema = byId.get(id);
      assert.ok(schema, `Missing built-in entity type: ${id}`);
      assert.equal(schema.primaryProperty, primaryProp, `${id} primaryProperty`);
      assert.ok(
        schema.fields.some((f) => f.name === primaryProp),
        `${id} fields must include primaryProperty ${primaryProp}`
      );
    }

    assert.equal(byId.get("maltego.URL").displayValueProperty, "short-title");
    assert.equal(byId.get("maltego.Document").displayValueProperty, "title");
    assert.equal(byId.get("maltego.File").allowedRoot, false);
    assert.equal(byId.get("maltego.Affiliation").allowedRoot, false);
    assert.deepEqual(byId.get("maltego.Website").baseEntities, ["maltego.DNSName"]);
    assert.deepEqual(byId.get("maltego.Company").baseEntities, ["maltego.Organization"]);
    assert.equal(
      byId.get("maltego.Website").fields.find((f) => f.name === "ports").type,
      "int[]"
    );
    assert.equal(
      byId.get("maltego.Website").fields.find((f) => f.name === "website.ssl-enabled").type,
      "boolean"
    );
    assert.equal(
      byId.get("maltego.Location").fields.find((f) => f.name === "latitude").type,
      "float"
    );
    assert.equal(
      byId.get("maltego.Port").fields.find((f) => f.name === "port.number").type,
      "int"
    );
  });

  it("resolves inheritance chains cleanly", () => {
    const byId = new Map(BUILTIN_ENTITY_SCHEMAS.map((s) => [s.id, s]));
    const website = byId.get("maltego.Website");
    const resolved = resolveEntityInheritance(website, byId);
    assert.deepEqual(resolved.inheritanceChain, ["maltego.DNSName"]);
    assert.ok(resolved.resolvedFields.some((f) => f.name === "fqdn"));
    assert.ok(resolved.resolvedFields.some((f) => f.name === "website.ssl-enabled"));
  });
});

describe("entities.ts – entity_list_types & safe .entity directory scanning", () => {
  it("lists, filters by category/search, and paginates built-in entities", async () => {
    const ctx = createServerContext(loadConfig({}));
    const listTool = getTool("entity_list_types");

    const infra = await listTool.handler({ category: "Infrastructure" }, ctx);
    assert.equal(infra.total, 9);
    assert.ok(infra.entities.every((e) => e.category === "Infrastructure"));

    const searched = await listTool.handler({ search: "whois-info" }, ctx);
    assert.equal(searched.total, 1);
    assert.equal(searched.entities[0].id, "maltego.Domain");

    const page1 = await listTool.handler({ limit: 5, offset: 0 }, ctx);
    const page2 = await listTool.handler({ limit: 5, offset: 5 }, ctx);
    assert.equal(page1.returned, 5);
    assert.equal(page2.returned, 5);
    assert.equal(page1.total, 23);
    assert.notEqual(page1.entities[0].id, page2.entities[0].id);
  });

  it("scans plain XML .entity files and skips binary/malformed .entity files with warnings", async () => {
    const tmpDir = await makeTempDir();
    const customCatDir = path.join(tmpDir, "ThreatIntel");
    await fsp.mkdir(customCatDir, { recursive: true });

    // Valid plain XML .entity
    await fsp.writeFile(
      path.join(customCatDir, "custom.Indicator.entity"),
      `<MaltegoEntity id="custom.Indicator" displayName="Threat Indicator" displayNamePlural="Threat Indicators" description="Custom IOC" largeIconResource="Generic" allowedRoot="true" conversionOrder="500">
        <Properties value="ioc.value">
          <Fields>
            <Field name="ioc.value" type="string" nullable="true" hidden="false" readonly="false" displayName="IOC"/>
            <Field name="ioc.first-seen" type="datetime" nullable="true" hidden="false" readonly="false" displayName="First Seen"/>
          </Fields>
        </Properties>
      </MaltegoEntity>`,
      "utf8"
    );

    // Encrypted/binary .entity with NUL bytes and high-entropy bytes
    await fsp.writeFile(
      path.join(customCatDir, "binary.Encrypted.entity"),
      Buffer.from([0x9d, 0x31, 0x20, 0x00, 0xf8, 0x8b, 0xe6, 0x0a, 0x72])
    );

    // Non-XML plain text .entity
    await fsp.writeFile(
      path.join(customCatDir, "notxml.entity"),
      "this is not xml content",
      "utf8"
    );

    // Malformed XML .entity
    await fsp.writeFile(
      path.join(customCatDir, "broken.entity"),
      "<MaltegoEntity id='custom.Broken'><Properties></MaltegoEntity>",
      "utf8"
    );

    // Non-.entity file should be ignored silently
    await fsp.writeFile(path.join(customCatDir, "notes.txt"), "ignore me", "utf8");

    const scan = await scanCustomEntitiesDir(tmpDir);
    assert.equal(scan.schemas.length, 1);
    assert.equal(scan.schemas[0].id, "custom.Indicator");
    assert.equal(scan.schemas[0].category, "ThreatIntel");
    assert.equal(scan.schemas[0].fields[1].type, "datetime");
    assert.equal(scan.warnings.length, 3);

    const ctx = createServerContext(loadConfig({}));
    const listTool = getTool("entity_list_types");
    const listed = await listTool.handler(
      { customDir: tmpDir, search: "custom.Indicator" },
      ctx
    );
    assert.equal(listed.total, 1);
    assert.equal(listed.entities[0].source, "custom");
    assert.equal(listed.warnings.length, 3);
  });

  it("handles host ~/.maltego/v4.13.0/config/Maltego/Entities binary files without crashing if present", async () => {
    const localDir = path.join(os.homedir(), ".maltego", "v4.13.0", "config", "Maltego", "Entities");
    if (!fs.existsSync(localDir)) return;

    const scan = await scanCustomEntitiesDir(localDir);
    assert.ok(Array.isArray(scan.schemas));
    assert.ok(Array.isArray(scan.warnings));
    assert.ok(scan.warnings.length > 0, "Expected warnings for binary cached .entity files");
  });
});

describe("entities.ts – entity_get_schema", () => {
  it("returns full property schema, inheritance, primary key, and JSON/XML examples", async () => {
    const ctx = createServerContext(loadConfig({}));
    const getSchemaTool = getTool("entity_get_schema");

    const res = await getSchemaTool.handler({ type: "maltego.Website" }, ctx);
    assert.equal(res.id, "maltego.Website");
    assert.equal(res.primaryProperty, "fqdn");
    assert.deepEqual(res.inheritanceChain, ["maltego.DNSName"]);
    assert.ok(res.fields.some((f) => f.name === "ports" && f.type === "int[]"));
    assert.ok(res.examples.json);
    assert.match(res.examples.transformXml, /<Entity Type="maltego\.Website">/);
    assert.match(res.examples.graphmlXml, /<mtg:MaltegoEntity /);

    await assert.rejects(
      () => getSchemaTool.handler({ type: "maltego.DoesNotExist" }, ctx),
      /Unknown Maltego entity type/
    );
  });
});

describe("entities.ts – entity_build & typed field validation", () => {
  it("validates all 9 Maltego field types strictly", () => {
    assert.equal(validateEntityFieldValue("s", "string", "ok"), "ok");
    assert.equal(validateEntityFieldValue("b", "boolean", true), "true");
    assert.equal(validateEntityFieldValue("b", "boolean", "FALSE"), "false");
    assert.throws(() => validateEntityFieldValue("b", "boolean", "yes"), /boolean/);

    assert.equal(validateEntityFieldValue("i", "int", 42), "42");
    assert.equal(validateEntityFieldValue("i", "int", "-7"), "-7");
    assert.throws(() => validateEntityFieldValue("i", "int", 3.14), /int/);

    assert.equal(validateEntityFieldValue("ia", "int[]", [80, 443]), "80,443");
    assert.equal(validateEntityFieldValue("ia", "int[]", "80, 443, 8443"), "80,443,8443");
    assert.throws(() => validateEntityFieldValue("ia", "int[]", "80,abc"), /int/);

    assert.equal(validateEntityFieldValue("f", "float", -25.7479), "-25.7479");
    assert.throws(() => validateEntityFieldValue("f", "float", "nan"), /float/);

    assert.equal(validateEntityFieldValue("d", "date", "2026-11-27"), "2026-11-27");
    assert.throws(() => validateEntityFieldValue("d", "date", "2026-02-30"), /date/);

    assert.equal(
      validateEntityFieldValue("dt", "datetime", "2026-11-27T19:45:00Z"),
      "2026-11-27T19:45:00Z"
    );
    assert.throws(() => validateEntityFieldValue("dt", "datetime", "not-a-date"), /datetime/);

    assert.equal(validateEntityFieldValue("ts", "timespan", "01:30:00"), "01:30:00");
    assert.equal(validateEntityFieldValue("ts", "timespan", "PT15M"), "PT15M");
    assert.throws(() => validateEntityFieldValue("ts", "timespan", "PT"), /timespan/);

    assert.equal(
      validateEntityFieldValue("u", "url", "https://example.com/a"),
      "https://example.com/a"
    );
    assert.throws(() => validateEntityFieldValue("u", "url", "javascript:alert(1)"), /http/);
  });

  it("builds canonical JSON + Transform XML + GraphML XML and enforces primary value validators", async () => {
    const ctx = createServerContext(loadConfig({}));
    const buildTool = getTool("entity_build");

    const built = await buildTool.handler(
      {
        type: "maltego.Website",
        value: "WWW.Example.COM.",
        id: "node-web-1",
        weight: 150,
        iconUrl: "https://example.com/favicon.ico",
        bookmark: 2,
        notes: "Primary target web app",
        position: { x: 120.5, y: -40 },
        properties: {
          "website.ssl-enabled": true,
          ports: [80, 443],
        },
        displayInformation: [{ name: "Banner", content: "nginx/1.24" }],
        strictFields: true,
        format: "all",
      },
      ctx
    );

    assert.equal(built.primaryProperty, "fqdn");
    assert.equal(built.entity.type, "maltego.Website");
    assert.equal(built.entity.value, "www.example.com");
    assert.equal(built.entity.weight, 150);
    assert.equal(built.entity.properties.length, 2);

    assert.match(built.transformXml, /<Entity Type="maltego\.Website">/);
    assert.match(built.transformXml, /<Value>www\.example\.com<\/Value>/);
    assert.match(built.transformXml, /<Field Name="ports" DisplayName="Ports">80,443<\/Field>/);
    assert.match(built.transformXml, /<IconURL>https:\/\/example\.com\/favicon\.ico<\/IconURL>/);

    assert.match(built.graphmlXml, /<mtg:MaltegoEntity id="node-web-1" type="maltego\.Website">/);
    assert.match(built.graphmlXml, /<mtg:Property name="fqdn"/);
    assert.match(built.graphmlXml, /<mtg:Value>www\.example\.com<\/mtg:Value>/);
    assert.match(built.graphmlXml, /<mtg:Bookmarks>2<\/mtg:Bookmarks>/);

    // Regression: omitted ID generates Maltego-compatible base-36 [0-9a-z]+ ID without '-'
    const builtAutoId = await buildTool.handler(
      {
        type: "maltego.Domain",
        value: "example.org",
        bookmark: 3,
        format: "graphml_xml",
      },
      ctx
    );
    const idMatch = /<mtg:MaltegoEntity id="([^"]+)"/.exec(builtAutoId.graphmlXml);
    assert.ok(idMatch, "Expected generated id attribute on <mtg:MaltegoEntity>");
    assert.match(idMatch[1], /^[0-9a-z]+$/);
    assert.doesNotMatch(idMatch[1], /-/);
    assert.match(builtAutoId.graphmlXml, /<mtg:Bookmarks>3<\/mtg:Bookmarks>/);

    // Invalid domain, IPv4, Netblock, Port, strictFields rejection
    await assert.rejects(
      () => buildTool.handler({ type: "maltego.Domain", value: "127.0.0.1" }, ctx),
      /numeric/
    );
    await assert.rejects(
      () => buildTool.handler({ type: "maltego.IPv4Address", value: "999.1.1.1" }, ctx),
      /out of range/
    );
    await assert.rejects(
      () =>
        buildTool.handler(
          { type: "maltego.Netblock", value: "10.0.0.10-10.0.0.1" },
          ctx
        ),
      /start IP must be <= end IP/
    );
    await assert.rejects(
      () => buildTool.handler({ type: "maltego.Port", value: "70000" }, ctx),
      /1 and 65535/
    );
    await assert.rejects(
      () =>
        buildTool.handler(
          {
            type: "maltego.Domain",
            value: "example.com",
            properties: { bogus: "x" },
            strictFields: true,
          },
          ctx
        ),
      /Unknown property/
    );
  });
});

describe("entities.ts – entity_parse_xml & entity_create_definition", () => {
  it("parses Transform XML, GraphML XML, and .entity definition XML into normalized JSON", async () => {
    const ctx = createServerContext(loadConfig({}));
    const parseTool = getTool("entity_parse_xml");

    const catalog = new Map(BUILTIN_ENTITY_SCHEMAS.map((s) => [s.id, s]));
    const { entity, schema } = buildEntityInstance(
      {
        type: "maltego.MXRecord",
        value: "mail.example.com",
        id: "mx-1",
        weight: 80,
        properties: { "mxrecord.priority": 10 },
      },
      catalog
    );

    const txXml = serializeTransformEntityXml(entity, schema);
    const parsedTx = await parseTool.handler({ xml: txXml }, ctx);
    assert.equal(parsedTx.kind, "transform_entity");
    assert.equal(parsedTx.entity.type, "maltego.MXRecord");
    assert.equal(parsedTx.entity.value, "mail.example.com");
    assert.equal(parsedTx.entity.weight, 80);
    assert.equal(parsedTx.entity.properties[0].name, "mxrecord.priority");
    assert.equal(parsedTx.entity.properties[0].value, "10");

    const gmlXml = serializeGraphmlEntityXml(entity, schema);
    const parsedGml = await parseTool.handler({ xml: gmlXml }, ctx);
    assert.equal(parsedGml.kind, "graphml_entity");
    assert.equal(parsedGml.entity.id, "mx-1");
    assert.equal(parsedGml.entity.value, "mail.example.com");

    // Wrapper <MaltegoMessage> and GraphML <node>
    const msgXml = `<MaltegoMessage><MaltegoTransformResponseMessage><Entities>${txXml}</Entities></MaltegoTransformResponseMessage></MaltegoMessage>`;
    const parsedMsg = parseEntityXml(msgXml, "auto", catalog);
    assert.equal(parsedMsg.kind, "transform_entity");
    assert.equal(parsedMsg.entities.length, 1);

    const nodeXml = `<node id="n0"><data key="d0">${gmlXml}</data></node>`;
    const parsedNode = parseEntityXml(nodeXml, "auto", catalog);
    assert.equal(parsedNode.kind, "graphml_entity");
    assert.equal(parsedNode.entity.value, "mail.example.com");

    // Regression: Maltego <mtg:Bookmarks>3</mtg:Bookmarks> text round-trip + legacy fallback
    const bookmarkedNodeXml = `<node id="n1"><data key="d0"><mtg:MaltegoEntity id="ent42" type="maltego.Domain"><mtg:Properties><mtg:Property name="fqdn" type="string"><mtg:Value>example.com</mtg:Value></mtg:Property></mtg:Properties><mtg:Bookmarks>3</mtg:Bookmarks></mtg:MaltegoEntity></data></node>`;
    const parsedBookmarked = await parseTool.handler({ xml: bookmarkedNodeXml }, ctx);
    assert.equal(parsedBookmarked.kind, "graphml_entity");
    assert.equal(parsedBookmarked.entity.id, "ent42");
    assert.equal(parsedBookmarked.entity.bookmark, 3);

    const legacyBookmarkXml = `<mtg:MaltegoEntity id="ent43" type="maltego.Domain"><mtg:Properties><mtg:Property name="fqdn" type="string"><mtg:Value>example.net</mtg:Value></mtg:Property></mtg:Properties><mtg:Bookmarks><mtg:Bookmark color="4"/></mtg:Bookmarks></mtg:MaltegoEntity>`;
    const parsedLegacyBookmark = await parseTool.handler({ xml: legacyBookmarkXml }, ctx);
    assert.equal(parsedLegacyBookmark.entity.bookmark, 4);

    // D4: full <graphml> round-trip parsing (auto & explicit graphml_entity)
    const fullGraphml = `<?xml version="1.0" encoding="UTF-8"?>
<graphml xmlns="http://graphml.graphdrawing.org/xmlns" xmlns:mtg="http://maltego.paterva.com/xml/mtgx">
  <graph edgedefault="directed" id="G">
    <node id="n0"><data key="d0"><mtg:MaltegoEntity id="ent1" type="maltego.Domain"><mtg:Properties value="fqdn"><mtg:Property name="fqdn" type="string"><mtg:Value>example.org</mtg:Value></mtg:Property></mtg:Properties><mtg:Bookmarks>2</mtg:Bookmarks></mtg:MaltegoEntity></data></node>
    <node id="n1"><data key="d0"><mtg:MaltegoEntity id="ent2" type="maltego.IPv4Address"><mtg:Properties value="ipv4-address"><mtg:Property name="ipv4-address" type="string"><mtg:Value>93.184.216.34</mtg:Value></mtg:Property></mtg:Properties></mtg:MaltegoEntity></data></node>
  </graph>
</graphml>`;
    const parsedAutoGraphml = await parseTool.handler({ xml: fullGraphml }, ctx);
    assert.equal(parsedAutoGraphml.kind, "graphml_entity");
    assert.equal(parsedAutoGraphml.entities.length, 2);
    assert.equal(parsedAutoGraphml.entities[0].value, "example.org");
    assert.equal(parsedAutoGraphml.entities[0].bookmark, 2);
    assert.equal(parsedAutoGraphml.entities[1].value, "93.184.216.34");
    const parsedExplicitGraphml = await parseTool.handler(
      { xml: fullGraphml, kind: "graphml_entity" },
      ctx
    );
    assert.equal(parsedExplicitGraphml.entities.length, 2);

    // Reject XXE payloads via xml.ts
    await assert.rejects(
      () =>
        parseTool.handler(
          {
            xml: '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Entity Type="maltego.Domain"><Value>&xxe;</Value></Entity>',
          },
          ctx
        ),
      /forbidden for XXE/
    );
  });

  it("creates, writes safely within workspaceDir, and round-trips custom .entity definitions", async () => {
    const tmpDir = await makeTempDir();
    const ctx = createServerContext({
      ...loadConfig({}),
      workspaceDir: tmpDir,
    });
    const createTool = getTool("entity_create_definition");
    const parseTool = getTool("entity_parse_xml");
    const listTool = getTool("entity_list_types");

    const created = await createTool.handler(
      {
        id: "custom.ApiKey",
        displayName: "API Key",
        description: "Leaked API token or key",
        category: "Credentials",
        primaryProperty: "apikey.token",
        displayValueProperty: "apikey.provider",
        baseEntities: ["maltego.Phrase"],
        converterRegex: "sk-[A-Za-z0-9]{16,}",
        fields: [
          {
            name: "apikey.token",
            type: "string",
            displayName: "Token",
            sampleValue: "sk-1234567890abcdef",
          },
          {
            name: "apikey.provider",
            type: "string",
            displayName: "Provider",
            defaultValue: "Unknown",
          },
          {
            name: "apikey.revoked",
            type: "boolean",
            displayName: "Revoked",
            defaultValue: "false",
          },
        ],
        outputPath: "Entities/Credentials/custom.ApiKey.entity",
      },
      ctx
    );

    assert.ok(created.writtenPath);
    assert.ok(fs.existsSync(created.writtenPath));
    assert.match(created.xml, /<MaltegoEntity id="custom\.ApiKey"/);
    assert.match(created.xml, /<!\[CDATA\[sk-\[A-Za-z0-9\]\{16,\}\]\]>/);

    // Round-trip parse
    const parsedDef = await parseTool.handler({ xml: created.xml }, ctx);
    assert.equal(parsedDef.kind, "entity_definition");
    assert.equal(parsedDef.schema.id, "custom.ApiKey");
    assert.equal(parsedDef.schema.primaryProperty, "apikey.token");
    assert.equal(parsedDef.schema.displayValueProperty, "apikey.provider");
    assert.deepEqual(parsedDef.schema.baseEntities, ["maltego.Phrase"]);
    assert.equal(parsedDef.schema.fields.length, 3);

    // Round-trip discovery via entity_list_types
    const listed = await listTool.handler(
      { customDir: path.join(tmpDir, "Entities"), search: "custom.ApiKey" },
      ctx
    );
    assert.equal(listed.total, 1);
    assert.equal(listed.entities[0].category, "Credentials");

    // Refuses overwrite without overwrite=true
    await assert.rejects(
      () =>
        createTool.handler(
          {
            id: "custom.ApiKey",
            displayName: "API Key",
            primaryProperty: "apikey.token",
            outputPath: "Entities/Credentials/custom.ApiKey.entity",
          },
          ctx
        ),
      /Refusing to overwrite/
    );

    // Rejects path traversal & bad extension
    await assert.rejects(
      () =>
        createTool.handler(
          {
            id: "custom.Evil",
            displayName: "Evil",
            primaryProperty: "evil.val",
            outputPath: "../../outside.entity",
          },
          ctx
        ),
      /escapes base directory/
    );
    await assert.rejects(
      () =>
        createTool.handler(
          {
            id: "custom.Evil",
            displayName: "Evil",
            primaryProperty: "evil.val",
            outputPath: "Entities/bad.xml",
          },
          ctx
        ),
      /extension/
    );

    // Direct helper smoke check
    const { xml: directXml } = buildEntityDefinitionXml({
      id: "custom.Note",
      displayName: "Note",
      primaryProperty: "note.text",
    });
    assert.match(directXml, /<Field name="note\.text" type="string"/);
  });
});

describe("entities.ts – MCP Streamable HTTP integration", () => {
  it("exposes ENTITY_TOOLS over MCP tools/list and tools/call", async () => {
    const ctx = createServerContext(loadConfig({}));
    const running = await startHttpServer(
      ctx,
      {
        transport: "http",
        httpHost: "127.0.0.1",
        httpPort: 0,
        httpToken: "entities-test-token",
        showHelp: false,
      },
      ENTITY_TOOLS
    );
    cleanups.push(() => running.close());

    const transport = new StreamableHTTPClientTransport(
      new URL(`http://127.0.0.1:${running.port}/mcp`),
      {
        requestInit: {
          headers: { Authorization: "Bearer entities-test-token" },
        },
      }
    );
    const client = new Client(
      { name: "entities-test-client", version: "0.1.0" },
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
      [
        "entity_list_types",
        "entity_get_schema",
        "entity_build",
        "entity_parse_xml",
        "entity_create_definition",
      ]
    );

    const builtRes = await client.callTool({
      name: "entity_build",
      arguments: {
        type: "maltego.EmailAddress",
        value: "Alice@Example.COM",
        format: "transform_xml",
      },
    });
    assert.equal(builtRes.isError, undefined);
    const payload = JSON.parse(builtRes.content[0].text);
    assert.equal(payload.entity.value, "Alice@example.com");
    assert.match(payload.transformXml, /<Entity Type="maltego\.EmailAddress">/);
  });
});
