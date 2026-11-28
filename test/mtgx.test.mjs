import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { deflateRawSync } from "node:zlib";

const DIST = process.env.MALTEGO_TEST_DIST || "../dist";

const {
  ZipError,
  ZipSecurityError,
  assertSafeZipEntryPath,
  crc32,
  listZipEntries,
  readZip,
  readZipEntry,
  writeZip,
} = await import(`${DIST}/utils/zip.js`);

const {
  MTGX_TOOLS,
  MtgxFormatError,
  graphToGraphml,
  graphmlToGraph,
  mergeGraphIntoMtgx,
  readMtgxFile,
  writeMtgxFile,
} = await import(`${DIST}/modules/mtgx.js`);

const { createServerContext, loadConfig } = await import(`${DIST}/index.js`);

const tempDirs = [];

async function makeWorkspace() {
  const dir = await mkdtemp(path.join(os.tmpdir(), "maltego-mtgx-test-"));
  tempDirs.push(dir);
  const cfg = loadConfig({ MALTEGO_WORKSPACE_DIR: dir });
  const ctx = createServerContext(cfg);
  return { dir, ctx };
}

function getTool(name) {
  const tool = MTGX_TOOLS.find((t) => t.name === name);
  assert.ok(tool, `Expected tool ${name} to exist in MTGX_TOOLS`);
  return tool;
}

/**
 * Build a raw ZIP buffer with an arbitrary (potentially unsafe or bomb-spoofed)
 * entry filename/header to verify reader defenses against untrusted archives.
 */
function craftRawSingleEntryZip({
  name,
  payload,
  compress = false,
  spoofUncompressedSize,
  spoofCrc,
}) {
  const raw = Buffer.isBuffer(payload) ? payload : Buffer.from(payload, "utf8");
  const nameBuf = Buffer.from(name, "utf8");
  const body = compress ? deflateRawSync(raw) : raw;
  const method = compress ? 8 : 0;
  const actualCrc = spoofCrc ?? crc32(raw);
  const declaredUncompressed = spoofUncompressedSize ?? raw.length;

  const lfh = Buffer.alloc(30);
  lfh.writeUInt32LE(0x04034b50, 0);
  lfh.writeUInt16LE(20, 4);
  lfh.writeUInt16LE(0x0800, 6);
  lfh.writeUInt16LE(method, 8);
  lfh.writeUInt16LE(0, 10);
  lfh.writeUInt16LE(0x0021, 12);
  lfh.writeUInt32LE(actualCrc >>> 0, 14);
  lfh.writeUInt32LE(body.length, 18);
  lfh.writeUInt32LE(declaredUncompressed, 22);
  lfh.writeUInt16LE(nameBuf.length, 26);
  lfh.writeUInt16LE(0, 28);

  const cdh = Buffer.alloc(46);
  cdh.writeUInt32LE(0x02014b50, 0);
  cdh.writeUInt16LE(0x0314, 4);
  cdh.writeUInt16LE(20, 6);
  cdh.writeUInt16LE(0x0800, 8);
  cdh.writeUInt16LE(method, 10);
  cdh.writeUInt16LE(0, 12);
  cdh.writeUInt16LE(0x0021, 14);
  cdh.writeUInt32LE(actualCrc >>> 0, 16);
  cdh.writeUInt32LE(body.length, 20);
  cdh.writeUInt32LE(declaredUncompressed, 24);
  cdh.writeUInt16LE(nameBuf.length, 28);
  cdh.writeUInt16LE(0, 30);
  cdh.writeUInt16LE(0, 32);
  cdh.writeUInt16LE(0, 34);
  cdh.writeUInt16LE(0, 36);
  cdh.writeUInt32LE(0, 38);
  cdh.writeUInt32LE(0, 42);

  const cdOffset = lfh.length + nameBuf.length + body.length;
  const cdSize = cdh.length + nameBuf.length;

  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(1, 8);
  eocd.writeUInt16LE(1, 10);
  eocd.writeUInt32LE(cdSize, 12);
  eocd.writeUInt32LE(cdOffset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([lfh, nameBuf, body, cdh, nameBuf, eocd]);
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    await rm(dir, { recursive: true, force: true });
  }
});

describe("zip.ts – deterministic ZIP reader/writer & security defenses", () => {
  it("writes deterministic ZIPs supporting stored and deflated entries with CRC32 round-trip", () => {
    const entriesA = [
      { name: "z/stored.txt", data: "hello stored", compress: false },
      { name: "a/deflated.txt", data: "repeat-".repeat(200), compress: true },
      { name: "empty.txt", data: Buffer.alloc(0) },
    ];
    const entriesB = [entriesA[2], entriesA[0], entriesA[1]];

    const zip1 = writeZip(entriesA);
    const zip2 = writeZip(entriesB);
    assert.equal(Buffer.compare(zip1, zip2), 0);

    const listed = listZipEntries(zip1);
    assert.deepEqual(
      listed.map((e) => e.name),
      ["a/deflated.txt", "empty.txt", "z/stored.txt"]
    );
    assert.equal(listed[0].method, 8);
    assert.equal(listed[1].method, 0);
    assert.equal(listed[2].method, 0);

    const archive = readZip(zip1);
    assert.equal(
      archive.entries.get("a/deflated.txt").toString("utf8"),
      "repeat-".repeat(200)
    );
    assert.equal(archive.entries.get("z/stored.txt").toString("utf8"), "hello stored");
    assert.equal(archive.entries.get("empty.txt").length, 0);

    const single = readZipEntry(zip1, "z/stored.txt");
    assert.equal(single.toString("utf8"), "hello stored");
    assert.equal(readZipEntry(zip1, "missing.txt"), undefined);
  });

  it("rejects zip-slip path traversal on both write and read", () => {
    const badNames = [
      "../escape.txt",
      "foo/../../etc/passwd",
      "/abs/path.txt",
      "C:\\windows\\system32\\cmd.exe",
      "foo\\..\\bar.txt",
      "./dot.txt",
      "bad\x00name.txt",
      "",
    ];

    for (const bad of badNames) {
      assert.throws(() => assertSafeZipEntryPath(bad), ZipSecurityError);
      assert.throws(
        () => writeZip([{ name: bad, data: "x" }]),
        ZipSecurityError
      );
      if (bad.length > 0) {
        const crafted = craftRawSingleEntryZip({ name: bad, payload: "evil" });
        assert.throws(() => listZipEntries(crafted), ZipSecurityError);
        assert.throws(() => readZip(crafted), ZipSecurityError);
      }
    }
  });

  it("rejects zip bombs via entry count, declared size, and spoofed deflate stream caps", () => {
    // 1. Entry count limit
    const many = Array.from({ length: 12 }, (_, i) => ({
      name: `file-${i}.txt`,
      data: "ok",
    }));
    const manyZip = writeZip(many);
    assert.throws(
      () => readZip(manyZip, { maxEntries: 10 }),
      ZipSecurityError
    );

    // 2. Declared uncompressed cap
    const largeZip = writeZip([
      { name: "big.txt", data: "A".repeat(4096), compress: true },
    ]);
    assert.throws(
      () => readZip(largeZip, { maxEntryBytes: 1024 }),
      ZipSecurityError
    );
    assert.throws(
      () => readZip(largeZip, { maxTotalBytes: 2048 }),
      ZipSecurityError
    );

    // 3. Spoofed header uncompressedSize=10 while compressed stream inflates to 50,000 bytes
    const bombPayload = Buffer.alloc(50_000, 0x41);
    const spoofedBomb = craftRawSingleEntryZip({
      name: "bomb.xml",
      payload: bombPayload,
      compress: true,
      spoofUncompressedSize: 10,
    });
    assert.throws(
      () => readZip(spoofedBomb, { maxTotalBytes: 1024, maxEntryBytes: 1024 }),
      ZipSecurityError
    );
  });

  it("rejects corrupt CRC32 and malformed ZIP buffers", () => {
    const badCrc = craftRawSingleEntryZip({
      name: "corrupt.txt",
      payload: "hello",
      spoofCrc: 0xdeadbeef,
    });
    assert.throws(() => readZip(badCrc), ZipError);
    assert.throws(() => readZip(Buffer.from("not a zip")), ZipError);
  });
});

describe("mtgx.ts – Maltego v4.13.0 GraphML schema, helpers & .mtgl detection", () => {
  it("writes Maltego v4.13.0 .mtgx entries and round-trips GraphML XML cleanly", async () => {
    const { dir } = await makeWorkspace();
    const filePath = path.join(dir, "schema.mtgx");

    await writeMtgxFile(
      filePath,
      {
        metadata: { name: "Case Alpha", view: "Main", layout: "Hierarchical" },
        entities: [
          {
            id: "ent-1",
            type: "maltego.Domain",
            value: "example.com & <test>",
            weight: 150,
            bookmark: 2,
            notes: "Primary root domain\nLine 2",
            position: { x: 100, y: 200 },
            properties: [
              { name: "fqdn", type: "string", value: "example.com & <test>" },
              {
                name: "whois-info",
                type: "string",
                value: "Registrar X",
                matchingRule: "loose",
              },
            ],
            displayInformation: [{ name: "Summary", content: "<b>Root</b>" }],
          },
          {
            id: "ent-2",
            type: "maltego.IPv4Address",
            value: "93.184.216.34",
            position: { x: 300, y: 200 },
            properties: [],
          },
        ],
        links: [
          {
            id: "link-1",
            sourceId: "ent-1",
            targetId: "ent-2",
            label: "A record",
            style: 1,
            thickness: 2,
            color: "#ff0000",
            reversed: false,
          },
        ],
      },
      { author: "analyst", subtitle: "Case Alpha" }
    );

    const rawArchive = readZip(await readFile(filePath));
    assert.ok(rawArchive.entries.has("version.properties"));
    assert.ok(rawArchive.entries.has("Graphs/Graph1.properties"));
    assert.ok(rawArchive.entries.has("Graphs/Graph1.graphml"));

    const versionText = rawArchive.entries.get("version.properties").toString("utf8");
    assert.match(versionText, /maltego\.mtz\.version=1\.1/);
    assert.match(versionText, /maltego\.graph\.version=1\.1/);
    assert.match(versionText, /maltego\.pandora\.version=1\.4\.7/);

    const graphmlText = rawArchive.entries.get("Graphs/Graph1.graphml").toString("utf8");
    assert.match(graphmlText, /xmlns:mtg="http:\/\/maltego\.paterva\.com\/xml\/mtgx"/);
    assert.match(graphmlText, /<mtg:VersionInfo/);
    assert.match(graphmlText, /id="d0"/);
    assert.match(graphmlText, /id="d1"/);
    assert.match(graphmlText, /id="d2"/);
    assert.match(graphmlText, /id="d3"/);
    assert.match(graphmlText, /<mtg:EntityRenderer>/);
    assert.match(graphmlText, /<mtg:LinkRenderer\/>/);

    const readBack = await readMtgxFile(filePath);
    assert.equal(readBack.graph.entities.length, 2);
    assert.equal(readBack.graph.entities[0].value, "example.com & <test>");
    assert.equal(readBack.graph.entities[0].bookmark, 2);
    assert.equal(readBack.graph.entities[0].notes, "Primary root domain\nLine 2");
    assert.equal(readBack.graph.entities[0].weight, 150);
    assert.deepEqual(readBack.graph.entities[0].position, { x: 100, y: 200 });
    assert.equal(readBack.graph.entities[0].displayInformation[0].content, "<b>Root</b>");
    assert.equal(readBack.graph.links.length, 1);
    assert.equal(readBack.graph.links[0].sourceId, "ent-1");
    assert.equal(readBack.graph.links[0].targetId, "ent-2");
    assert.equal(readBack.graph.links[0].label, "A record");
    assert.equal(readBack.graph.links[0].style, 1);
    assert.equal(readBack.graph.links[0].thickness, 2);
    assert.equal(readBack.graph.links[0].color, "#ff0000");

    // Standalone graphToGraphml / graphmlToGraph round-trip
    const standalone = graphToGraphml(readBack.graph);
    const reparsed = graphmlToGraph(standalone);
    assert.equal(reparsed.entities.length, 2);
    assert.equal(reparsed.links.length, 1);
  });

  it("merges graphs into existing .mtgx with deduplication and link remapping", async () => {
    const { dir } = await makeWorkspace();
    const filePath = path.join(dir, "merge.mtgx");
    await writeMtgxFile(filePath, {
      metadata: { name: "MergeTest" },
      entities: [
        {
          id: "ent-1",
          type: "maltego.Domain",
          value: "example.com",
          properties: [],
        },
      ],
      links: [],
    });

    const merged = await mergeGraphIntoMtgx(
      filePath,
      {
        entities: [
          {
            id: "temp-dom",
            type: "maltego.Domain",
            value: "example.com",
            properties: [],
          },
          {
            id: "temp-ip",
            type: "maltego.IPv4Address",
            value: "1.2.3.4",
            properties: [],
          },
        ],
        links: [
          {
            sourceId: "temp-dom",
            targetId: "temp-ip",
            label: "resolves",
          },
        ],
      },
      { deduplicateEntities: true }
    );

    assert.equal(merged.skippedEntities, 1);
    assert.equal(merged.addedEntities.length, 1);
    assert.equal(merged.graph.entities.length, 2);
    assert.equal(merged.graph.links.length, 1);
    assert.equal(merged.graph.links[0].sourceId, "ent-1");
    assert.equal(merged.graph.links[0].targetId, merged.addedEntities[0].id);
  });

  it("detects .mtgl (Pandora/Lucene) archives cleanly without crashing", async () => {
    const { dir, ctx } = await makeWorkspace();
    const mtglPath = path.join(dir, "legacy.mtgl");
    const renamedMtglPath = path.join(dir, "disguised.mtgx");

    const mtglZip = writeZip([
      {
        name: "version.properties",
        data: "maltego.mtz.version=1.1\nmaltego.graph.version=1.3\nmaltego.pandora.version=1.4.7\n",
      },
      {
        name: "Graphs/Graph1/DataEntities/_0.cfs",
        data: Buffer.from([1, 2, 3, 4]),
      },
      {
        name: "Collection/collection-nodes.data",
        data: Buffer.from([5, 6, 7]),
      },
    ]);
    await writeFile(mtglPath, mtglZip);
    await writeFile(renamedMtglPath, mtglZip);

    await assert.rejects(
      () => readMtgxFile(mtglPath),
      (err) =>
        err instanceof MtgxFormatError &&
        err.code === "UNSUPPORTED_MTGL_FORMAT" &&
        /Lucene/i.test(err.message) &&
        /GraphML/i.test(err.message)
    );

    const inspectTool = getTool("mtgx_inspect");
    const resp = await inspectTool.handler({ path: "disguised.mtgx" }, ctx);
    assert.equal(resp.isError, true);
    const parsed = JSON.parse(resp.content[0].text);
    assert.equal(parsed.error, "UNSUPPORTED_MTGL_FORMAT");
    assert.equal(parsed.detected_format, "mtgl-pandora-lucene");
    assert.match(parsed.message, /Lucene/i);
    assert.match(parsed.suggestion, /\.mtgx/);
  });
});

describe("MTGX_TOOLS – full end-to-end tool lifecycle & validation", () => {
  it("executes create -> add_entities -> add_links -> inspect -> query_graph -> update_entity -> remove_entities -> export_graphml", async () => {
    const { dir, ctx } = await makeWorkspace();
    const relPath = "case/investigation.mtgx";

    const createTool = getTool("mtgx_create");
    const addEntitiesTool = getTool("mtgx_add_entities");
    const addLinksTool = getTool("mtgx_add_links");
    const inspectTool = getTool("mtgx_inspect");
    const queryTool = getTool("mtgx_query_graph");
    const updateTool = getTool("mtgx_update_entity");
    const removeTool = getTool("mtgx_remove_entities");
    const exportTool = getTool("mtgx_export_graphml");

    // 1. mtgx_create
    const created = await createTool.handler(
      {
        path: relPath,
        metadata: { name: "Investigation 1", author: "tester" },
        entities: [
          {
            id: "dom-1",
            type: "maltego.Domain",
            value: "corp.example.com",
            bookmark: 1,
            notes: "Initial target",
            properties: { registrar: "ExampleReg" },
          },
        ],
      },
      ctx
    );
    assert.equal(created.created, true);
    assert.equal(created.entityCount, 1);

    // 2. mtgx_add_entities (auto IDs + grid layout)
    const addedEnts = await addEntitiesTool.handler(
      {
        path: relPath,
        entities: [
          {
            type: "maltego.IPv4Address",
            value: "198.51.100.10",
            properties: [{ name: "asn", type: "int", value: "64512" }],
          },
          {
            type: "maltego.AS",
            value: "64512",
            bookmark: 3,
            notes: "Edge ASN",
          },
          {
            type: "maltego.Person",
            value: "Alice Example",
          },
        ],
      },
      ctx
    );
    assert.equal(addedEnts.addedCount, 3);
    assert.equal(addedEnts.totalEntities, 4);
    const ipId = addedEnts.addedEntities[0].id;
    const asnId = addedEnts.addedEntities[1].id;
    const personId = addedEnts.addedEntities[2].id;
    assert.ok(addedEnts.addedEntities[0].position);
    assert.notDeepEqual(
      addedEnts.addedEntities[0].position,
      addedEnts.addedEntities[1].position
    );

    // 3. mtgx_add_links
    const addedLinks = await addLinksTool.handler(
      {
        path: relPath,
        links: [
          { sourceId: "dom-1", targetId: ipId, label: "resolves_to" },
          { sourceId: ipId, targetId: asnId, label: "announced_by" },
          { sourceId: "dom-1", targetId: personId, label: "registrant" },
        ],
      },
      ctx
    );
    assert.equal(addedLinks.addedCount, 3);
    assert.equal(addedLinks.totalLinks, 3);

    // 4. mtgx_inspect (pagination & include_properties=false)
    const inspected = await inspectTool.handler(
      { path: relPath, limit: 2, offset: 1, include_properties: false },
      ctx
    );
    assert.equal(inspected.summary.entityCount, 4);
    assert.equal(inspected.summary.linkCount, 3);
    assert.equal(inspected.summary.bookmarkedCount, 2);
    assert.equal(inspected.pagination.returnedEntities, 2);
    assert.equal(inspected.pagination.hasMoreEntities, true);
    assert.equal(inspected.entities[0].properties, undefined);

    // 5. mtgx_query_graph: filter by type, value_substring, property, bookmark, and k-hop BFS
    const byType = await queryTool.handler(
      { path: relPath, type: "maltego.IPv4Address" },
      ctx
    );
    assert.equal(byType.matchedEntityCount, 1);
    assert.equal(byType.entities[0].id, ipId);

    const bySub = await queryTool.handler(
      { path: relPath, value_substring: "ALICE" },
      ctx
    );
    assert.equal(bySub.matchedEntityCount, 1);
    assert.equal(bySub.entities[0].id, personId);

    const byProp = await queryTool.handler(
      { path: relPath, property: { name: "registrar", substring: "examplereg" } },
      ctx
    );
    assert.equal(byProp.matchedEntityCount, 1);
    assert.equal(byProp.entities[0].id, "dom-1");

    const byBm = await queryTool.handler(
      { path: relPath, bookmark: 3 },
      ctx
    );
    assert.equal(byBm.matchedEntityCount, 1);
    assert.equal(byBm.entities[0].id, asnId);

    const hop1 = await queryTool.handler(
      { path: relPath, entity_id: "dom-1", hops: 1 },
      ctx
    );
    assert.equal(hop1.matchedEntityCount, 3); // dom-1, ipId, personId
    assert.equal(hop1.distances["dom-1"], 0);
    assert.equal(hop1.distances[ipId], 1);
    assert.equal(hop1.distances[asnId], undefined);

    const hop2 = await queryTool.handler(
      { path: relPath, entity_id: "dom-1", hops: 2 },
      ctx
    );
    assert.equal(hop2.matchedEntityCount, 4);
    assert.equal(hop2.distances[asnId], 2);
    assert.equal(hop2.inducedLinkCount, 3);

    // 6. mtgx_update_entity
    const updated = await updateTool.handler(
      {
        path: relPath,
        entity_id: ipId,
        value: "198.51.100.99",
        properties: { asn: "64513", rdns: "edge.corp.example.com" },
        notes: "Updated IP",
        bookmark: 4,
        position: { x: 500, y: 600 },
        weight: 220,
      },
      ctx
    );
    assert.equal(updated.updated, true);
    assert.equal(updated.entity.value, "198.51.100.99");
    assert.equal(updated.entity.bookmark, 4);
    assert.equal(updated.entity.notes, "Updated IP");
    assert.equal(updated.entity.weight, 220);
    assert.deepEqual(updated.entity.position, { x: 500, y: 600 });

    // 7. mtgx_remove_entities (cascade deletes incident links)
    const removed = await removeTool.handler(
      { path: relPath, entity_ids: [ipId, "nonexistent-id"] },
      ctx
    );
    assert.deepEqual(removed.removedEntityIds, [ipId]);
    assert.deepEqual(removed.missingEntityIds, ["nonexistent-id"]);
    assert.equal(removed.removedLinkIds.length, 2); // resolves_to + announced_by
    assert.equal(removed.remainingEntityCount, 3);
    assert.equal(removed.remainingLinkCount, 1);

    // 8. mtgx_export_graphml (inline XML + file write .graphml + .json)
    const exportedStr = await exportTool.handler({ path: relPath }, ctx);
    assert.equal(exportedStr.format, "graphml");
    assert.match(exportedStr.content, /<graphml /);
    assert.match(exportedStr.content, /corp\.example\.com/);

    const exportedFile = await exportTool.handler(
      { path: relPath, output_path: "case/out.graphml" },
      ctx
    );
    assert.equal(exportedFile.format, "graphml");
    assert.ok(exportedFile.bytesWritten > 100);
    const writtenGraphml = await readFile(path.join(dir, "case/out.graphml"), "utf8");
    assert.match(writtenGraphml, /<mtg:MaltegoEntity/);

    const exportedJson = await exportTool.handler(
      { path: relPath, output_path: "case/out.json" },
      ctx
    );
    assert.equal(exportedJson.format, "json");
    const parsedJson = JSON.parse(
      await readFile(path.join(dir, "case/out.json"), "utf8")
    );
    assert.equal(parsedJson.entities.length, 3);
    assert.equal(parsedJson.links.length, 1);
  });

  it("rejects invalid inputs, missing endpoints, overwrite conflicts, and path traversal", async () => {
    const { ctx } = await makeWorkspace();
    const createTool = getTool("mtgx_create");
    const addLinksTool = getTool("mtgx_add_links");
    const updateTool = getTool("mtgx_update_entity");
    const queryTool = getTool("mtgx_query_graph");

    await createTool.handler(
      {
        path: "test.mtgx",
        entities: [{ id: "e1", type: "maltego.Domain", value: "a.com" }],
      },
      ctx
    );

    // Overwrite blocked unless overwrite: true
    await assert.rejects(
      () => createTool.handler({ path: "test.mtgx" }, ctx),
      /already exists/
    );

    // Link referencing missing target entity
    await assert.rejects(
      () =>
        addLinksTool.handler(
          {
            path: "test.mtgx",
            links: [{ sourceId: "e1", targetId: "missing-ent" }],
          },
          ctx
        ),
      /does not exist/
    );

    // Update unknown entity
    await assert.rejects(
      () =>
        updateTool.handler(
          { path: "test.mtgx", entity_id: "unknown", value: "b.com" },
          ctx
        ),
      /not found/
    );

    // BFS unknown seed entity
    await assert.rejects(
      () =>
        queryTool.handler(
          { path: "test.mtgx", entity_id: "unknown", hops: 1 },
          ctx
        ),
      /not found/
    );

    // Path traversal & invalid extension
    await assert.rejects(
      () => createTool.handler({ path: "../../outside.mtgx" }, ctx),
      /escapes base directory/
    );
    await assert.rejects(
      () => createTool.handler({ path: "bad.exe" }, ctx),
      /extension/
    );
  });

  it("generates base-36 Maltego IDs without hyphens, maps all 23 primary properties, and preserves extra ZIP entries & author", async () => {
    const { dir, ctx } = await makeWorkspace();
    const filePath = path.join(dir, "preserve.mtgx");

    const addEntitiesTool = getTool("mtgx_add_entities");
    const addLinksTool = getTool("mtgx_add_links");
    const updateTool = getTool("mtgx_update_entity");
    const removeTool = getTool("mtgx_remove_entities");

    // Seed archive with extra entries, custom author, and all 7 previously unmapped types
    await writeMtgxFile(
      filePath,
      {
        metadata: { name: "PreserveTest" },
        entities: [
          { type: "maltego.Port", value: "443", properties: [] },
          { type: "maltego.Alias", value: "jdoe", properties: [] },
          { type: "maltego.Hash", value: "d41d8cd98f00b204e9800998ecf8427e", properties: [] },
          { type: "maltego.Service", value: "443/nginx", properties: [] },
          { type: "maltego.Document", value: "https://example.com/a.pdf", properties: [] },
          { type: "maltego.File", value: "payload.bin", properties: [] },
          { type: "maltego.Affiliation", value: "Alice Smith", properties: [] },
        ],
        links: [{ sourceId: "ent1", targetId: "ent2", label: "uses" }],
      },
      {
        author: "original-analyst",
        extraEntries: [
          { name: "Entities/custom.Foo.entity", data: "<MaltegoEntity id=\"custom.Foo\"/>" },
          { name: "Icons/custom.png", data: Buffer.from([0x89, 0x50, 0x4e, 0x47]) },
        ],
      }
    );

    const initial = await readMtgxFile(filePath);
    for (const ent of initial.graph.entities) {
      assert.match(ent.id, /^[0-9a-z]+$/);
    }
    assert.match(initial.graph.links[0].id, /^[0-9a-z]+$/);

    const portEnt = initial.graph.entities[0];
    assert.equal(portEnt.properties[0].name, "port.number");
    assert.equal(portEnt.properties[0].type, "int");
    assert.equal(initial.graph.entities[1].properties[0].name, "alias");
    assert.equal(initial.graph.entities[2].properties[0].name, "hash");
    assert.equal(initial.graph.entities[3].properties[0].name, "service.name");
    assert.equal(initial.graph.entities[4].properties[0].name, "url");
    assert.equal(initial.graph.entities[4].properties[0].type, "url");
    assert.equal(initial.graph.entities[5].properties[0].name, "description");
    assert.equal(initial.graph.entities[6].properties[0].name, "person.name");

    // Mutate across all mutating tools
    const added = await addEntitiesTool.handler(
      {
        path: "preserve.mtgx",
        entities: [{ type: "maltego.Domain", value: "added.example.com" }],
      },
      ctx
    );
    const addedId = added.addedEntities[0].id;
    assert.match(addedId, /^[0-9a-z]+$/);

    const addedLinks = await addLinksTool.handler(
      {
        path: "preserve.mtgx",
        links: [{ sourceId: addedId, targetId: "ent1", label: "port" }],
      },
      ctx
    );
    assert.match(addedLinks.addedLinks[0].id, /^[0-9a-z]+$/);

    const updatedPort = await updateTool.handler(
      { path: "preserve.mtgx", entity_id: "ent1", value: "8443" },
      ctx
    );
    assert.equal(updatedPort.entity.value, "8443");
    assert.deepEqual(
      updatedPort.entity.properties.map((p) => [p.name, p.value]),
      [["port.number", "8443"]]
    );

    await removeTool.handler(
      { path: "preserve.mtgx", entity_ids: [addedId] },
      ctx
    );

    // Verify extra ZIP entries and author survived every mutation
    const after = await readMtgxFile(filePath);
    assert.equal(after.graphProperties["author"], "original-analyst");
    assert.ok(after.entries.includes("Entities/custom.Foo.entity"));
    assert.ok(after.entries.includes("Icons/custom.png"));
    const zipEntries = readZip(await readFile(filePath)).entries;
    assert.equal(
      zipEntries.get("Entities/custom.Foo.entity").toString("utf8"),
      "<MaltegoEntity id=\"custom.Foo\"/>"
    );
    assert.deepEqual(
      zipEntries.get("Icons/custom.png"),
      Buffer.from([0x89, 0x50, 0x4e, 0x47])
    );
  });
});
