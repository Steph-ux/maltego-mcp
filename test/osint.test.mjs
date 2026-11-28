import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import dgram from "node:dgram";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

const DIST = process.env.MALTEGO_TEST_DIST || "../dist";

const {
  OSINT_TOOLS,
  runDomainToDns,
  runIpAnalyze,
  runWebsiteAndTls,
  runExtractEntities,
  runOsintPipeline,
} = await import(`${DIST}/modules/osint.js`);

const {
  parseXml,
  findChildElement,
  findChildElements,
  getElementText,
} = await import(`${DIST}/utils/xml.js`);

const { readMtgxFile, graphToGraphml } = await import(`${DIST}/modules/mtgx.js`);

const cleanups = [];
afterEach(async () => {
  while (cleanups.length > 0) {
    const fn = cleanups.pop();
    await fn();
  }
});

function makeContext(overrides = {}) {
  return {
    config: {
      maltegoBin: "/usr/bin/maltego",
      maltegoHome: "/tmp/maltego-home",
      workspaceDir: process.cwd(),
      pythonBin: "python3",
      transformTimeoutMs: 10_000,
      maxGraphBytes: 32 * 1024 * 1024,
      allowExternalTransforms: false,
      ...overrides,
    },
    startedAt: new Date().toISOString(),
  };
}

// ── Minimal Deterministic Local UDP DNS Server ────────────────────────────────

function encodeDnsName(name) {
  const cleaned = name.replace(/\.$/, "");
  if (!cleaned) return Buffer.from([0]);
  const parts = cleaned.split(".");
  const bufs = [];
  for (const part of parts) {
    const label = Buffer.from(part, "utf8");
    bufs.push(Buffer.from([label.length]), label);
  }
  bufs.push(Buffer.from([0]));
  return Buffer.concat(bufs);
}

function decodeDnsName(buf, offset) {
  const labels = [];
  let pos = offset;
  while (pos < buf.length) {
    const len = buf[pos];
    if (len === 0) {
      pos += 1;
      break;
    }
    pos += 1;
    labels.push(buf.subarray(pos, pos + len).toString("utf8"));
    pos += len;
  }
  return { name: labels.join(".").toLowerCase(), nextOffset: pos };
}

function encodeIpv6Buffer(ip) {
  const [leftRaw, rightRaw] = ip.toLowerCase().split("::");
  const left = leftRaw ? leftRaw.split(":").map((x) => Number.parseInt(x, 16)) : [];
  const right = rightRaw ? rightRaw.split(":").map((x) => Number.parseInt(x, 16)) : [];
  const zeros = rightRaw !== undefined ? 8 - left.length - right.length : 0;
  const words = [...left, ...Array(zeros).fill(0), ...right];
  const out = Buffer.alloc(16);
  for (let i = 0; i < 8; i++) {
    out.writeUInt16BE(words[i] ?? 0, i * 2);
  }
  return out;
}

async function startMockDnsServer(zones) {
  const socket = dgram.createSocket("udp4");
  const TYPE_MAP = { A: 1, NS: 2, CNAME: 5, PTR: 12, MX: 15, TXT: 16, AAAA: 28 };

  socket.on("message", (msg, rinfo) => {
    const id = msg.subarray(0, 2);
    const { name, nextOffset } = decodeDnsName(msg, 12);
    const qtype = msg.readUInt16BE(nextOffset);
    const qclass = msg.readUInt16BE(nextOffset + 2);
    const question = msg.subarray(12, nextOffset + 4);

    const typeEntry = Object.entries(TYPE_MAP).find(([, code]) => code === qtype);
    const typeName = typeEntry?.[0];
    const zone = zones[name];
    const records = typeName && zone ? zone[typeName] ?? [] : [];

    const answers = [];
    for (const rec of records) {
      let rdata;
      if (qtype === 1) {
        rdata = Buffer.from(rec.split(".").map((x) => Number.parseInt(x, 10)));
      } else if (qtype === 28) {
        rdata = encodeIpv6Buffer(rec);
      } else if (qtype === 2 || qtype === 5 || qtype === 12) {
        rdata = encodeDnsName(rec);
      } else if (qtype === 15) {
        const pref = Buffer.alloc(2);
        pref.writeUInt16BE(rec.priority, 0);
        rdata = Buffer.concat([pref, encodeDnsName(rec.exchange)]);
      } else if (qtype === 16) {
        const txtBuf = Buffer.from(rec, "utf8");
        rdata = Buffer.concat([Buffer.from([txtBuf.length]), txtBuf]);
      } else {
        continue;
      }

      const header = Buffer.alloc(12);
      header.writeUInt16BE(0xc00c, 0); // pointer to question name
      header.writeUInt16BE(qtype, 2);
      header.writeUInt16BE(qclass, 4);
      header.writeUInt32BE(60, 6);
      header.writeUInt16BE(rdata.length, 10);
      answers.push(Buffer.concat([header, rdata]));
    }

    const rcode = zone ? 0 : 3; // NXDOMAIN if zone absent
    const flags = Buffer.alloc(2);
    flags.writeUInt16BE(0x8180 | rcode, 0);
    const counts = Buffer.alloc(8);
    counts.writeUInt16BE(1, 0);
    counts.writeUInt16BE(answers.length, 2);

    const response = Buffer.concat([id, flags, counts, question, ...answers]);
    socket.send(response, rinfo.port, rinfo.address);
  });

  await new Promise((resolve) => socket.bind(0, "127.0.0.1", resolve));
  const addr = socket.address();
  cleanups.push(
    () =>
      new Promise((resolve) => {
        socket.close(() => resolve());
      })
  );
  return `127.0.0.1:${addr.port}`;
}

function assertValidMaltegoOutputs(res) {
  assert.ok(res.graph && Array.isArray(res.graph.entities) && Array.isArray(res.graph.links));
  assert.equal(typeof res.graphml, "string");
  assert.equal(typeof res.transform_xml, "string");

  const graphmlDoc = parseXml(res.graphml);
  assert.equal(graphmlDoc.root.name, "graphml");
  assert.equal(
    graphmlDoc.root.attributes["xmlns:mtg"],
    "http://maltego.paterva.com/xml/mtgx"
  );
  const graphEl = findChildElement(graphmlDoc.root, "graph");
  assert.ok(graphEl);
  const nodeEls = findChildElements(graphEl, "node");
  const edgeEls = findChildElements(graphEl, "edge");
  assert.equal(nodeEls.length, res.graph.entities.length);
  assert.equal(edgeEls.length, res.graph.links.length);

  for (const nodeEl of nodeEls) {
    assert.match(nodeEl.attributes.id, /^[0-9a-z]{1,12}$/);
    const d0 = findChildElements(nodeEl, "data").find((d) => d.attributes.key === "d0");
    const mEnt = d0 ? findChildElement(d0, "mtg:MaltegoEntity") : undefined;
    assert.ok(mEnt);
    assert.match(mEnt.attributes.id, /^[0-9a-z]{1,12}$/);
  }
  for (const edgeEl of edgeEls) {
    assert.match(edgeEl.attributes.id, /^[0-9a-z]{1,12}$/);
    const d2 = findChildElements(edgeEl, "data").find((d) => d.attributes.key === "d2");
    const mLnk = d2 ? findChildElement(d2, "mtg:MaltegoLink") : undefined;
    assert.ok(mLnk);
    assert.match(mLnk.attributes.id, /^[0-9a-z]{1,12}$/);
  }

  const txDoc = parseXml(res.transform_xml);
  assert.equal(txDoc.root.name, "MaltegoMessage");
  const respMsg = findChildElement(txDoc.root, "MaltegoTransformResponseMessage");
  assert.ok(respMsg);
  const entitiesEl = findChildElement(respMsg, "Entities");
  assert.ok(entitiesEl);
  assert.equal(
    findChildElements(entitiesEl, "Entity").length,
    res.graph.entities.length
  );
}

// ── Tests ─────────────────────────────────────────────────────────────────────

describe("OSINT_TOOLS registry", () => {
  it("exports all 5 expected OSINT MCP tools", () => {
    assert.deepEqual(
      OSINT_TOOLS.map((t) => t.name),
      [
        "osint_domain_to_dns",
        "osint_ip_analyze",
        "osint_website_and_tls",
        "osint_extract_entities",
        "osint_run_pipeline",
      ]
    );
    for (const tool of OSINT_TOOLS) {
      assert.equal(tool.inputSchema.type, "object");
      assert.equal(typeof tool.handler, "function");
    }
  });
});

describe("osint_domain_to_dns", () => {
  it("resolves A, AAAA, MX, NS, CNAME, TXT + SPF/DMARC via local UDP DNS and emits GraphML & Transform XML", async () => {
    const nameserver = await startMockDnsServer({
      "example.test": {
        A: ["93.184.216.34"],
        AAAA: ["2001:db8::1"],
        MX: [{ priority: 10, exchange: "mail.example.test" }],
        NS: ["ns1.example.test"],
        CNAME: ["alias.example.test"],
        TXT: ["v=spf1 ip4:198.51.100.10 ip4:198.51.100.0/24 include:_spf.partner.test -all"],
      },
      "_dmarc.example.test": {
        TXT: ["v=DMARC1; p=reject; sp=quarantine; pct=100; rua=mailto:dmarc@example.test"],
      },
    });

    const ctx = makeContext({ allowExternalTransforms: false });
    const res = await runDomainToDns(
      { domain: "Example.Test.", nameserver },
      ctx
    );

    assertValidMaltegoOutputs(res);
    assert.equal(res.domain, "example.test");
    assert.deepEqual(res.records.A, ["93.184.216.34"]);
    assert.deepEqual(res.records.AAAA, ["2001:db8::1"]);
    assert.equal(res.records.MX[0].exchange, "mail.example.test");
    assert.equal(res.spf.length, 1);
    assert.deepEqual(res.spf[0].ip4, ["198.51.100.10", "198.51.100.0/24"]);
    assert.deepEqual(res.spf[0].includes, ["_spf.partner.test"]);
    assert.equal(res.spf[0].allQualifier, "-all");
    assert.equal(res.dmarc.length, 1);
    assert.equal(res.dmarc[0].policy, "reject");

    const types = new Set(res.graph.entities.map((e) => e.type));
    assert.ok(types.has("maltego.Domain"));
    assert.ok(types.has("maltego.IPv4Address"));
    assert.ok(types.has("maltego.IPv6Address"));
    assert.ok(types.has("maltego.MXRecord"));
    assert.ok(types.has("maltego.NSRecord"));
    assert.ok(types.has("maltego.DNSName"));
    assert.ok(types.has("maltego.Netblock"));
    assert.ok(types.has("maltego.EmailAddress"));
    assert.ok(types.has("maltego.Phrase"));

    const txDoc = parseXml(res.transform_xml);
    const respMsg = findChildElement(txDoc.root, "MaltegoTransformResponseMessage");
    const firstEntity = findChildElements(findChildElement(respMsg, "Entities"), "Entity")[0];
    assert.equal(firstEntity.attributes.Type, "maltego.Domain");
    assert.equal(getElementText(findChildElement(firstEntity, "Value")), "example.test");
  });

  it("blocks external/system DNS queries when allowExternalTransforms is false", async () => {
    const ctx = makeContext({ allowExternalTransforms: false });
    await assert.rejects(
      () => runDomainToDns({ domain: "example.com" }, ctx),
      /External DNS lookup blocked/
    );
    await assert.rejects(
      () => runDomainToDns({ domain: "example.com", nameserver: "8.8.8.8" }, ctx),
      /External network access blocked/
    );
  });
});

describe("osint_ip_analyze", () => {
  it("classifies RFC1918, loopback, link-local, CGNAT, multicast, IPv6, and public IPs", async () => {
    const ctx = makeContext({ allowExternalTransforms: false });

    const cases = [
      { ip: "10.1.2.3", internal: true, category: "rfc1918" },
      { ip: "172.16.5.4", internal: true, category: "rfc1918" },
      { ip: "192.168.1.50", internal: true, category: "rfc1918" },
      { ip: "127.0.0.1", internal: true, category: "loopback" },
      { ip: "169.254.10.20", internal: true, category: "link-local" },
      { ip: "100.64.5.1", internal: true, category: "cgnat" },
      { ip: "224.0.0.1", internal: true, category: "multicast" },
      { ip: "8.8.8.8", internal: false, category: "public" },
      { ip: "::1", internal: true, category: "loopback" },
      { ip: "fe80::1", internal: true, category: "link-local" },
      { ip: "fc00::1", internal: true, category: "unique-local" },
      { ip: "ff02::1", internal: true, category: "multicast" },
      { ip: "2001:4860:4860::8888", internal: false, category: "public" },
    ];

    for (const c of cases) {
      const res = await runIpAnalyze({ ip: c.ip }, ctx);
      assertValidMaltegoOutputs(res);
      assert.equal(res.classification.internal, c.internal, c.ip);
      assert.equal(res.classification.category, c.category, c.ip);
      const ipEnt = res.graph.entities[0];
      const internalProp = ipEnt.properties.find(
        (p) => p.name === "ipaddress.internal"
      );
      assert.equal(internalProp?.value, String(c.internal));
    }

    await assert.rejects(() => runIpAnalyze({ ip: "999.1.1.1" }, ctx), /Invalid IP/);
  });

  it("performs PTR reverse DNS and local RDAP enrichment while enforcing external guards", async () => {
    const nameserver = await startMockDnsServer({
      "1.168.192.in-addr.arpa": { PTR: [] },
      "10.0.0.10.in-addr.arpa": { PTR: ["db.internal.test"] },
    });

    const rdapServer = http.createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/rdap+json" });
      res.end(
        JSON.stringify({
          handle: "NET-198-51-100-0-1",
          name: "TEST-NET-2",
          country: "US",
          cidr0_cidrs: [{ v4prefix: "198.51.100.0", length: 24 }],
          arin_originas0_originautnums: [64512],
          entities: [
            {
              vcardArray: [
                "vcard",
                [
                  ["fn", {}, "text", "Example Network Org"],
                  ["adr", {}, "text", ["", "", "", "Austin", "TX", "", "US"]],
                ],
              ],
            },
          ],
        })
      );
    });
    await new Promise((resolve) => rdapServer.listen(0, "127.0.0.1", resolve));
    const rdapPort = rdapServer.address().port;
    cleanups.push(() => new Promise((resolve) => rdapServer.close(() => resolve())));

    const ctx = makeContext({ allowExternalTransforms: false });
    const res = await runIpAnalyze(
      {
        ip: "10.0.0.10",
        reverse_dns: true,
        nameserver,
        include_whois: true,
        rdap_url: `http://127.0.0.1:${rdapPort}/ip/10.0.0.10`,
      },
      ctx
    );

    assertValidMaltegoOutputs(res);
    assert.deepEqual(res.ptr_hostnames, ["db.internal.test"]);
    assert.equal(res.rdap.asn, "64512");
    const types = new Set(res.graph.entities.map((e) => e.type));
    assert.ok(types.has("maltego.DNSName"));
    assert.ok(types.has("maltego.AS"));
    assert.ok(types.has("maltego.Netblock"));
    assert.ok(types.has("maltego.Organization"));
    assert.ok(types.has("maltego.Location"));

    // External WHOIS/RDAP without local rdap_url must be blocked when allowExternalTransforms=false
    await assert.rejects(
      () => runIpAnalyze({ ip: "8.8.8.8", include_whois: true }, ctx),
      /External network access blocked/
    );
    await assert.rejects(
      () => runIpAnalyze({ ip: "8.8.8.8", reverse_dns: true }, ctx),
      /External DNS lookup blocked/
    );
  });
});

describe("osint_website_and_tls", () => {
  it("fetches local HTTP page, extracts metadata/links/emails, and blocks external targets & redirects", async () => {
    const server = http.createServer((req, res) => {
      if (req.url === "/redir-external") {
        res.writeHead(302, { Location: "https://external.example.com/secret" });
        res.end();
        return;
      }
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        Server: "MockHTTP/1.0",
        "X-Powered-By": "NodeTest",
      });
      res.end(`
        <html>
          <head>
            <title>Local Lab &amp; Portal</title>
            <meta name="generator" content="MaltegoTestCMS 2.1">
          </head>
          <body>
            <a href="/about">About</a>
            <a href="https://partner.example.org/docs">Partner</a>
            <a href="mailto:sec@partner.example.org">Contact</a>
          </body>
        </html>
      `);
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = server.address().port;
    cleanups.push(() => new Promise((resolve) => server.close(() => resolve())));

    const ctx = makeContext({ allowExternalTransforms: false });
    const res = await runWebsiteAndTls(
      { url: `http://127.0.0.1:${port}/` },
      ctx
    );

    assertValidMaltegoOutputs(res);
    assert.equal(res.http.status, 200);
    assert.equal(res.http.title, "Local Lab & Portal");
    assert.deepEqual(res.http.tech_hints, [
      "Server: MockHTTP/1.0",
      "X-Powered-By: NodeTest",
      "Generator: MaltegoTestCMS 2.1",
    ]);
    assert.ok(res.http.extracted_links.includes(`http://127.0.0.1:${port}/about`));
    assert.ok(res.http.extracted_links.includes("https://partner.example.org/docs"));
    assert.ok(res.http.extracted_emails.includes("sec@partner.example.org"));

    await assert.rejects(
      () => runWebsiteAndTls({ url: "https://example.com/" }, ctx),
      /External network access blocked/
    );
    await assert.rejects(
      () => runWebsiteAndTls({ url: `http://127.0.0.1:${port}/redir-external` }, ctx),
      /External network access blocked/
    );
  });

  it("inspects local HTTPS TLS certificate SANs, Subject/Issuer Org, and enforces reject_unauthorized", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "maltego-tls-test-"));
    cleanups.push(() => rm(tmpDir, { recursive: true, force: true }));

    const keyPath = path.join(tmpDir, "key.pem");
    const certPath = path.join(tmpDir, "cert.pem");
    await execFileAsync("openssl", [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-keyout",
      keyPath,
      "-out",
      certPath,
      "-days",
      "7",
      "-subj",
      "/CN=localhost/O=Maltego Local Org",
      "-addext",
      "subjectAltName=DNS:localhost,DNS:app.local.test,IP:127.0.0.1",
    ]);

    const { readFileSync } = await import("node:fs");
    const httpsServer = https.createServer(
      {
        key: readFileSync(keyPath),
        cert: readFileSync(certPath),
      },
      (_req, res) => {
        res.writeHead(200, { "Content-Type": "text/html", Server: "LocalTLS/2.0" });
        res.end("<html><head><title>TLS Test</title></head><body>ok</body></html>");
      }
    );
    await new Promise((resolve) => httpsServer.listen(0, "127.0.0.1", resolve));
    const port = httpsServer.address().port;
    cleanups.push(() => new Promise((resolve) => httpsServer.close(() => resolve())));

    const ctx = makeContext({ allowExternalTransforms: false });

    // Default reject_unauthorized=true rejects self-signed cert
    await assert.rejects(
      () => runWebsiteAndTls({ url: `https://127.0.0.1:${port}/` }, ctx)
    );

    const res = await runWebsiteAndTls(
      { url: `https://127.0.0.1:${port}/`, reject_unauthorized: false },
      ctx
    );
    assertValidMaltegoOutputs(res);
    assert.equal(res.http.status, 200);
    assert.equal(res.http.title, "TLS Test");
    assert.ok(res.tls);
    assert.equal(res.tls.subject.O, "Maltego Local Org");
    assert.ok(res.tls.sanDnsNames.includes("localhost"));
    assert.ok(res.tls.sanDnsNames.includes("app.local.test"));
    assert.ok(res.tls.sanIps.includes("127.0.0.1"));

    const types = new Set(res.graph.entities.map((e) => e.type));
    assert.ok(types.has("maltego.Website"));
    assert.ok(types.has("maltego.DNSName"));
    assert.ok(types.has("maltego.Organization"));
  });
});

describe("osint_extract_entities", () => {
  it("extracts deduplicated emails, domains, IPs, URLs, hashes, and phones with counts", async () => {
    const ctx = makeContext();
    const sampleText = [
      "Contact alice@corp.example.org and alice@corp.example.org or bob@mail.example.net.",
      "Visit https://portal.corp.example.org/login?id=1 and ignore report.txt or photo.png.",
      "Server 192.168.10.25 talked to 192.168.10.25 and 10.0.0.5 on 2026-11-27.",
      "Call +1-415-555-0199 or (415) 555-0199.",
      "MD5: d41d8cd98f00b204e9800998ecf8427e",
      "SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ].join("\n");

    const res = await runExtractEntities(
      { text: sampleText, source_label: "Incident Note" },
      ctx
    );

    assertValidMaltegoOutputs(res);
    assert.equal(res.graph.entities[0].type, "maltego.Document");
    assert.equal(res.graph.entities[0].value, "Incident Note");

    const byTypeVal = new Map(
      res.graph.entities.map((e) => [`${e.type}:${e.value}`, e])
    );
    assert.ok(byTypeVal.has("maltego.EmailAddress:alice@corp.example.org"));
    assert.equal(
      byTypeVal
        .get("maltego.EmailAddress:alice@corp.example.org")
        .properties.find((p) => p.name === "occurrences")?.value,
      "2"
    );
    assert.ok(byTypeVal.has("maltego.URL:https://portal.corp.example.org/login?id=1"));
    assert.ok(byTypeVal.has("maltego.Domain:portal.corp.example.org"));
    assert.ok(byTypeVal.has("maltego.IPv4Address:192.168.10.25"));
    assert.ok(byTypeVal.has("maltego.Hash:d41d8cd98f00b204e9800998ecf8427e"));
    assert.ok(
      byTypeVal.has(
        "maltego.Hash:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
      )
    );
    assert.ok(byTypeVal.has("maltego.PhoneNumber:+14155550199"));

    // Non-domain filenames and dates should NOT be extracted as domains/phones
    assert.ok(!byTypeVal.has("maltego.Domain:report.txt"));
    assert.ok(!byTypeVal.has("maltego.Domain:photo.png"));
    assert.ok(!byTypeVal.has("maltego.PhoneNumber:20261127"));
  });

  it("reads from safe local file_path and rejects traversal escaping workspaceDir", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "maltego-extract-test-"));
    cleanups.push(() => rm(tmpDir, { recursive: true, force: true }));

    const filePath = path.join(tmpDir, "evidence.txt");
    await writeFile(filePath, "Admin: sec@local.example.org at 172.16.0.42", "utf8");

    const ctx = makeContext({ workspaceDir: tmpDir });
    const res = await runExtractEntities({ file_path: "evidence.txt" }, ctx);
    assertValidMaltegoOutputs(res);
    assert.ok(res.graph.entities.some((e) => e.value === "sec@local.example.org"));
    assert.ok(res.graph.entities.some((e) => e.value === "172.16.0.42"));

    await assert.rejects(
      () => runExtractEntities({ file_path: "../../etc/passwd" }, ctx),
      /escapes base directory/
    );
  });
});

describe("osint_run_pipeline", () => {
  it("chains extract -> website_tls -> dns -> ip_analyze safely without cycles", async () => {
    const nameserver = await startMockDnsServer({
      "svc.local.test": {
        A: ["10.20.30.40"],
      },
    });

    const webServer = http.createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end(
        '<html><head><title>Svc</title></head><body><a href="https://svc.local.test/api">API</a></body></html>'
      );
    });
    await new Promise((resolve) => webServer.listen(0, "127.0.0.1", resolve));
    const webPort = webServer.address().port;
    cleanups.push(() => new Promise((resolve) => webServer.close(() => resolve())));

    const ctx = makeContext({ allowExternalTransforms: false });
    const res = await runOsintPipeline(
      {
        seed_type: "text",
        seed_value: `Check http://127.0.0.1:${webPort}/ and svc.local.test`,
        steps: ["extract", "website_tls", "dns", "ip_analyze"],
        max_depth: 3,
        max_entities: 40,
        nameserver,
      },
      ctx
    );

    assertValidMaltegoOutputs(res);
    assert.ok(Array.isArray(res.trace) && res.trace.length >= 3);

    const entityVals = new Set(res.graph.entities.map((e) => `${e.type}:${e.value}`));
    assert.ok(entityVals.has(`maltego.URL:http://127.0.0.1:${webPort}/`));
    assert.ok(entityVals.has("maltego.Domain:svc.local.test"));
    assert.ok(entityVals.has("maltego.IPv4Address:10.20.30.40"));
    assert.ok(res.graph.entities.length <= 40);

    // Non-local https://svc.local.test/api discovered at depth 1 should be safely blocked in trace
    const blockedSteps = res.trace.filter((t) => t.status === "blocked");
    assert.ok(blockedSteps.length >= 1);
  });
});

describe("output_mtgx merge integration", () => {
  it("creates and merges entities/links across all 5 OSINT tools with deduplication and safe-path checks", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "maltego-osint-mtgx-"));
    cleanups.push(() => rm(tmpDir, { recursive: true, force: true }));

    const nameserver = await startMockDnsServer({
      "alpha.local.test": {
        A: ["10.99.0.1"],
      },
    });
    const webServer = http.createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end("<html><head><title>Alpha</title></head><body>hi</body></html>");
    });
    await new Promise((resolve) => webServer.listen(0, "127.0.0.1", resolve));
    const webPort = webServer.address().port;
    cleanups.push(() => new Promise((resolve) => webServer.close(() => resolve())));

    const ctx = makeContext({ workspaceDir: tmpDir, allowExternalTransforms: false });
    const mtgxRel = "cases/osint-merged.mtgx";

    // Reject path traversal and wrong extension before writing
    await assert.rejects(
      () => runIpAnalyze({ ip: "10.99.0.1", output_mtgx: "../../evil.mtgx" }, ctx),
      /escapes base directory/
    );
    await assert.rejects(
      () => runIpAnalyze({ ip: "10.99.0.1", output_mtgx: "cases/bad.xml" }, ctx),
      /extension/
    );

    // 1. osint_domain_to_dns creates the archive
    const dnsRes = await runDomainToDns(
      { domain: "alpha.local.test", nameserver, output_mtgx: mtgxRel },
      ctx
    );
    assert.ok(dnsRes.output_mtgx);
    assert.equal(dnsRes.output_mtgx.created, true);
    assert.ok(dnsRes.output_mtgx.added_entities >= 2);

    // 2. osint_ip_analyze merges into the existing archive and deduplicates 10.99.0.1
    const ipRes = await runIpAnalyze(
      { ip: "10.99.0.1", output_mtgx: mtgxRel },
      ctx
    );
    assert.equal(ipRes.output_mtgx.created, false);
    assert.ok(ipRes.output_mtgx.skipped_entities >= 1);

    // 3. osint_website_and_tls merges local website entities
    const webRes = await runWebsiteAndTls(
      { url: `http://127.0.0.1:${webPort}/`, output_mtgx: mtgxRel },
      ctx
    );
    assert.equal(webRes.output_mtgx.created, false);
    assert.ok(webRes.output_mtgx.added_entities >= 1);

    // 4. osint_extract_entities merges extracted entities
    const extRes = await runExtractEntities(
      { text: "Alert analyst@alpha.local.test on 10.99.0.1", output_mtgx: mtgxRel },
      ctx
    );
    assert.equal(extRes.output_mtgx.created, false);

    // 5. osint_run_pipeline merges pipeline results into a separate archive cleanly
    const pipeMtgx = "cases/pipeline.mtgx";
    const pipeRes = await runOsintPipeline(
      {
        seed_type: "domain",
        seed_value: "alpha.local.test",
        steps: ["dns", "ip_analyze"],
        nameserver,
        output_mtgx: pipeMtgx,
      },
      ctx
    );
    assert.equal(pipeRes.output_mtgx.created, true);

    // Verify both archives are valid .mtgx ZIPs readable by readMtgxFile and have base-36 IDs
    const mergedRead = await readMtgxFile(path.join(tmpDir, mtgxRel));
    for (const ent of mergedRead.graph.entities) {
      assert.match(ent.id, /^[0-9a-z]{1,12}$/);
    }
    for (const lnk of mergedRead.graph.links) {
      assert.match(lnk.id, /^[0-9a-z]{1,12}$/);
    }
    const reserializedMtgxGraphml = graphToGraphml(mergedRead.graph);
    assert.ok(!reserializedMtgxGraphml.includes('id="ent-'));
    assert.ok(!reserializedMtgxGraphml.includes('id="lnk-'));
    const vals = new Set(mergedRead.graph.entities.map((e) => `${e.type}:${e.value}`));
    assert.ok(vals.has("maltego.Domain:alpha.local.test"));
    assert.ok(vals.has("maltego.IPv4Address:10.99.0.1"));
    assert.ok(vals.has("maltego.EmailAddress:analyst@alpha.local.test"));
    assert.ok(vals.has(`maltego.URL:http://127.0.0.1:${webPort}/`));
    assert.ok(mergedRead.graph.links.length >= 4);

    const pipeRead = await readMtgxFile(path.join(tmpDir, pipeMtgx));
    assert.ok(pipeRead.graph.entities.some((e) => e.value === "10.99.0.1"));
    assert.equal(extRes.output_mtgx.total_entities, mergedRead.graph.entities.length);

    // Without output_mtgx, output_mtgx property is omitted
    const plainRes = await runIpAnalyze({ ip: "127.0.0.1" }, ctx);
    assert.equal(plainRes.output_mtgx, undefined);
  });

  it("D3, D5 & D8: extracts sentence-ending phones, supports multiline text seeds, and rejects max_depth > 5", async () => {
    const ctx = makeContext({ allowExternalTransforms: false });

    // D5, D5 ter, D5 quater & national (0) trunk normalization across separator corpus
    const phoneCorpus = [
      ["Phone +33612345678.", ["+33612345678"]],
      ["Phone +33612345678 .", ["+33612345678"]],
      ["+33612345678-2026", ["+33612345678"]],
      ["+33612345678 2026", ["+33612345678"]],
      ["+33612345678(2026)", ["+33612345678"]],
      ["+33 6 12 34 56 78-2026", ["+33612345678"]],
      ["+33 6 12 34 56 78.2026", ["+33612345678"]],
      ["+33612345678.2026", ["+33612345678"]],
      ["+33612345678.5", ["+33612345678"]],
      ["+33 (0)6 12 34 56 78.", ["+33612345678"]],
      ["+33 06 12 34 56 78", ["+33612345678"]],
      ["+33 0 6 12 34 56 78", ["+33612345678"]],
      ["+7 916 123-45-67", ["+79161234567"]],
      ["+55 11 91234-5678", ["+5511912345678"]],
      ["+7 (916) 123-45-67", ["+79161234567"]],
      ["+1 415 555 0199 2026", ["+14155550199"]],
      ["+1-415-555-0199-2026", ["+14155550199"]],
      ["+33612345678 ext 12", ["+33612345678"]],
      ["+1-555-267-1123", ["+15552671123"]],
      ["+1 (415) 555-0199", ["+14155550199"]],
      ["+44 20 7123 4567", ["+442071234567"]],
      ["+14155552671", ["+14155552671"]],
      ["123.456.7890", ["1234567890"]],
      ["2026-11-27 and 192.0.2.10 and 1.2.3.4", []],
    ];
    for (const [sample, expected] of phoneCorpus) {
      const r = await runExtractEntities({ text: sample }, ctx);
      const found = r.graph.entities
        .filter((e) => e.type === "maltego.PhoneNumber")
        .map((p) => p.value);
      assert.deepEqual(found, expected, `Failed phone corpus case: ${sample}`);
    }

    // D3: multiline seed_value allowed for seed_type: "text"
    const multiPipe = await runOsintPipeline(
      {
        seed_type: "text",
        seed_value: "Contact alice@example.com.\nCall +33612345678.\nIP: 10.0.0.1",
        steps: ["extract"],
        max_depth: 1,
      },
      ctx
    );
    const vals = new Set(multiPipe.graph.entities.map((e) => `${e.type}:${e.value}`));
    assert.ok(vals.has("maltego.EmailAddress:alice@example.com"));
    assert.ok(vals.has("maltego.PhoneNumber:+33612345678"));
    assert.ok(vals.has("maltego.IPv4Address:10.0.0.1"));

    // D8: max_depth > 5 explicitly rejected
    await assert.rejects(
      () =>
        runOsintPipeline(
          {
            seed_type: "text",
            seed_value: "alice@example.com",
            steps: ["extract"],
            max_depth: 9,
          },
          ctx
        ),
      /Invalid max_depth.*between 1 and 5/i
    );
  });
});
