import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import net from "node:net";
import os from "node:os";
import path from "node:path";

const DIST = process.env.MALTEGO_TEST_DIST || "../dist";
const { DESKTOP_TOOLS, parseAndRedactTasXml, parseMachineScript } = await import(
  `${DIST}/modules/desktop.js`
);

const cleanups = [];
afterEach(async () => {
  while (cleanups.length > 0) {
    const fn = cleanups.pop();
    await fn();
  }
});

function getTool(name) {
  const tool = DESKTOP_TOOLS.find((t) => t.name === name);
  assert.ok(tool, `Expected tool ${name} to be exported in DESKTOP_TOOLS`);
  return tool;
}

async function makeTempDir(prefix = "maltego-desktop-test-") {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  cleanups.push(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });
  return dir;
}

function makeContext(overrides = {}) {
  return {
    config: {
      maltegoBin: "/usr/bin/maltego",
      maltegoHome: path.join(os.homedir(), ".maltego", "v4.13.0"),
      workspaceDir: process.cwd(),
      pythonBin: "python3",
      transformTimeoutMs: 30_000,
      maxGraphBytes: 32 * 1024 * 1024,
      allowExternalTransforms: false,
      ...overrides,
    },
    startedAt: new Date().toISOString(),
  };
}

describe("DESKTOP_TOOLS – registry & schema contract", () => {
  it("exports all expected desktop, machine, automation, and CLI tools", () => {
    const names = DESKTOP_TOOLS.map((t) => t.name);
    assert.deepEqual(names, [
      "maltego_environment_info",
      "maltego_list_servers_and_machines",
      "maltego_parse_machine",
      "maltego_create_machine",
      "maltego_automation_push",
      "maltego_cli_launch",
    ]);
    for (const tool of DESKTOP_TOOLS) {
      assert.equal(tool.inputSchema.type, "object");
      assert.equal(typeof tool.description, "string");
      assert.equal(typeof tool.handler, "function");
    }
  });
});

describe("maltego_environment_info – synthetic & live non-secret inspection", () => {
  it("summarizes maltegoHome non-secret dirs, scrubs log secrets, and never exposes MaltegoID or Certificates", async () => {
    const tempRoot = await makeTempDir();
    const fakeHome = path.join(tempRoot, "home");
    const cfg = path.join(fakeHome, "config", "Maltego");

    await fs.mkdir(path.join(cfg, "TransformRepositories", "Local"), { recursive: true });
    await fs.mkdir(path.join(cfg, "TransformRepositories", "Remote"), { recursive: true });
    await fs.mkdir(path.join(cfg, "TransformSets", "DNS"), { recursive: true });
    await fs.mkdir(path.join(cfg, "Servers"), { recursive: true });
    await fs.mkdir(path.join(cfg, "Machines"), { recursive: true });
    await fs.mkdir(path.join(cfg, "Seeds"), { recursive: true });
    await fs.mkdir(path.join(cfg, "Entities", "Infrastructure"), { recursive: true });
    await fs.mkdir(path.join(cfg, "Certificates"), { recursive: true });
    await fs.mkdir(path.join(fakeHome, "var", "log"), { recursive: true });

    // Sensitive artifacts that must NEVER be read or included
    await fs.writeFile(
      path.join(cfg, "MaltegoID.activation"),
      "SECRET_ACTIVATION_MATERIAL_DO_NOT_LEAK",
      "utf8"
    );
    await fs.writeFile(
      path.join(cfg, "MaltegoID.keypair"),
      "SECRET_PRIVATE_KEYPAIR_DO_NOT_LEAK",
      "utf8"
    );
    await fs.writeFile(
      path.join(cfg, "Certificates", "client.pem"),
      "-----BEGIN PRIVATE KEY-----\nSECRET_CERT\n-----END PRIVATE KEY-----",
      "utf8"
    );

    await fs.writeFile(path.join(cfg, "TransformRepositories", "Remote", "a.transform"), "bin", "utf8");
    await fs.writeFile(path.join(cfg, "TransformRepositories", "Remote", "a.transformsettings"), "bin", "utf8");
    await fs.writeFile(path.join(cfg, "Servers", "demo.tas"), "<MaltegoServer/>", "utf8");
    await fs.writeFile(path.join(cfg, "Machines", "recon.machine"), 'machine("recon") { start { run("t1") } }', "utf8");
    await fs.writeFile(path.join(cfg, "Seeds", "osint.seed"), "<Seed/>", "utf8");
    await fs.writeFile(path.join(cfg, "Seeds", "osint.hub"), "<Hub/>", "utf8");
    await fs.writeFile(
      path.join(fakeHome, "var", "log", "messages.log"),
      [
        "INFO line 1 startup",
        "INFO request https://tds.example.com/run?Key=TOPSECRET99&OEM=x",
        "INFO Maltego-API-Key: SUPER_SECRET_API_KEY",
      ].join("\n"),
      "utf8"
    );

    const tool = getTool("maltego_environment_info");
    const res = await tool.handler(
      { log_tail_lines: 5, include_jvm_version: false },
      makeContext({ maltegoHome: fakeHome, maltegoBin: "/nonexistent/maltego" })
    );

    const serialized = JSON.stringify(res);
    assert.ok(!serialized.includes("SECRET_ACTIVATION_MATERIAL"));
    assert.ok(!serialized.includes("SECRET_PRIVATE_KEYPAIR"));
    assert.ok(!serialized.includes("SECRET_CERT"));
    assert.ok(!serialized.includes("TOPSECRET99"));
    assert.ok(!serialized.includes("SUPER_SECRET_API_KEY"));

    assert.equal(res.maltegoHome.exists, true);
    assert.equal(res.maltegoHome.transformRepositories.remoteTransformsCount, 1);
    assert.equal(res.maltegoHome.transformRepositories.remoteTransformSettingsCount, 1);
    assert.deepEqual(res.maltegoHome.transformSets.names, ["DNS"]);
    assert.deepEqual(res.maltegoHome.servers.files, ["demo.tas"]);
    assert.deepEqual(res.maltegoHome.machines.files, ["recon.machine"]);
    assert.equal(res.maltegoHome.seeds.seedCount, 1);
    assert.equal(res.maltegoHome.seeds.hubCount, 1);
    assert.deepEqual(res.maltegoHome.entities.categories, ["Infrastructure"]);
    assert.equal(res.maltegoHome.messagesLog.tailLineCount, 3);
    assert.match(res.maltegoHome.messagesLog.lines[1], /Key=\[REDACTED\]/);
    assert.match(res.maltegoHome.messagesLog.lines[2], /Maltego-API-Key: \[REDACTED\]/);
  });

  it("performs live read-only inspection of /usr/bin/maltego and ~/.maltego/v4.13.0 if present", async () => {
    const tool = getTool("maltego_environment_info");
    const res = await tool.handler(
      { log_tail_lines: 5, include_jvm_version: true },
      makeContext()
    );

    const hasBin = await fs
      .access("/usr/bin/maltego")
      .then(() => true)
      .catch(() => false);
    if (hasBin) {
      assert.equal(res.binary.exists, true);
      assert.equal(res.binary.executable, true);
      assert.equal(res.binary.wrapperDetected, true);
      assert.ok(res.binary.clusters.includes("maltego"));
      assert.ok(res.jvm && /11\./.test(res.jvm.versionOutput));
    }

    const liveHome = path.join(os.homedir(), ".maltego", "v4.13.0");
    const hasHome = await fs
      .access(liveHome)
      .then(() => true)
      .catch(() => false);
    if (hasHome) {
      assert.equal(res.maltegoHome.exists, true);
      assert.ok(res.maltegoHome.servers.count >= 1);
      assert.ok(res.maltegoHome.machines.count >= 1);
    }
  });
});

describe("maltego_list_servers_and_machines – .tas redaction & binary safety", () => {
  it("parses XML .tas servers with full credential redaction and handles encrypted/binary entries", async () => {
    const tempRoot = await makeTempDir();
    const fakeHome = path.join(tempRoot, "home");
    const cfg = path.join(fakeHome, "config", "Maltego");
    await fs.mkdir(path.join(cfg, "Servers"), { recursive: true });
    await fs.mkdir(path.join(cfg, "Machines"), { recursive: true });
    await fs.mkdir(path.join(cfg, "Seeds"), { recursive: true });
    await fs.mkdir(path.join(cfg, "TransformSets", "Footprint"), { recursive: true });

    const tasXml = `<?xml version="1.0" encoding="UTF-8"?>
<MaltegoServer name="Corporate TDS" description="Internal OSINT TDS" url="https://analyst:SuperPass123@tds.internal.local/runner?Key=API_KEY_999&amp;oem=corp">
  <Authentication type="api-key" apiKey="SECRET_ATTR_KEY" token="SECRET_TOKEN"/>
  <Protocol version="3.0"/>
  <Transforms>
    <Transform name="corp.v3.DomainToIp"/>
    <Transform name="corp.v3.IpToWhois"/>
  </Transforms>
</MaltegoServer>`;

    await fs.writeFile(path.join(cfg, "Servers", "corp.tas"), tasXml, "utf8");
    await fs.writeFile(
      path.join(cfg, "Servers", "cached.tas"),
      Buffer.from([0xc3, 0x6c, 0xb0, 0xc8, 0x00, 0x01, 0xff, 0xfe])
    );

    const machineSrc = `machine("corp.recon", displayName: "Corp Recon", author: "SecTeam") {
    start {
        run("corp.v3.DomainToIp")
    }
}`;
    await fs.writeFile(path.join(cfg, "Machines", "corp.recon.machine"), machineSrc, "utf8");
    await fs.writeFile(
      path.join(cfg, "Seeds", "corp.seed"),
      `<MaltegoSeed name="Corp Seed" url="https://seed.internal/seed.xml?token=SEED_SECRET"/>`,
      "utf8"
    );
    await fs.writeFile(
      path.join(cfg, "TransformSets", "Footprint", "corp.v3.DomainToIp"),
      "",
      "utf8"
    );

    const tool = getTool("maltego_list_servers_and_machines");
    const res = await tool.handler(
      { kind: "all", machine_name: "corp.recon" },
      makeContext({ maltegoHome: fakeHome })
    );

    const jsonOut = JSON.stringify(res);
    assert.ok(!jsonOut.includes("SuperPass123"));
    assert.ok(!jsonOut.includes("API_KEY_999"));
    assert.ok(!jsonOut.includes("SECRET_ATTR_KEY"));
    assert.ok(!jsonOut.includes("SECRET_TOKEN"));
    assert.ok(!jsonOut.includes("SEED_SECRET"));

    const corpTas = res.servers.items.find((s) => s.file === "corp.tas");
    assert.equal(corpTas.name, "Corporate TDS");
    assert.equal(corpTas.protocolVersion, "3.0");
    assert.equal(corpTas.authType, "api-key");
    assert.equal(corpTas.transformsCount, 2);
    assert.equal(corpTas.credentialsRedacted, true);
    assert.match(corpTas.url, /\[REDACTED\]/);

    const cachedTas = res.servers.items.find((s) => s.file === "cached.tas");
    assert.equal(cachedTas.format, "encrypted_or_binary");

    assert.equal(res.machineDetail.parsed.id, "corp.recon");
    assert.deepEqual(res.machineDetail.parsed.uniqueTransforms, ["corp.v3.DomainToIp"]);
    assert.equal(res.transformSets.items[0].name, "Footprint");

    // Path traversal rejection
    await assert.rejects(
      () =>
        tool.handler(
          { machine_name: "../MaltegoID.activation" },
          makeContext({ maltegoHome: fakeHome })
        ),
      /forbidden|escapes|extension/i
    );

    // Direct helper test
    const directTas = parseAndRedactTasXml("t.tas", tasXml, tasXml.length);
    assert.equal(directTas.authType, "api-key");
    assert.ok(!directTas.url.includes("SuperPass123"));
  });
});

describe("maltego_parse_machine & maltego_create_machine", () => {
  it("parses blocks, metadata, comments, and transform invocations accurately", async () => {
    const dsl = `
// Footprint machine
machine("custom.footprint", displayName: "Custom Footprint", author: "Analyst", description: "Checks DNS {not a brace}") {
    start {
        run("paterva.v2.DomainToDNSName_NS")
        run("paterva.v2.DomainToMX")
    }
    on("new") {
        run("paterva.v2.DNSNameToIPv4")
    }
    paths {
        path {
            run("paterva.v2.IPv4ToNetblock")
        }
    }
}
`;
    const parseTool = getTool("maltego_parse_machine");
    const parsed = await parseTool.handler({ source: dsl }, makeContext());

    assert.equal(parsed.valid, true);
    assert.equal(parsed.id, "custom.footprint");
    assert.equal(parsed.displayName, "Custom Footprint");
    assert.equal(parsed.author, "Analyst");
    assert.deepEqual(parsed.uniqueTransforms, [
      "paterva.v2.DomainToDNSName_NS",
      "paterva.v2.DomainToMX",
      "paterva.v2.DNSNameToIPv4",
      "paterva.v2.IPv4ToNetblock",
    ]);
    assert.equal(parsed.blocks.length, 4);

    // Unbalanced brace check
    const broken = parseMachineScript('machine("bad") { start { run("t1") }');
    assert.equal(broken.valid, false);
    assert.ok(broken.errors.some((e) => /Unclosed/.test(e)));
  });

  it("creates, formats, writes, and enforces overwrite & path confinement", async () => {
    const workspace = await makeTempDir("maltego-ws-");
    const createTool = getTool("maltego_create_machine");
    const parseTool = getTool("maltego_parse_machine");

    // Dry-run creation
    const dry = await createTool.handler(
      {
        id: "lab.domain.audit",
        display_name: "Lab Domain Audit",
        start_transforms: ["paterva.v2.DomainToDNSName_NS"],
        on_handlers: [{ event: "new", transforms: ["paterva.v2.DNSNameToIPv4"] }],
        write: false,
      },
      makeContext({ workspaceDir: workspace })
    );
    assert.equal(dry.written, false);
    assert.equal(dry.parsed.valid, true);
    assert.match(dry.source, /machine\("lab\.domain\.audit"/);

    // Write to workspace
    const written = await createTool.handler(
      {
        id: "lab.domain.audit",
        display_name: "Lab Domain Audit",
        start_transforms: ["paterva.v2.DomainToDNSName_NS"],
        write: true,
        output_path: "machines/audit.machine",
      },
      makeContext({ workspaceDir: workspace })
    );
    assert.equal(written.written, true);
    assert.equal(written.path, path.join(workspace, "machines", "audit.machine"));

    // Read back with maltego_parse_machine
    const parsedBack = await parseTool.handler(
      { file_path: "machines/audit.machine" },
      makeContext({ workspaceDir: workspace })
    );
    assert.equal(parsedBack.valid, true);
    assert.equal(parsedBack.id, "lab.domain.audit");

    // Overwrite guard
    await assert.rejects(
      () =>
        createTool.handler(
          {
            id: "lab.domain.audit",
            start_transforms: ["paterva.v2.DomainToDNSName_NS"],
            write: true,
            output_path: "machines/audit.machine",
          },
          makeContext({ workspaceDir: workspace })
        ),
      /already exists/
    );

    // Path traversal guard
    await assert.rejects(
      () =>
        createTool.handler(
          {
            id: "lab.domain.audit",
            start_transforms: ["paterva.v2.DomainToDNSName_NS"],
            write: true,
            output_path: "../escape.machine",
          },
          makeContext({ workspaceDir: workspace })
        ),
      /escapes base directory/
    );
  });
});

describe("maltego_automation_push – TCP AutomationServer IPC", () => {
  it("validates GraphML, pushes UTF-8 payload, sends EOF, and completes cleanly against mock AutomationServer", async () => {
    const received = [];
    const server = net.createServer((socket) => {
      const chunks = [];
      socket.on("data", (chunk) => chunks.push(chunk));
      socket.on("end", () => {
        received.push(Buffer.concat(chunks).toString("utf8"));
        socket.end();
      });
    });

    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    cleanups.push(
      () => new Promise((resolve) => server.close(() => resolve()))
    );
    const addr = server.address();
    assert.ok(addr && typeof addr === "object");

    const graphml = `<?xml version="1.0" encoding="UTF-8"?>
<graphml xmlns="http://graphml.graphdrawing.org/xmlns" xmlns:mtg="http://maltego.paterva.com/xml/mtgx">
  <graph edgedefault="directed" id="G">
    <node id="n0"/>
    <node id="n1"/>
    <edge id="e0" source="n0" target="n1"/>
  </graph>
</graphml>`;

    const pushTool = getTool("maltego_automation_push");
    const res = await pushTool.handler(
      { graphml, port: addr.port, host: "127.0.0.1" },
      makeContext()
    );

    assert.equal(res.pushed, true);
    assert.equal(res.port, addr.port);
    assert.equal(res.bytesSent, Buffer.byteLength(graphml, "utf8"));
    assert.equal(res.nodeCount, 2);
    assert.equal(res.edgeCount, 1);
    assert.deepEqual(received, [graphml]);
  });

  it("rejects XXE DOCTYPE, non-graphml root, and non-localhost targets unless allow_remote=true", async () => {
    const pushTool = getTool("maltego_automation_push");

    await assert.rejects(
      () =>
        pushTool.handler(
          {
            graphml: '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><graphml/>',
            port: 5555,
          },
          makeContext()
        ),
      /DOCTYPE|forbidden/i
    );

    await assert.rejects(
      () =>
        pushTool.handler(
          {
            graphml: "<MaltegoMessage/>",
            port: 5555,
          },
          makeContext()
        ),
      /expected <graphml>/i
    );

    await assert.rejects(
      () =>
        pushTool.handler(
          {
            graphml: "<graphml><graph id=\"G\"/></graphml>",
            port: 5555,
            host: "10.0.0.5",
          },
          makeContext()
        ),
      /non-localhost/i
    );
  });
});

describe("maltego_cli_launch – dry-run argv validation & shell-free mock execution", () => {
  it("builds exact validated argv in dry_run mode and rejects invalid paths/ports/booleans", async () => {
    const cliTool = getTool("maltego_cli_launch");
    const wsDir = await makeTempDir("maltego-cli-ws-");
    const mtgxFile = path.join(wsDir, "investigation.mtgx");
    const profileDir = path.join(wsDir, "maltego-profile");
    await fs.writeFile(mtgxFile, "placeholder", "utf8");
    await fs.mkdir(profileDir, { recursive: true });
    const ctx = makeContext({ workspaceDir: wsDir });

    const res = await cliTool.handler(
      {
        dry_run: true,
        nosplash: true,
        nogui: true,
        server_http_allowed: true,
        open_file: "investigation.mtgx",
        machine: "paterva.footprint.level1",
        automation_port: 15555,
        userdir: "maltego-profile",
      },
      ctx
    );

    assert.equal(res.dryRun, true);
    assert.equal(res.launched, false);
    assert.equal(res.bin, "/usr/bin/maltego");
    assert.deepEqual(res.argv, [
      "--nosplash",
      "--nogui",
      "--serverHttpAllowed",
      "--userdir",
      profileDir,
      "--open",
      mtgxFile,
      "--machine",
      "paterva.footprint.level1",
      "--automationPort",
      "15555",
    ]);

    await assert.rejects(
      () =>
        cliTool.handler(
          { open_file: "/tmp/evil.sh" },
          ctx
        ),
      /escapes|extension/i
    );

    // D2: non-existent open_file / import_file & outside workspaceDir rejected
    await assert.rejects(
      () => cliTool.handler({ open_file: "does-not-exist-xyz.graphml" }, ctx),
      /does not exist/i
    );
    await assert.rejects(
      () => cliTool.handler({ import_file: "missing.mtgx" }, ctx),
      /does not exist/i
    );
    await assert.rejects(
      () => cliTool.handler({ open_file: "/tmp/investigation.mtgx" }, ctx),
      /escapes base directory/i
    );

    await assert.rejects(
      () =>
        cliTool.handler(
          { userdir: "../etc" },
          ctx
        ),
      /escapes base directory|traversal/i
    );

    // Allow userdir targeting configured maltegoHome while still blocking escapes outside maltegoHome
    const fakeMaltegoHome = await makeTempDir("maltego-userdir-home-");
    const homeCtx = makeContext({ workspaceDir: wsDir, maltegoHome: fakeMaltegoHome });
    const homeProfileRes = await cliTool.handler(
      { dry_run: true, userdir: fakeMaltegoHome },
      homeCtx
    );
    assert.deepEqual(homeProfileRes.argv, ["--userdir", await fs.realpath(fakeMaltegoHome)]);
    await assert.rejects(
      () => cliTool.handler({ userdir: `${fakeMaltegoHome}/../outside` }, homeCtx),
      /escapes base directory|traversal/i
    );
    await assert.rejects(
      () => cliTool.handler({ userdir: "/tmp/arbitrary-outside-dir" }, homeCtx),
      /escapes base directory/i
    );

    // D6: non-boolean flags rejected instead of silently ignored
    await assert.rejects(
      () => cliTool.handler({ nosplash: "yes" }, ctx),
      /expected a boolean/i
    );
    await assert.rejects(
      () => cliTool.handler({ nogui: "true" }, ctx),
      /expected a boolean/i
    );
    await assert.rejects(
      () => cliTool.handler({ dry_run: "false" }, ctx),
      /expected a boolean/i
    );
  });

  it("spawns a safe mock binary without a shell and respects timeout_ms", async () => {
    const tempDir = await makeTempDir("maltego-bin-");
    const mockBin = path.join(tempDir, "mock-maltego");
    await fs.writeFile(
      mockBin,
      `#!/usr/bin/env node
const args = process.argv.slice(2);
if (args.includes("--sleep")) {
  setTimeout(() => process.exit(0), 5000);
} else {
  console.log(JSON.stringify({ argv: args }));
}
`,
      { mode: 0o755 }
    );

    const cliTool = getTool("maltego_cli_launch");
    const res = await cliTool.handler(
      {
        dry_run: false,
        nosplash: true,
        nogui: true,
        automation_port: 19999,
        timeout_ms: 5000,
      },
      makeContext({ maltegoBin: mockBin })
    );

    assert.equal(res.dryRun, false);
    assert.equal(res.launched, true);
    assert.equal(res.exitCode, 0);
    assert.equal(res.timedOut, false);
    const parsedOut = JSON.parse(res.stdout.trim());
    assert.deepEqual(parsedOut.argv, [
      "--nosplash",
      "--nogui",
      "--automationPort",
      "19999",
    ]);

    // Timeout enforcement test using a sleeping mock binary
    const sleepBin = path.join(tempDir, "sleep-maltego");
    await fs.writeFile(
      sleepBin,
      `#!/usr/bin/env node
setTimeout(() => {}, 10000);
`,
      { mode: 0o755 }
    );
    const timed = await cliTool.handler(
      { dry_run: false, nogui: true, timeout_ms: 200 },
      makeContext({ maltegoBin: sleepBin })
    );
    assert.equal(timed.timedOut, true);
  });

  it("escalates to SIGKILL when a timed-out child ignores SIGTERM", async () => {
    const tempDir = await makeTempDir("maltego-sigkill-");
    const stubbornBin = path.join(tempDir, "stubborn-maltego");
    await fs.writeFile(
      stubbornBin,
      `#!/usr/bin/env node
process.on("SIGTERM", () => {});
setInterval(() => {}, 1000);
`,
      { mode: 0o755 }
    );

    const cliTool = getTool("maltego_cli_launch");
    const res = await cliTool.handler(
      { dry_run: false, nogui: true, timeout_ms: 800 },
      makeContext({ maltegoBin: stubbornBin })
    );
    assert.equal(res.timedOut, true);
    assert.equal(res.signal, "SIGKILL");
  });
});

describe("QA regressions – symlink escape blocking & block-comment formatting", () => {
  it("blocks symlink escapes from workspaceDir and maltegoHome/Machines", async () => {
    const root = await makeTempDir("maltego-sym-");
    const workspace = path.join(root, "workspace");
    const outside = path.join(root, "outside");
    const fakeHome = path.join(root, "home");
    const machinesDir = path.join(fakeHome, "config", "Maltego", "Machines");

    await fs.mkdir(workspace, { recursive: true });
    await fs.mkdir(outside, { recursive: true });
    await fs.mkdir(machinesDir, { recursive: true });

    await fs.writeFile(
      path.join(outside, "secret.machine"),
      'machine("secret") { start { run("t1") } }',
      "utf8"
    );
    await fs.symlink(outside, path.join(workspace, "symdir"));
    await fs.symlink(outside, path.join(machinesDir, "symmachines"));

    const parseTool = getTool("maltego_parse_machine");
    const createTool = getTool("maltego_create_machine");
    const listTool = getTool("maltego_list_servers_and_machines");

    // Relative symlink escape in parse_machine
    await assert.rejects(
      () =>
        parseTool.handler(
          { file_path: "symdir/secret.machine" },
          makeContext({ workspaceDir: workspace, maltegoHome: fakeHome })
        ),
      /escapes/i
    );

    // Absolute symlink escape in parse_machine
    await assert.rejects(
      () =>
        parseTool.handler(
          { file_path: path.join(workspace, "symdir", "secret.machine") },
          makeContext({ workspaceDir: workspace, maltegoHome: fakeHome })
        ),
      /inside workspaceDir/i
    );

    // Symlink escape on write in create_machine
    await assert.rejects(
      () =>
        createTool.handler(
          {
            id: "sym.write",
            start_transforms: ["t1"],
            write: true,
            output_path: "symdir/new.machine",
          },
          makeContext({ workspaceDir: workspace, maltegoHome: fakeHome })
        ),
      /escapes/i
    );

    // Symlink escape in list_servers_and_machines machine_name
    await assert.rejects(
      () =>
        listTool.handler(
          { machine_name: "symmachines/secret.machine" },
          makeContext({ workspaceDir: workspace, maltegoHome: fakeHome })
        ),
      /escapes/i
    );
  });

  it("preserves indentation when /* ... */ block comments contain braces", async () => {
    const parseTool = getTool("maltego_parse_machine");
    const dsl = [
      'machine("comment.test") {',
      "/* {",
      "} */",
      "start {",
      '/* inline { fake } */ run("paterva.v2.DomainToDNSName_NS") // trailing {',
      "}",
      "}",
    ].join("\n");

    const res = await parseTool.handler({ source: dsl }, makeContext());
    assert.equal(res.valid, true);
    assert.equal(
      res.formatted,
      [
        'machine("comment.test") {',
        "    /* {",
        "    } */",
        "    start {",
        '        /* inline { fake } */ run("paterva.v2.DomainToDNSName_NS") // trailing {',
        "    }",
        "}",
        "",
      ].join("\n")
    );
  });
});
