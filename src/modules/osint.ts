/**
 * Maltego MCP – Built-in OSINT & Local Transform Suite
 *
 * Native Node.js (zero external dependencies) Maltego-compatible local OSINT
 * transforms producing normalized Maltego entities, directed links, GraphML XML
 * (matching Maltego v4.13.0 `xmlns:mtg="http://maltego.paterva.com/xml/mtgx"`),
 * and MaltegoTransformResponseMessage XML.
 */

import { createHash } from "node:crypto";
import dns from "node:dns/promises";
import { access, mkdir, readFile } from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import path from "node:path";
import tls from "node:tls";

import type {
  MaltegoDisplayInfoEntry,
  MaltegoEntity,
  MaltegoGraph,
  MaltegoLink,
  MaltegoProperty,
  MaltegoServerContext,
  MaltegoUiMessage,
  McpTool,
} from "../types.js";
import {
  assertNonEmptyString,
  assertPositiveInt,
  assertSafePath,
  assertValidDomain,
  assertValidEmail,
  assertValidHttpUrl,
  assertValidIpv4,
} from "../utils/validation.js";
import { buildXml, xmlElement, type XmlElement } from "../utils/xml.js";
import { mergeGraphIntoMtgx, writeMtgxFile } from "./mtgx.js";

const MTGX_NS = "http://maltego.paterva.com/xml/mtgx";

// ── Entity & Graph Normalization Helpers ──────────────────────────────────────

const PRIMARY_PROPERTY_BY_TYPE: Record<
  string,
  { name: string; type: string; displayName: string }
> = {
  "maltego.Domain": { name: "fqdn", type: "string", displayName: "Domain Name" },
  "maltego.DNSName": { name: "fqdn", type: "string", displayName: "DNS Name" },
  "maltego.Website": { name: "fqdn", type: "string", displayName: "Website" },
  "maltego.IPv4Address": {
    name: "ipv4-address",
    type: "string",
    displayName: "IP Address",
  },
  "maltego.IPv6Address": {
    name: "ipv6-address",
    type: "string",
    displayName: "IPv6 Address",
  },
  "maltego.Netblock": {
    name: "ipv4-range",
    type: "string",
    displayName: "IP Range",
  },
  "maltego.AS": { name: "as.number", type: "int", displayName: "AS Number" },
  "maltego.MXRecord": { name: "fqdn", type: "string", displayName: "MX Record" },
  "maltego.NSRecord": { name: "fqdn", type: "string", displayName: "NS Record" },
  "maltego.URL": { name: "url", type: "url", displayName: "URL" },
  "maltego.EmailAddress": {
    name: "email",
    type: "string",
    displayName: "Email Address",
  },
  "maltego.PhoneNumber": {
    name: "phonenumber",
    type: "string",
    displayName: "Phone Number",
  },
  "maltego.Organization": {
    name: "title",
    type: "string",
    displayName: "Organization",
  },
  "maltego.Company": { name: "title", type: "string", displayName: "Company" },
  "maltego.Location": {
    name: "location.name",
    type: "string",
    displayName: "Location",
  },
  "maltego.Phrase": { name: "text", type: "string", displayName: "Text" },
  "maltego.Document": { name: "title", type: "string", displayName: "Title" },
  "maltego.Hash": { name: "hash", type: "string", displayName: "Hash" },
};

function canonicalEntityKey(type: string, value: string): string {
  const lowerTypes = new Set([
    "maltego.Domain",
    "maltego.DNSName",
    "maltego.Website",
    "maltego.MXRecord",
    "maltego.NSRecord",
    "maltego.IPv4Address",
    "maltego.IPv6Address",
    "maltego.EmailAddress",
    "maltego.Hash",
  ]);
  const norm = lowerTypes.has(type) ? value.trim().toLowerCase() : value.trim();
  return `${type}\0${norm}`;
}

function deterministicId(prefix: string, seed: string): string {
  const digestHex = createHash("sha256").update(seed).digest("hex").slice(0, 12);
  const suffix = BigInt(`0x${digestHex}`)
    .toString(36)
    .padStart(8, "0")
    .slice(0, 8);
  return `${prefix.toLowerCase()}${suffix}`;
}

function defaultPrimaryProperty(type: string, value: string): MaltegoProperty {
  const spec = PRIMARY_PROPERTY_BY_TYPE[type];
  if (spec) {
    return {
      name: spec.name,
      type: spec.type,
      value,
      displayName: spec.displayName,
      matchingRule: "strict",
    };
  }
  return {
    name: "value",
    type: "string",
    value,
    displayName: "Value",
    matchingRule: "strict",
  };
}

class GraphBuilder {
  private readonly entityMap = new Map<string, MaltegoEntity>();
  private readonly entityById = new Map<string, MaltegoEntity>();
  private readonly linkMap = new Map<string, MaltegoLink>();
  private readonly uiMessages: MaltegoUiMessage[] = [];
  private readonly graphName: string;

  constructor(graphName: string) {
    this.graphName = graphName;
  }

  get entityCount(): number {
    return this.entityMap.size;
  }

  get linkCount(): number {
    return this.linkMap.size;
  }

  hasEntity(type: string, value: string): boolean {
    return this.entityMap.has(canonicalEntityKey(type, value));
  }

  getEntities(): MaltegoEntity[] {
    return [...this.entityMap.values()];
  }

  getLinks(): MaltegoLink[] {
    return [...this.linkMap.values()];
  }

  getUiMessages(): MaltegoUiMessage[] {
    return [...this.uiMessages];
  }

  addUiMessage(type: MaltegoUiMessage["type"], text: string): void {
    this.uiMessages.push({ type, text });
  }

  addEntity(input: {
    type: string;
    value: string;
    weight?: number;
    notes?: string;
    properties?: MaltegoProperty[];
    displayInformation?: MaltegoDisplayInfoEntry[];
  }): MaltegoEntity {
    const key = canonicalEntityKey(input.type, input.value);
    const existing = this.entityMap.get(key);
    if (existing) {
      if (input.weight !== undefined && (existing.weight ?? 0) < input.weight) {
        existing.weight = input.weight;
      }
      if (input.notes && !existing.notes) {
        existing.notes = input.notes;
      }
      if (input.properties) {
        for (const prop of input.properties) {
          const idx = existing.properties.findIndex((p) => p.name === prop.name);
          if (idx === -1) {
            existing.properties.push({ ...prop });
          } else {
            existing.properties[idx] = { ...prop };
          }
        }
      }
      if (input.displayInformation) {
        const list = existing.displayInformation ?? [];
        for (const info of input.displayInformation) {
          if (!list.some((d) => d.name === info.name && d.content === info.content)) {
            list.push({ ...info });
          }
        }
        existing.displayInformation = list;
      }
      return existing;
    }

    const index = this.entityMap.size;
    const primary = defaultPrimaryProperty(input.type, input.value);
    const props: MaltegoProperty[] = [primary];
    if (input.properties) {
      for (const p of input.properties) {
        const existingIdx = props.findIndex((x) => x.name === p.name);
        if (existingIdx === -1) {
          props.push({ ...p });
        } else {
          props[existingIdx] = { ...p };
        }
      }
    }

    const col = index % 5;
    const row = Math.floor(index / 5);
    const id = deterministicId("ent", key);
    const entity: MaltegoEntity = {
      id,
      type: input.type,
      value: input.value,
      weight: input.weight ?? 100,
      position:
        index === 0 ? { x: 0, y: 0 } : { x: (col - 2) * 220, y: (row + 1) * 140 },
      properties: props,
      ...(input.notes !== undefined ? { notes: input.notes } : {}),
      ...(input.displayInformation && input.displayInformation.length > 0
        ? { displayInformation: input.displayInformation.map((d) => ({ ...d })) }
        : {}),
    };

    this.entityMap.set(key, entity);
    this.entityById.set(id, entity);
    return entity;
  }

  addLink(
    sourceId: string,
    targetId: string,
    label?: string,
    properties?: MaltegoProperty[]
  ): MaltegoLink | undefined {
    if (sourceId === targetId) return undefined;
    if (!this.entityById.has(sourceId) || !this.entityById.has(targetId)) {
      return undefined;
    }
    const key = `${sourceId}\0${targetId}\0${label ?? ""}`;
    const existing = this.linkMap.get(key);
    if (existing) return existing;

    const id = deterministicId("lnk", key);
    const link: MaltegoLink = {
      id,
      sourceId,
      targetId,
      ...(label !== undefined ? { label } : {}),
      ...(properties && properties.length > 0 ? { properties: [...properties] } : {}),
    };
    this.linkMap.set(key, link);
    return link;
  }

  buildGraph(): MaltegoGraph {
    const now = new Date().toISOString();
    return {
      metadata: {
        id: "G",
        name: this.graphName,
        view: "Main",
        layout: "Block",
        createdAt: now,
        modifiedAt: now,
      },
      entities: this.getEntities(),
      links: this.getLinks(),
    };
  }
}

function buildPropertyXmlElements(properties: readonly MaltegoProperty[]): XmlElement[] {
  return properties.map((prop) =>
    xmlElement(
      "mtg:Property",
      {
        name: prop.name,
        type: prop.type,
        displayName: prop.displayName ?? prop.name,
        hidden: "false",
        nullable: "true",
        readonly: "false",
      },
      [xmlElement("mtg:Value", {}, [prop.value])]
    )
  );
}

/**
 * Serialize a MaltegoGraph to a full GraphML XML document matching Maltego v4.13.0
 * (`xmlns:mtg="http://maltego.paterva.com/xml/mtgx"`).
 */
export function buildGraphmlXml(graph: MaltegoGraph): string {
  const nodes = graph.entities.map((entity, idx) => {
    const entityId = entity.id ?? `n${idx}`;
    const posX = entity.position?.x ?? 0;
    const posY = entity.position?.y ?? 0;

    return xmlElement("node", { id: entityId }, [
      xmlElement("data", { key: "d0" }, [
        xmlElement(
          "mtg:MaltegoEntity",
          { id: entityId, type: entity.type },
          [
            xmlElement(
              "mtg:Properties",
              {},
              buildPropertyXmlElements(entity.properties)
            ),
            xmlElement("mtg:Notes", { show: "false" }, entity.notes ? [entity.notes] : []),
            xmlElement("mtg:Bookmarks", {}, []),
            xmlElement("mtg:Overlays", {}, []),
          ]
        ),
      ]),
      xmlElement("data", { key: "d1" }, [
        xmlElement("mtg:EntityRenderer", {}, [
          xmlElement("mtg:Position", {
            x: posX.toFixed(1),
            y: posY.toFixed(1),
          }),
        ]),
      ]),
    ]);
  });

  const edges = graph.links.map((link, idx) => {
    const linkId = link.id ?? `e${idx}`;
    const linkProps: MaltegoProperty[] = [
      ...(link.label
        ? [
            {
              name: "maltego.link.manual.type",
              type: "string",
              value: link.label,
              displayName: "Type",
            },
          ]
        : []),
      ...(link.properties ?? []),
    ];

    return xmlElement(
      "edge",
      { id: linkId, source: link.sourceId, target: link.targetId },
      [
        xmlElement("data", { key: "d2" }, [
          xmlElement(
            "mtg:MaltegoLink",
            { id: linkId, type: "maltego.link.manual-link" },
            [xmlElement("mtg:Properties", {}, buildPropertyXmlElements(linkProps))]
          ),
        ]),
        xmlElement("data", { key: "d3" }, [xmlElement("mtg:LinkRenderer", {}, [])]),
      ]
    );
  });

  const root = xmlElement(
    "graphml",
    {
      xmlns: "http://graphml.graphdrawing.org/xmlns",
      "xmlns:xsi": "http://www.w3.org/2001/XMLSchema-instance",
      "xmlns:y": "http://www.yworks.com/xml/graphml",
      "xmlns:yed": "http://www.yworks.com/xml/yed/3",
      "xmlns:mtg": MTGX_NS,
    },
    [
      xmlElement("mtg:VersionInfo", {
        createdBy: "Maltego",
        subtitle: graph.metadata.name ?? "maltego-mcp",
        version: "1.1",
      }),
      xmlElement("key", {
        id: "d0",
        for: "node",
        "attr.name": "MaltegoEntity",
        "attr.type": "string",
      }),
      xmlElement("key", {
        id: "d1",
        for: "node",
        "yfiles.type": "nodegraphics",
      }),
      xmlElement("key", {
        id: "d2",
        for: "edge",
        "attr.name": "MaltegoLink",
        "attr.type": "string",
      }),
      xmlElement("key", {
        id: "d3",
        for: "edge",
        "yfiles.type": "edgegraphics",
      }),
      xmlElement(
        "graph",
        { edgedefault: "directed", id: graph.metadata.id ?? "G" },
        [...nodes, ...edges]
      ),
    ]
  );

  return buildXml(
    { declaration: { version: "1.0", encoding: "UTF-8" }, root },
    { indent: 2, includeDeclaration: true }
  );
}

/**
 * Serialize entities and UI messages into a MaltegoTransformResponseMessage XML document.
 */
export function buildTransformResponseXml(
  entities: readonly MaltegoEntity[],
  uiMessages: readonly MaltegoUiMessage[] = []
): string {
  const entityElements = entities.map((entity) => {
    const children: XmlElement[] = [
      xmlElement("Value", {}, [entity.value]),
      xmlElement("Weight", {}, [String(entity.weight ?? 100)]),
    ];

    if (entity.displayInformation && entity.displayInformation.length > 0) {
      children.push(
        xmlElement(
          "DisplayInformation",
          {},
          entity.displayInformation.map((info) =>
            xmlElement(
              "Label",
              { Name: info.name, Type: "text/plain" },
              [info.content]
            )
          )
        )
      );
    }

    if (entity.properties.length > 0) {
      children.push(
        xmlElement(
          "AdditionalFields",
          {},
          entity.properties.map((prop) =>
            xmlElement(
              "Field",
              {
                Name: prop.name,
                DisplayName: prop.displayName ?? prop.name,
                MatchingRule: prop.matchingRule ?? "strict",
              },
              [prop.value]
            )
          )
        )
      );
    }

    if (entity.iconUrl) {
      children.push(xmlElement("IconURL", {}, [entity.iconUrl]));
    }

    return xmlElement("Entity", { Type: entity.type }, children);
  });

  const messageElements = uiMessages.map((msg) =>
    xmlElement("UIMessage", { MessageType: msg.type }, [msg.text])
  );

  const root = xmlElement("MaltegoMessage", {}, [
    xmlElement("MaltegoTransformResponseMessage", {}, [
      xmlElement("Entities", {}, entityElements),
      xmlElement("UIMessages", {}, messageElements),
    ]),
  ]);

  return buildXml(
    { declaration: { version: "1.0", encoding: "UTF-8" }, root },
    { indent: 2, includeDeclaration: true }
  );
}

function resolveOptionalOutputMtgxPath(
  rawPath: unknown,
  context: MaltegoServerContext
): string | undefined {
  if (rawPath === undefined) return undefined;
  return assertSafePath(rawPath, {
    baseDir: context.config.workspaceDir,
    fieldName: "output_mtgx",
    allowedExtensions: [".mtgx"],
  });
}

async function maybeMergeIntoOutputMtgx(
  resolvedPath: string | undefined,
  graph: MaltegoGraph,
  context: MaltegoServerContext
): Promise<Record<string, unknown> | undefined> {
  if (!resolvedPath) return undefined;
  let created = false;
  try {
    await access(resolvedPath);
  } catch {
    created = true;
    await mkdir(path.dirname(resolvedPath), { recursive: true });
    await writeMtgxFile(
      resolvedPath,
      {
        metadata: graph.metadata,
        entities: [],
        links: [],
      },
      { subtitle: graph.metadata.name }
    );
  }

  const merged = await mergeGraphIntoMtgx(
    resolvedPath,
    { entities: graph.entities, links: graph.links },
    {
      deduplicateEntities: true,
      maxGraphBytes: context.config.maxGraphBytes,
    }
  );

  return {
    file_path: merged.filePath,
    created,
    added_entities: merged.addedEntities.length,
    skipped_entities: merged.skippedEntities,
    added_links: merged.addedLinks.length,
    total_entities: merged.graph.entities.length,
    total_links: merged.graph.links.length,
  };
}

async function finalizeTransformOutput(
  builder: GraphBuilder,
  extra: Record<string, unknown> = {},
  outputMtgx?: { path: string | undefined; context: MaltegoServerContext }
): Promise<Record<string, unknown>> {
  const graph = builder.buildGraph();
  const graphml = buildGraphmlXml(graph);
  const transform_xml = buildTransformResponseXml(
    graph.entities,
    builder.getUiMessages()
  );
  const mtgxSummary =
    outputMtgx?.path !== undefined
      ? await maybeMergeIntoOutputMtgx(
          outputMtgx.path,
          graph,
          outputMtgx.context
        )
      : undefined;

  return {
    ...extra,
    graph,
    graphml,
    transform_xml,
    ui_messages: builder.getUiMessages(),
    ...(mtgxSummary !== undefined ? { output_mtgx: mtgxSummary } : {}),
  };
}

// ── Network / Guard Helpers ───────────────────────────────────────────────────

function isLoopbackHost(rawHost: string): boolean {
  let host = rawHost.trim().toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) {
    host = host.slice(1, -1);
  }
  const zoneIdx = host.indexOf("%");
  if (zoneIdx !== -1) {
    host = host.slice(0, zoneIdx);
  }
  if (host === "localhost" || host.endsWith(".localhost")) {
    return true;
  }
  if (host === "::1" || host === "::ffff:127.0.0.1") {
    return true;
  }
  if (net.isIPv4(host)) {
    const firstOctet = Number.parseInt(host.split(".")[0] ?? "", 10);
    return firstOctet === 127;
  }
  return false;
}

function assertExternalAllowedForHost(
  host: string,
  context: MaltegoServerContext,
  actionDescription: string
): void {
  if (isLoopbackHost(host)) return;
  if (!context.config.allowExternalTransforms) {
    throw new Error(
      `External network access blocked for ${actionDescription} ("${host}"). ` +
        `Set MALTEGO_ALLOW_EXTERNAL_TRANSFORMS=true (context.config.allowExternalTransforms) ` +
        `to permit non-local targets.`
    );
  }
}

function parseAndValidateNameserver(raw: unknown): {
  serverSpec: string;
  host: string;
} {
  const value = assertNonEmptyString(raw, "nameserver", 256);
  if (/\s/.test(value)) {
    throw new Error(`Invalid nameserver "${value}": must not contain whitespace.`);
  }

  // [ipv6]:port or [ipv6]
  if (value.startsWith("[")) {
    const closeIdx = value.indexOf("]");
    if (closeIdx === -1) {
      throw new Error(`Invalid IPv6 nameserver "${value}".`);
    }
    const ipPart = value.slice(1, closeIdx);
    if (!net.isIPv6(ipPart)) {
      throw new Error(`Invalid IPv6 address in nameserver "${value}".`);
    }
    const rest = value.slice(closeIdx + 1);
    if (rest) {
      if (!/^:[0-9]{1,5}$/.test(rest)) {
        throw new Error(`Invalid port in nameserver "${value}".`);
      }
      const port = Number.parseInt(rest.slice(1), 10);
      if (port < 1 || port > 65535) {
        throw new Error(`Invalid port in nameserver "${value}".`);
      }
    }
    return { serverSpec: value, host: ipPart };
  }

  // Bare IPv6 (contains >= 2 colons)
  if ((value.match(/:/g)?.length ?? 0) >= 2) {
    if (!net.isIPv6(value)) {
      throw new Error(`Invalid IPv6 nameserver "${value}".`);
    }
    return { serverSpec: value, host: value };
  }

  // host:port or host
  const colonIdx = value.indexOf(":");
  const hostPart = colonIdx === -1 ? value : value.slice(0, colonIdx);
  const portPart = colonIdx === -1 ? undefined : value.slice(colonIdx + 1);

  if (portPart !== undefined) {
    if (!/^[0-9]{1,5}$/.test(portPart)) {
      throw new Error(`Invalid port in nameserver "${value}".`);
    }
    const port = Number.parseInt(portPart, 10);
    if (port < 1 || port > 65535) {
      throw new Error(`Invalid port in nameserver "${value}".`);
    }
  }

  const normalizedHost =
    hostPart.toLowerCase() === "localhost" ? "127.0.0.1" : hostPart;
  if (!net.isIP(normalizedHost)) {
    throw new Error(
      `Invalid nameserver "${value}": expected an IPv4/IPv6 address or localhost.`
    );
  }
  const serverSpec =
    portPart !== undefined ? `${normalizedHost}:${portPart}` : normalizedHost;
  return { serverSpec, host: normalizedHost };
}

type DnsClient = Pick<
  dns.Resolver,
  | "resolve4"
  | "resolve6"
  | "resolveMx"
  | "resolveNs"
  | "resolveTxt"
  | "resolveCname"
  | "reverse"
>;

function createDnsClient(
  nameserver: string | undefined,
  context: MaltegoServerContext,
  actionLabel: string
): DnsClient {
  if (nameserver !== undefined) {
    const parsed = parseAndValidateNameserver(nameserver);
    assertExternalAllowedForHost(parsed.host, context, actionLabel);
    const resolver = new dns.Resolver({
      timeout: Math.min(context.config.transformTimeoutMs, 10_000),
      tries: 1,
    });
    resolver.setServers([parsed.serverSpec]);
    return resolver;
  }

  if (!context.config.allowExternalTransforms) {
    throw new Error(
      `External DNS lookup blocked for ${actionLabel}. ` +
        `Set MALTEGO_ALLOW_EXTERNAL_TRANSFORMS=true or specify a local loopback nameserver.`
    );
  }
  return dns;
}

// ── Tool 1: osint_domain_to_dns ───────────────────────────────────────────────

type DnsRecordType = "A" | "AAAA" | "MX" | "NS" | "TXT" | "CNAME";
const ALLOWED_DNS_RECORD_TYPES: ReadonlySet<DnsRecordType> = new Set([
  "A",
  "AAAA",
  "MX",
  "NS",
  "TXT",
  "CNAME",
]);

interface ParsedSpf {
  raw: string;
  mechanisms: string[];
  ip4: string[];
  ip6: string[];
  includes: string[];
  allQualifier?: string;
}

interface ParsedDmarc {
  raw: string;
  policy?: string;
  subdomainPolicy?: string;
  pct?: string;
  rua: string[];
  ruf: string[];
}

function parseSpfRecord(txt: string): ParsedSpf | undefined {
  const trimmed = txt.trim();
  if (!/^v=spf1(?:\s|$)/i.test(trimmed)) return undefined;
  const tokens = trimmed.split(/\s+/).slice(1);
  const ip4: string[] = [];
  const ip6: string[] = [];
  const includes: string[] = [];
  let allQualifier: string | undefined;

  for (const token of tokens) {
    const lower = token.toLowerCase();
    if (lower.startsWith("ip4:")) {
      const val = token.slice(4).trim();
      if (val) ip4.push(val);
    } else if (lower.startsWith("ip6:")) {
      const val = token.slice(4).trim();
      if (val) ip6.push(val);
    } else if (lower.startsWith("include:")) {
      const val = token.slice(8).trim();
      if (val) includes.push(val);
    } else if (/^[+\-~?]?all$/i.test(token)) {
      allQualifier = token;
    }
  }

  return {
    raw: trimmed,
    mechanisms: tokens,
    ip4,
    ip6,
    includes,
    ...(allQualifier !== undefined ? { allQualifier } : {}),
  };
}

function parseDmarcRecord(txt: string): ParsedDmarc | undefined {
  const trimmed = txt.trim();
  if (!/^v=DMARC1(?:\s|;|$)/i.test(trimmed)) return undefined;
  const parts = trimmed
    .split(";")
    .map((p) => p.trim())
    .filter(Boolean);
  let policy: string | undefined;
  let subdomainPolicy: string | undefined;
  let pct: string | undefined;
  const rua: string[] = [];
  const ruf: string[] = [];

  for (const part of parts) {
    const eqIdx = part.indexOf("=");
    if (eqIdx <= 0) continue;
    const key = part.slice(0, eqIdx).trim().toLowerCase();
    const val = part.slice(eqIdx + 1).trim();
    if (key === "p") {
      policy = val;
    } else if (key === "sp") {
      subdomainPolicy = val;
    } else if (key === "pct") {
      pct = val;
    } else if (key === "rua") {
      for (const item of val.split(",")) {
        const cleaned = item.trim();
        if (cleaned) rua.push(cleaned);
      }
    } else if (key === "ruf") {
      for (const item of val.split(",")) {
        const cleaned = item.trim();
        if (cleaned) ruf.push(cleaned);
      }
    }
  }

  return {
    raw: trimmed,
    ...(policy !== undefined ? { policy } : {}),
    ...(subdomainPolicy !== undefined ? { subdomainPolicy } : {}),
    ...(pct !== undefined ? { pct } : {}),
    rua,
    ruf,
  };
}

function isBenignDnsError(err: unknown): boolean {
  const code = (err as { code?: unknown } | null)?.code;
  return code === "ENODATA" || code === "ENOTFOUND";
}

function formatDnsError(err: unknown): string {
  if (err instanceof Error) {
    const code = (err as { code?: unknown }).code;
    return typeof code === "string" ? `${code}: ${err.message}` : err.message;
  }
  return String(err);
}

export async function runDomainToDns(
  args: Record<string, unknown>,
  context: MaltegoServerContext
): Promise<Record<string, unknown>> {
  const outputMtgxPath = resolveOptionalOutputMtgxPath(args.output_mtgx, context);
  const domain = assertValidDomain(args.domain, "domain");

  let recordTypes: DnsRecordType[] = ["A", "AAAA", "MX", "NS", "TXT", "CNAME"];
  if (args.record_types !== undefined) {
    if (!Array.isArray(args.record_types) || args.record_types.length === 0) {
      throw new Error(
        "Invalid record_types: expected a non-empty array of DNS record types."
      );
    }
    const parsedTypes: DnsRecordType[] = [];
    for (const item of args.record_types) {
      if (typeof item !== "string") {
        throw new Error("Invalid record_types entry: expected a string.");
      }
      const upper = item.trim().toUpperCase() as DnsRecordType;
      if (!ALLOWED_DNS_RECORD_TYPES.has(upper)) {
        throw new Error(
          `Unsupported DNS record type "${item}". Allowed: A, AAAA, MX, NS, TXT, CNAME.`
        );
      }
      if (!parsedTypes.includes(upper)) parsedTypes.push(upper);
    }
    recordTypes = parsedTypes;
  }

  const nameserverArg =
    args.nameserver !== undefined ? args.nameserver : undefined;
  const dnsClient = createDnsClient(
    nameserverArg !== undefined ? String(nameserverArg) : undefined,
    context,
    `DNS lookup for ${domain}`
  );

  const builder = new GraphBuilder(`DNS Recon: ${domain}`);
  const rootEntity = builder.addEntity({
    type: "maltego.Domain",
    value: domain,
    properties: [{ name: "fqdn", type: "string", value: domain, displayName: "Domain Name" }],
  });

  const records: {
    A: string[];
    AAAA: string[];
    MX: Array<{ exchange: string; priority: number }>;
    NS: string[];
    TXT: string[];
    DMARC_TXT: string[];
    CNAME: string[];
  } = {
    A: [],
    AAAA: [],
    MX: [],
    NS: [],
    TXT: [],
    DMARC_TXT: [],
    CNAME: [],
  };

  const spfParsedList: ParsedSpf[] = [];
  const dmarcParsedList: ParsedDmarc[] = [];
  const recordErrors: Record<string, string> = {};

  if (recordTypes.includes("A")) {
    try {
      const aRecords = await dnsClient.resolve4(domain);
      records.A = aRecords;
      for (const ip of aRecords) {
        if (net.isIPv4(ip)) {
          const ipEntity = builder.addEntity({
            type: "maltego.IPv4Address",
            value: ip,
            properties: [
              {
                name: "ipaddress.internal",
                type: "boolean",
                value: String(classifyIpv4(ip).internal),
                displayName: "Internal",
              },
            ],
          });
          builder.addLink(rootEntity.id!, ipEntity.id!, "dns-a");
        }
      }
    } catch (err) {
      if (!isBenignDnsError(err)) {
        recordErrors.A = formatDnsError(err);
      }
    }
  }

  if (recordTypes.includes("AAAA")) {
    try {
      const aaaaRecords = await dnsClient.resolve6(domain);
      records.AAAA = aaaaRecords;
      for (const ip of aaaaRecords) {
        const ipEntity = builder.addEntity({
          type: "maltego.IPv6Address",
          value: ip,
          properties: [
            {
              name: "ipaddress.internal",
              type: "boolean",
              value: String(classifyIpv6(ip).internal),
              displayName: "Internal",
            },
          ],
        });
        builder.addLink(rootEntity.id!, ipEntity.id!, "dns-aaaa");
      }
    } catch (err) {
      if (!isBenignDnsError(err)) {
        recordErrors.AAAA = formatDnsError(err);
      }
    }
  }

  if (recordTypes.includes("MX")) {
    try {
      const mxRecords = await dnsClient.resolveMx(domain);
      records.MX = mxRecords;
      for (const mx of mxRecords) {
        const exchange = mx.exchange.trim().toLowerCase().replace(/\.$/, "");
        if (!exchange) continue;
        const mxEntity = builder.addEntity({
          type: "maltego.MXRecord",
          value: exchange,
          properties: [
            {
              name: "mxrecord.priority",
              type: "int",
              value: String(mx.priority),
              displayName: "Priority",
            },
          ],
        });
        builder.addLink(rootEntity.id!, mxEntity.id!, `dns-mx (${mx.priority})`);
      }
    } catch (err) {
      if (!isBenignDnsError(err)) {
        recordErrors.MX = formatDnsError(err);
      }
    }
  }

  if (recordTypes.includes("NS")) {
    try {
      const nsRecords = await dnsClient.resolveNs(domain);
      records.NS = nsRecords;
      for (const nsHost of nsRecords) {
        const normalized = nsHost.trim().toLowerCase().replace(/\.$/, "");
        if (!normalized) continue;
        const nsEntity = builder.addEntity({
          type: "maltego.NSRecord",
          value: normalized,
        });
        builder.addLink(rootEntity.id!, nsEntity.id!, "dns-ns");
      }
    } catch (err) {
      if (!isBenignDnsError(err)) {
        recordErrors.NS = formatDnsError(err);
      }
    }
  }

  if (recordTypes.includes("CNAME")) {
    try {
      const cnameRecords = await dnsClient.resolveCname(domain);
      records.CNAME = cnameRecords;
      for (const target of cnameRecords) {
        const normalized = target.trim().toLowerCase().replace(/\.$/, "");
        if (!normalized) continue;
        const cnameEntity = builder.addEntity({
          type: "maltego.DNSName",
          value: normalized,
        });
        builder.addLink(rootEntity.id!, cnameEntity.id!, "dns-cname");
      }
    } catch (err) {
      if (!isBenignDnsError(err)) {
        recordErrors.CNAME = formatDnsError(err);
      }
    }
  }

  const processTxtStrings = (txtStrings: string[], sourceLabel: string) => {
    for (const rawTxt of txtStrings) {
      const txtEntity = builder.addEntity({
        type: "maltego.Phrase",
        value: rawTxt,
        properties: [
          {
            name: "dns.record-type",
            type: "string",
            value: sourceLabel,
            displayName: "DNS Record",
          },
        ],
      });
      builder.addLink(rootEntity.id!, txtEntity.id!, sourceLabel);

      const spf = parseSpfRecord(rawTxt);
      if (spf) {
        spfParsedList.push(spf);
        for (const cidrOrIp of spf.ip4) {
          const slashIdx = cidrOrIp.indexOf("/");
          if (slashIdx === -1 && net.isIPv4(cidrOrIp)) {
            const ipEnt = builder.addEntity({
              type: "maltego.IPv4Address",
              value: cidrOrIp,
              properties: [
                {
                  name: "ipaddress.internal",
                  type: "boolean",
                  value: String(classifyIpv4(cidrOrIp).internal),
                  displayName: "Internal",
                },
              ],
            });
            builder.addLink(txtEntity.id!, ipEnt.id!, "spf-ip4");
          } else if (slashIdx !== -1) {
            const baseIp = cidrOrIp.slice(0, slashIdx);
            const prefix = Number.parseInt(cidrOrIp.slice(slashIdx + 1), 10);
            if (net.isIPv4(baseIp) && prefix >= 0 && prefix <= 32) {
              const netEnt = builder.addEntity({
                type: "maltego.Netblock",
                value: cidrOrIp,
              });
              builder.addLink(txtEntity.id!, netEnt.id!, "spf-ip4");
            }
          }
        }
        for (const inc of spf.includes) {
          try {
            const validInc = assertValidDomain(inc, "spf include");
            const incEnt = builder.addEntity({
              type: "maltego.DNSName",
              value: validInc,
            });
            builder.addLink(txtEntity.id!, incEnt.id!, "spf-include");
          } catch {
            // Skip malformed include domain
          }
        }
        if (spf.allQualifier) {
          const policyEnt = builder.addEntity({
            type: "maltego.Phrase",
            value: `SPF policy: ${spf.allQualifier} (${spf.ip4.length} ip4, ${spf.includes.length} include)`,
          });
          builder.addLink(txtEntity.id!, policyEnt.id!, "spf-policy");
        }
      }

      const dmarc = parseDmarcRecord(rawTxt);
      if (dmarc) {
        dmarcParsedList.push(dmarc);
        const summaryParts = [
          dmarc.policy ? `p=${dmarc.policy}` : undefined,
          dmarc.subdomainPolicy ? `sp=${dmarc.subdomainPolicy}` : undefined,
          dmarc.pct ? `pct=${dmarc.pct}` : undefined,
          dmarc.rua.length > 0 ? `rua=${dmarc.rua.join(",")}` : undefined,
        ].filter(Boolean);
        const dmarcEnt = builder.addEntity({
          type: "maltego.Phrase",
          value: `DMARC: ${summaryParts.join("; ")}`,
        });
        builder.addLink(txtEntity.id!, dmarcEnt.id!, "dmarc-policy");

        for (const uri of [...dmarc.rua, ...dmarc.ruf]) {
          if (uri.toLowerCase().startsWith("mailto:")) {
            const addr = uri.slice("mailto:".length).split("!")[0]?.trim() ?? "";
            try {
              const validEmail = assertValidEmail(addr, "dmarc rua");
              const emailEnt = builder.addEntity({
                type: "maltego.EmailAddress",
                value: validEmail,
              });
              builder.addLink(dmarcEnt.id!, emailEnt.id!, "dmarc-report-to");
            } catch {
              // Skip invalid email
            }
          }
        }
      }
    }
  };

  if (recordTypes.includes("TXT")) {
    try {
      const txtChunks = await dnsClient.resolveTxt(domain);
      const joined = txtChunks.map((chunks) => chunks.join("")).filter(Boolean);
      records.TXT = joined;
      processTxtStrings(joined, "dns-txt");
    } catch (err) {
      if (!isBenignDnsError(err)) {
        recordErrors.TXT = formatDnsError(err);
      }
    }

    try {
      const dmarcChunks = await dnsClient.resolveTxt(`_dmarc.${domain}`);
      const joinedDmarc = dmarcChunks.map((chunks) => chunks.join("")).filter(Boolean);
      records.DMARC_TXT = joinedDmarc;
      processTxtStrings(joinedDmarc, "dns-dmarc-txt");
    } catch {
      // Optional _dmarc subdomain may not exist
    }
  }

  for (const [rtype, msg] of Object.entries(recordErrors)) {
    builder.addUiMessage("PartialError", `DNS ${rtype} query failed for ${domain}: ${msg}`);
  }
  builder.addUiMessage(
    "Inform",
    `Resolved ${domain} (${recordTypes.join(", ")}): ${builder.entityCount} entities, ${builder.linkCount} links`
  );

  return finalizeTransformOutput(
    builder,
    {
      domain,
      record_types: recordTypes,
      records,
      spf: spfParsedList,
      dmarc: dmarcParsedList,
      record_errors: recordErrors,
    },
    { path: outputMtgxPath, context }
  );
}

// ── Tool 2: osint_ip_analyze ──────────────────────────────────────────────────

interface IpClassification {
  version: 4 | 6;
  normalized: string;
  internal: boolean;
  category: string;
  cidr?: string;
}

function ipv4ToUint32(ip: string): number {
  const parts = ip.split(".").map((p) => Number.parseInt(p, 10));
  return (
    (((parts[0] ?? 0) << 24) |
      ((parts[1] ?? 0) << 16) |
      ((parts[2] ?? 0) << 8) |
      (parts[3] ?? 0)) >>>
    0
  );
}

function inIpv4Cidr(ipNum: number, baseIp: string, prefixLen: number): boolean {
  const mask = prefixLen === 0 ? 0 : (0xffffffff << (32 - prefixLen)) >>> 0;
  return (ipNum & mask) === (ipv4ToUint32(baseIp) & mask);
}

export function classifyIpv4(ip: string): IpClassification {
  const num = ipv4ToUint32(ip);
  const ranges: ReadonlyArray<{ base: string; prefix: number; category: string; internal: boolean }> =
    [
      { base: "10.0.0.0", prefix: 8, category: "rfc1918", internal: true },
      { base: "172.16.0.0", prefix: 12, category: "rfc1918", internal: true },
      { base: "192.168.0.0", prefix: 16, category: "rfc1918", internal: true },
      { base: "127.0.0.0", prefix: 8, category: "loopback", internal: true },
      { base: "169.254.0.0", prefix: 16, category: "link-local", internal: true },
      { base: "100.64.0.0", prefix: 10, category: "cgnat", internal: true },
      { base: "224.0.0.0", prefix: 4, category: "multicast", internal: true },
      { base: "0.0.0.0", prefix: 8, category: "unspecified", internal: true },
      { base: "192.0.2.0", prefix: 24, category: "documentation", internal: true },
      { base: "198.51.100.0", prefix: 24, category: "documentation", internal: true },
      { base: "203.0.113.0", prefix: 24, category: "documentation", internal: true },
      { base: "198.18.0.0", prefix: 15, category: "benchmark", internal: true },
      { base: "240.0.0.0", prefix: 4, category: "reserved", internal: true },
    ];

  for (const r of ranges) {
    if (inIpv4Cidr(num, r.base, r.prefix)) {
      return {
        version: 4,
        normalized: ip,
        internal: r.internal,
        category: r.category,
        cidr: `${r.base}/${r.prefix}`,
      };
    }
  }
  return {
    version: 4,
    normalized: ip,
    internal: false,
    category: "public",
  };
}

function expandIpv6ToWords(ip: string): number[] {
  const withoutZone = ip.split("%")[0] ?? ip;
  const lower = withoutZone.toLowerCase();
  const [leftRaw, rightRaw] = lower.split("::");
  const parsePart = (part: string): number[] => {
    if (!part) return [];
    const out: number[] = [];
    for (const token of part.split(":")) {
      if (token.includes(".")) {
        const num = ipv4ToUint32(token);
        out.push((num >>> 16) & 0xffff, num & 0xffff);
      } else {
        out.push(Number.parseInt(token, 16));
      }
    }
    return out;
  };
  const left = parsePart(leftRaw ?? "");
  const right = rightRaw !== undefined ? parsePart(rightRaw) : [];
  const zeros = rightRaw !== undefined ? Math.max(0, 8 - left.length - right.length) : 0;
  return [...left, ...Array<number>(zeros).fill(0), ...right].slice(0, 8);
}

export function classifyIpv6(ip: string): IpClassification {
  const words = expandIpv6ToWords(ip);
  const w0 = words[0] ?? 0;
  const w1 = words[1] ?? 0;
  const w4 = words[4] ?? 0;
  const w5 = words[5] ?? 0;

  const isAllZeroExceptLast =
    words.slice(0, 7).every((w) => w === 0);

  if (isAllZeroExceptLast && (words[7] ?? 0) === 1) {
    return {
      version: 6,
      normalized: ip.toLowerCase(),
      internal: true,
      category: "loopback",
      cidr: "::1/128",
    };
  }
  if (isAllZeroExceptLast && (words[7] ?? 0) === 0) {
    return {
      version: 6,
      normalized: ip.toLowerCase(),
      internal: true,
      category: "unspecified",
      cidr: "::/128",
    };
  }
  // IPv4-mapped ::ffff:0:0/96
  if (w0 === 0 && w1 === 0 && words[2] === 0 && words[3] === 0 && w4 === 0 && w5 === 0xffff) {
    const w6 = words[6] ?? 0;
    const w7 = words[7] ?? 0;
    const mappedV4 = `${(w6 >>> 8) & 0xff}.${w6 & 0xff}.${(w7 >>> 8) & 0xff}.${w7 & 0xff}`;
    const v4Class = classifyIpv4(mappedV4);
    return {
      version: 6,
      normalized: ip.toLowerCase(),
      internal: v4Class.internal,
      category: `ipv4-mapped-${v4Class.category}`,
      ...(v4Class.cidr ? { cidr: v4Class.cidr } : {}),
    };
  }
  if ((w0 & 0xffc0) === 0xfe80) {
    return {
      version: 6,
      normalized: ip.toLowerCase(),
      internal: true,
      category: "link-local",
      cidr: "fe80::/10",
    };
  }
  if ((w0 & 0xfe00) === 0xfc00) {
    return {
      version: 6,
      normalized: ip.toLowerCase(),
      internal: true,
      category: "unique-local",
      cidr: "fc00::/7",
    };
  }
  if ((w0 & 0xff00) === 0xff00) {
    return {
      version: 6,
      normalized: ip.toLowerCase(),
      internal: true,
      category: "multicast",
      cidr: "ff00::/8",
    };
  }
  if (w0 === 0x2001 && w1 === 0x0db8) {
    return {
      version: 6,
      normalized: ip.toLowerCase(),
      internal: true,
      category: "documentation",
      cidr: "2001:db8::/32",
    };
  }
  return {
    version: 6,
    normalized: ip.toLowerCase(),
    internal: false,
    category: "public",
  };
}

interface HttpResponseData {
  status: number;
  finalUrl: string;
  headers: Record<string, string>;
  body: Buffer;
}

async function fetchHttpBuffer(
  targetUrl: string,
  options: {
    timeoutMs: number;
    maxBodyBytes: number;
    followRedirects: boolean;
    rejectUnauthorized: boolean;
    context: MaltegoServerContext;
    accept?: string;
  }
): Promise<HttpResponseData> {
  let currentUrl = assertValidHttpUrl(targetUrl, "url");
  const maxRedirects = options.followRedirects ? 3 : 0;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const parsed = new URL(currentUrl);
    assertExternalAllowedForHost(
      parsed.hostname,
      options.context,
      `HTTP request to ${currentUrl}`
    );

    const response = await new Promise<{
      status: number;
      headers: http.IncomingHttpHeaders;
      body: Buffer;
    }>((resolve, reject) => {
      const client = parsed.protocol === "https:" ? https : http;
      const reqOpts: https.RequestOptions = {
        method: "GET",
        timeout: options.timeoutMs,
        headers: {
          "User-Agent": "maltego-mcp/0.1.0",
          Accept: options.accept ?? "*/*",
          "Accept-Encoding": "identity",
        },
        ...(parsed.protocol === "https:"
          ? { rejectUnauthorized: options.rejectUnauthorized }
          : {}),
      };

      const req = client.request(parsed, reqOpts, (res) => {
        const chunks: Buffer[] = [];
        let total = 0;
        res.on("data", (chunk: Buffer) => {
          total += chunk.length;
          if (total <= options.maxBodyBytes) {
            chunks.push(chunk);
          } else {
            const remaining = options.maxBodyBytes - (total - chunk.length);
            if (remaining > 0) {
              chunks.push(chunk.subarray(0, remaining));
            }
            res.destroy();
          }
        });
        res.on("end", () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks),
          });
        });
        res.on("close", () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks),
          });
        });
        res.on("error", reject);
      });

      req.on("timeout", () => {
        req.destroy(new Error(`HTTP request timed out after ${options.timeoutMs}ms`));
      });
      req.on("error", reject);
      req.end();
    });

    const locationHeader = response.headers.location;
    if (
      options.followRedirects &&
      hop < maxRedirects &&
      response.status >= 300 &&
      response.status < 400 &&
      typeof locationHeader === "string" &&
      locationHeader.trim()
    ) {
      const nextResolved = new URL(locationHeader.trim(), currentUrl).toString();
      currentUrl = assertValidHttpUrl(nextResolved, "redirect location");
      continue;
    }

    const flatHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(response.headers)) {
      if (typeof v === "string") {
        flatHeaders[k.toLowerCase()] = v;
      } else if (Array.isArray(v)) {
        flatHeaders[k.toLowerCase()] = v.join(", ");
      }
    }

    return {
      status: response.status,
      finalUrl: currentUrl,
      headers: flatHeaders,
      body: response.body,
    };
  }

  throw new Error(`Exceeded maximum HTTP redirects (${maxRedirects})`);
}

interface RdapExtractResult {
  source: string;
  asn?: string;
  netblocks: string[];
  organizations: string[];
  locations: string[];
  country?: string;
  handle?: string;
  name?: string;
}

function extractRdapData(json: unknown, sourceUrl: string): RdapExtractResult {
  const result: RdapExtractResult = {
    source: sourceUrl,
    netblocks: [],
    organizations: [],
    locations: [],
  };
  if (json === null || typeof json !== "object") return result;
  const obj = json as Record<string, unknown>;

  if (typeof obj.handle === "string") result.handle = obj.handle;
  if (typeof obj.name === "string") result.name = obj.name;
  if (typeof obj.country === "string" && obj.country.trim()) {
    result.country = obj.country.trim();
    result.locations.push(obj.country.trim());
  }

  // Extract CIDRs from cidr0_cidrs or startAddress/endAddress
  if (Array.isArray(obj.cidr0_cidrs)) {
    for (const entry of obj.cidr0_cidrs) {
      if (entry && typeof entry === "object") {
        const c = entry as Record<string, unknown>;
        const prefix =
          typeof c.v4prefix === "string"
            ? c.v4prefix
            : typeof c.v6prefix === "string"
              ? c.v6prefix
              : undefined;
        const length = typeof c.length === "number" ? c.length : undefined;
        if (prefix && length !== undefined) {
          result.netblocks.push(`${prefix}/${length}`);
        }
      }
    }
  }
  if (
    result.netblocks.length === 0 &&
    typeof obj.startAddress === "string" &&
    typeof obj.endAddress === "string"
  ) {
    result.netblocks.push(`${obj.startAddress}-${obj.endAddress}`);
  }

  // Extract ASN from arin_originas0_originautnums or autnums
  const asnCandidates: unknown[] = [];
  if (Array.isArray(obj.arin_originas0_originautnums)) {
    asnCandidates.push(...obj.arin_originas0_originautnums);
  }
  if (Array.isArray(obj.autnums)) {
    asnCandidates.push(...obj.autnums);
  }
  for (const item of asnCandidates) {
    if (typeof item === "number" && Number.isInteger(item) && item > 0) {
      result.asn = String(item);
      break;
    }
    if (typeof item === "string" && /^AS?[0-9]+$/i.test(item.trim())) {
      result.asn = item.trim().replace(/^AS/i, "");
      break;
    }
    if (item && typeof item === "object") {
      const h = (item as Record<string, unknown>).handle;
      if (typeof h === "string" && /^AS?[0-9]+$/i.test(h.trim())) {
        result.asn = h.trim().replace(/^AS/i, "");
        break;
      }
    }
  }

  // Extract organizations from vcardArray inside entities
  const visitEntities = (entities: unknown) => {
    if (!Array.isArray(entities)) return;
    for (const ent of entities) {
      if (!ent || typeof ent !== "object") continue;
      const eObj = ent as Record<string, unknown>;
      if (Array.isArray(eObj.vcardArray) && Array.isArray(eObj.vcardArray[1])) {
        for (const prop of eObj.vcardArray[1] as unknown[]) {
          if (!Array.isArray(prop)) continue;
          const key = prop[0];
          const val = prop[3];
          if ((key === "fn" || key === "org") && typeof val === "string" && val.trim()) {
            if (!result.organizations.includes(val.trim())) {
              result.organizations.push(val.trim());
            }
          } else if (key === "adr" && Array.isArray(val)) {
            const locParts = val
              .filter((p): p is string => typeof p === "string" && p.trim().length > 0)
              .slice(-2);
            if (locParts.length > 0) {
              const locStr = locParts.join(", ");
              if (!result.locations.includes(locStr)) {
                result.locations.push(locStr);
              }
            }
          }
        }
      }
      if (Array.isArray(eObj.entities)) {
        visitEntities(eObj.entities);
      }
    }
  };
  visitEntities(obj.entities);

  if (result.organizations.length === 0 && typeof obj.name === "string" && obj.name.trim()) {
    result.organizations.push(obj.name.trim());
  }

  return result;
}

export async function runIpAnalyze(
  args: Record<string, unknown>,
  context: MaltegoServerContext
): Promise<Record<string, unknown>> {
  const outputMtgxPath = resolveOptionalOutputMtgxPath(args.output_mtgx, context);
  const rawIp = assertNonEmptyString(args.ip, "ip", 128);
  const ipVersion = net.isIP(rawIp);
  let classification: IpClassification;
  if (ipVersion === 4) {
    assertValidIpv4(rawIp, "ip");
    classification = classifyIpv4(rawIp);
  } else if (ipVersion === 6) {
    classification = classifyIpv6(rawIp);
  } else {
    throw new Error(`Invalid IP address "${rawIp}": expected valid IPv4 or IPv6.`);
  }

  const reverseDns = Boolean(args.reverse_dns);
  const includeWhois = Boolean(args.include_whois);
  const nameserverArg =
    args.nameserver !== undefined ? String(args.nameserver) : undefined;
  const rdapUrlArg =
    args.rdap_url !== undefined ? assertValidHttpUrl(args.rdap_url, "rdap_url") : undefined;

  const builder = new GraphBuilder(`IP Analysis: ${classification.normalized}`);
  const rootType =
    classification.version === 4 ? "maltego.IPv4Address" : "maltego.IPv6Address";
  const rootEntity = builder.addEntity({
    type: rootType,
    value: classification.normalized,
    properties: [
      {
        name: "ipaddress.internal",
        type: "boolean",
        value: String(classification.internal),
        displayName: "Internal",
      },
      {
        name: "ipaddress.classification",
        type: "string",
        value: classification.category,
        displayName: "Classification",
      },
    ],
  });

  const classPhrase = builder.addEntity({
    type: "maltego.Phrase",
    value: `IPv${classification.version} ${classification.category} (internal=${classification.internal})${classification.cidr ? ` [${classification.cidr}]` : ""}`,
  });
  builder.addLink(rootEntity.id!, classPhrase.id!, "classification");

  if (classification.cidr && classification.internal) {
    const netEnt = builder.addEntity({
      type: "maltego.Netblock",
      value: classification.cidr,
    });
    builder.addLink(rootEntity.id!, netEnt.id!, "belongs-to-netblock");
  }

  const ptrHostnames: string[] = [];
  if (reverseDns) {
    const dnsClient = createDnsClient(
      nameserverArg,
      context,
      `reverse DNS PTR lookup for ${classification.normalized}`
    );
    try {
      const hostnames = await dnsClient.reverse(classification.normalized);
      for (const h of hostnames) {
        const normalized = h.trim().toLowerCase().replace(/\.$/, "");
        if (!normalized) continue;
        ptrHostnames.push(normalized);
        const ptrEnt = builder.addEntity({
          type: "maltego.DNSName",
          value: normalized,
        });
        builder.addLink(rootEntity.id!, ptrEnt.id!, "dns-ptr");
      }
    } catch (err) {
      if (!isBenignDnsError(err)) {
        builder.addUiMessage(
          "PartialError",
          `Reverse DNS PTR lookup failed for ${classification.normalized}: ${formatDnsError(err)}`
        );
      }
    }
  }

  let rdapData: RdapExtractResult | undefined;
  if (includeWhois) {
    const targetRdapUrl =
      rdapUrlArg ?? `https://rdap.arin.net/registry/ip/${classification.normalized}`;
    const parsedRdap = new URL(targetRdapUrl);
    assertExternalAllowedForHost(
      parsedRdap.hostname,
      context,
      `WHOIS/RDAP query for ${classification.normalized}`
    );

    try {
      const resp = await fetchHttpBuffer(targetRdapUrl, {
        timeoutMs: Math.min(context.config.transformTimeoutMs, 15_000),
        maxBodyBytes: 1_048_576,
        followRedirects: true,
        rejectUnauthorized: true,
        context,
        accept: "application/rdap+json, application/json",
      });
      if (resp.status >= 200 && resp.status < 300) {
        const parsedJson: unknown = JSON.parse(resp.body.toString("utf8"));
        rdapData = extractRdapData(parsedJson, resp.finalUrl);

        if (rdapData.asn) {
          const asEnt = builder.addEntity({
            type: "maltego.AS",
            value: rdapData.asn,
          });
          builder.addLink(rootEntity.id!, asEnt.id!, "announced-by");
        }
        for (const nb of rdapData.netblocks) {
          const nbEnt = builder.addEntity({
            type: "maltego.Netblock",
            value: nb,
          });
          builder.addLink(rootEntity.id!, nbEnt.id!, "allocated-netblock");
        }
        for (const org of rdapData.organizations) {
          const orgEnt = builder.addEntity({
            type: "maltego.Organization",
            value: org,
          });
          builder.addLink(rootEntity.id!, orgEnt.id!, "registered-org");
        }
        for (const loc of rdapData.locations) {
          const locEnt = builder.addEntity({
            type: "maltego.Location",
            value: loc,
            ...(rdapData.country
              ? {
                  properties: [
                    {
                      name: "country",
                      type: "string",
                      value: rdapData.country,
                      displayName: "Country",
                    },
                  ],
                }
              : {}),
          });
          builder.addLink(rootEntity.id!, locEnt.id!, "registered-location");
        }
      } else {
        builder.addUiMessage(
          "PartialError",
          `RDAP query returned HTTP ${resp.status} for ${classification.normalized}`
        );
      }
    } catch (err) {
      builder.addUiMessage(
        "PartialError",
        `RDAP/WHOIS query failed for ${classification.normalized}: ${formatDnsError(err)}`
      );
    }
  }

  builder.addUiMessage(
    "Inform",
    `Analyzed ${classification.normalized}: ${classification.category} (internal=${classification.internal})`
  );

  return finalizeTransformOutput(
    builder,
    {
      ip: classification.normalized,
      classification,
      ptr_hostnames: ptrHostnames,
      ...(rdapData !== undefined ? { rdap: rdapData } : {}),
    },
    { path: outputMtgxPath, context }
  );
}

// ── Tool 3: osint_website_and_tls ─────────────────────────────────────────────

interface TlsCertificateInfo {
  protocol: string | null;
  cipher: string | null;
  authorized: boolean;
  authorizationError: string | null;
  subject: Record<string, string>;
  issuer: Record<string, string>;
  validFrom?: string;
  validTo?: string;
  serialNumber?: string;
  fingerprint256?: string;
  sanDnsNames: string[];
  sanIps: string[];
}

function flattenCertName(
  certField: tls.PeerCertificate["subject"] | undefined
): Record<string, string> {
  const out: Record<string, string> = {};
  if (!certField || typeof certField !== "object") return out;
  for (const [k, v] of Object.entries(certField as unknown as Record<string, unknown>)) {
    if (typeof v === "string") {
      out[k] = v;
    } else if (Array.isArray(v)) {
      out[k] = v.filter((x): x is string => typeof x === "string").join(", ");
    }
  }
  return out;
}

function parseSanString(sanRaw: string | undefined): {
  dnsNames: string[];
  ips: string[];
} {
  const dnsNames: string[] = [];
  const ips: string[] = [];
  if (!sanRaw) return { dnsNames, ips };
  for (const part of sanRaw.split(",")) {
    const trimmed = part.trim();
    if (trimmed.startsWith("DNS:")) {
      const val = trimmed.slice(4).trim().toLowerCase();
      if (val && !dnsNames.includes(val)) dnsNames.push(val);
    } else if (trimmed.startsWith("IP Address:")) {
      const val = trimmed.slice("IP Address:".length).trim();
      if (val && !ips.includes(val)) ips.push(val);
    }
  }
  return { dnsNames, ips };
}

async function inspectTlsCertificate(
  host: string,
  port: number,
  timeoutMs: number,
  rejectUnauthorized: boolean
): Promise<TlsCertificateInfo> {
  return new Promise((resolve, reject) => {
    const connectHost = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
    const socket = tls.connect({
      host: connectHost,
      port,
      servername: net.isIP(connectHost) ? undefined : connectHost,
      rejectUnauthorized,
    });

    const timer = setTimeout(() => {
      socket.destroy(new Error(`TLS handshake timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    socket.once("secureConnect", () => {
      clearTimeout(timer);
      const cert = socket.getPeerCertificate(false);
      const cipherInfo = socket.getCipher();
      const protocol = socket.getProtocol();
      const { dnsNames, ips } = parseSanString(cert.subjectaltname);
      const authErr = socket.authorizationError
        ? String(socket.authorizationError)
        : null;
      const info: TlsCertificateInfo = {
        protocol,
        cipher: cipherInfo?.name ?? null,
        authorized: socket.authorized,
        authorizationError: authErr,
        subject: flattenCertName(cert.subject),
        issuer: flattenCertName(cert.issuer),
        ...(cert.valid_from ? { validFrom: cert.valid_from } : {}),
        ...(cert.valid_to ? { validTo: cert.valid_to } : {}),
        ...(cert.serialNumber ? { serialNumber: cert.serialNumber } : {}),
        ...(cert.fingerprint256 ? { fingerprint256: cert.fingerprint256 } : {}),
        sanDnsNames: dnsNames,
        sanIps: ips,
      };
      socket.end();
      resolve(info);
    });

    socket.once("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

function decodeHtmlEntitiesBasic(str: string): string {
  return str
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&#([0-9]+);/g, (_, dec: string) => {
      const cp = Number.parseInt(dec, 10);
      return Number.isSafeInteger(cp) && cp > 0 && cp <= 0x10ffff
        ? String.fromCodePoint(cp)
        : _;
    })
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex: string) => {
      const cp = Number.parseInt(hex, 16);
      return Number.isSafeInteger(cp) && cp > 0 && cp <= 0x10ffff
        ? String.fromCodePoint(cp)
        : _;
    });
}

function extractHtmlInsights(html: string, baseUrl: string): {
  title?: string;
  generator?: string;
  links: string[];
  hosts: string[];
  emails: string[];
} {
  const titleMatch = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(html);
  const title = titleMatch?.[1]
    ? decodeHtmlEntitiesBasic(titleMatch[1].replace(/\s+/g, " ").trim())
    : undefined;

  let generator: string | undefined;
  const metaMatches = html.matchAll(/<meta\b([^>]+)>/gi);
  for (const m of metaMatches) {
    const attrs = m[1] ?? "";
    if (/name\s*=\s*["']?generator["']?/i.test(attrs)) {
      const contentMatch = /content\s*=\s*["']([^"']+)["']/i.exec(attrs);
      if (contentMatch?.[1]) {
        generator = decodeHtmlEntitiesBasic(contentMatch[1].trim());
        break;
      }
    }
  }

  const linkSet = new Set<string>();
  const hostSet = new Set<string>();
  const emailSet = new Set<string>();

  const attrMatches = html.matchAll(/(?:href|src|action)\s*=\s*["']([^"'<>]+)["']/gi);
  for (const m of attrMatches) {
    const rawRef = m[1]?.trim();
    if (!rawRef || rawRef.startsWith("#") || rawRef.startsWith("javascript:")) continue;
    if (rawRef.toLowerCase().startsWith("mailto:")) {
      const mailPart = rawRef.slice("mailto:".length).split("?")[0]?.trim() ?? "";
      try {
        emailSet.add(assertValidEmail(mailPart, "extracted email"));
      } catch {
        // Ignore invalid mailto
      }
      continue;
    }
    try {
      const resolved = new URL(rawRef, baseUrl);
      if (resolved.protocol === "http:" || resolved.protocol === "https:") {
        linkSet.add(resolved.toString());
        const host = resolved.hostname.toLowerCase();
        if (host) hostSet.add(host);
      }
    } catch {
      // Ignore malformed relative ref
    }
  }

  // Also scan plain email addresses in body
  for (const email of extractEmailsFromText(html)) {
    emailSet.add(email);
  }

  return {
    ...(title ? { title } : {}),
    ...(generator ? { generator } : {}),
    links: [...linkSet].slice(0, 100),
    hosts: [...hostSet].slice(0, 100),
    emails: [...emailSet].slice(0, 100),
  };
}

export async function runWebsiteAndTls(
  args: Record<string, unknown>,
  context: MaltegoServerContext
): Promise<Record<string, unknown>> {
  const outputMtgxPath = resolveOptionalOutputMtgxPath(args.output_mtgx, context);
  const targetUrl = assertValidHttpUrl(args.url, "url");
  const parsedUrl = new URL(targetUrl);
  assertExternalAllowedForHost(
    parsedUrl.hostname,
    context,
    `HTTP/TLS inspection for ${targetUrl}`
  );

  const timeoutMs = assertPositiveInt(
    args.timeout_ms,
    "timeout_ms",
    Math.min(context.config.transformTimeoutMs, 15_000)
  );
  const maxBodyBytes = Math.min(
    assertPositiveInt(args.max_body_bytes, "max_body_bytes", 1_048_576),
    4_194_304
  );
  const followRedirects =
    args.follow_redirects === undefined ? true : Boolean(args.follow_redirects);
  const rejectUnauthorized =
    args.reject_unauthorized === undefined ? true : Boolean(args.reject_unauthorized);

  const resp = await fetchHttpBuffer(targetUrl, {
    timeoutMs,
    maxBodyBytes,
    followRedirects,
    rejectUnauthorized,
    context,
  });

  const finalParsed = new URL(resp.finalUrl);
  const isHttps = finalParsed.protocol === "https:";
  const effectivePort = finalParsed.port
    ? Number.parseInt(finalParsed.port, 10)
    : isHttps
      ? 443
      : 80;

  const builder = new GraphBuilder(`Website & TLS: ${resp.finalUrl}`);
  const rootWebsite = builder.addEntity({
    type: "maltego.Website",
    value: finalParsed.hostname,
    properties: [
      {
        name: "website.ssl-enabled",
        type: "boolean",
        value: String(isHttps),
        displayName: "SSL Enabled",
      },
      {
        name: "ports",
        type: "int[]",
        value: String(effectivePort),
        displayName: "Ports",
      },
    ],
  });

  const urlEntity = builder.addEntity({
    type: "maltego.URL",
    value: resp.finalUrl,
  });
  builder.addLink(rootWebsite.id!, urlEntity.id!, "serves-url");

  const bodyText = resp.body.toString("utf8");
  const htmlInsights = extractHtmlInsights(bodyText, resp.finalUrl);

  if (htmlInsights.title) {
    urlEntity.properties.push({
      name: "title",
      type: "string",
      value: htmlInsights.title,
      displayName: "Title",
    });
    const titlePhrase = builder.addEntity({
      type: "maltego.Phrase",
      value: `Title: ${htmlInsights.title}`,
    });
    builder.addLink(urlEntity.id!, titlePhrase.id!, "page-title");
  }

  const techHints: string[] = [];
  if (resp.headers["server"]) {
    techHints.push(`Server: ${resp.headers["server"]}`);
  }
  if (resp.headers["x-powered-by"]) {
    techHints.push(`X-Powered-By: ${resp.headers["x-powered-by"]}`);
  }
  if (htmlInsights.generator) {
    techHints.push(`Generator: ${htmlInsights.generator}`);
  }
  for (const hint of techHints) {
    const hintEnt = builder.addEntity({
      type: "maltego.Phrase",
      value: hint,
    });
    builder.addLink(rootWebsite.id!, hintEnt.id!, "tech-hint");
  }

  for (const link of htmlInsights.links) {
    const linkEnt = builder.addEntity({
      type: "maltego.URL",
      value: link,
    });
    builder.addLink(urlEntity.id!, linkEnt.id!, "hyperlink");
  }

  for (const host of htmlInsights.hosts) {
    try {
      const validDomain = assertValidDomain(host, "extracted host");
      const domEnt = builder.addEntity({
        type: "maltego.Domain",
        value: validDomain,
      });
      builder.addLink(rootWebsite.id!, domEnt.id!, "references-domain");
    } catch {
      // localhost or IP address host
    }
  }

  for (const email of htmlInsights.emails) {
    const emailEnt = builder.addEntity({
      type: "maltego.EmailAddress",
      value: email,
    });
    builder.addLink(urlEntity.id!, emailEnt.id!, "extracted-email");
  }

  let tlsInfo: TlsCertificateInfo | undefined;
  if (isHttps) {
    try {
      tlsInfo = await inspectTlsCertificate(
        finalParsed.hostname,
        effectivePort,
        timeoutMs,
        rejectUnauthorized
      );
      for (const san of tlsInfo.sanDnsNames) {
        const sanEnt = builder.addEntity({
          type: "maltego.DNSName",
          value: san,
        });
        builder.addLink(rootWebsite.id!, sanEnt.id!, "tls-san");
      }
      for (const sanIp of tlsInfo.sanIps) {
        if (net.isIPv4(sanIp)) {
          const ipEnt = builder.addEntity({
            type: "maltego.IPv4Address",
            value: sanIp,
          });
          builder.addLink(rootWebsite.id!, ipEnt.id!, "tls-san-ip");
        }
      }
      const subjectOrg = tlsInfo.subject["O"];
      if (subjectOrg) {
        const orgEnt = builder.addEntity({
          type: "maltego.Organization",
          value: subjectOrg,
        });
        builder.addLink(rootWebsite.id!, orgEnt.id!, "tls-subject-org");
      }
      const issuerOrg = tlsInfo.issuer["O"] ?? tlsInfo.issuer["CN"];
      if (issuerOrg) {
        const issuerEnt = builder.addEntity({
          type: "maltego.Organization",
          value: issuerOrg,
        });
        builder.addLink(rootWebsite.id!, issuerEnt.id!, "tls-issuer-org");
      }
      if (tlsInfo.validFrom || tlsInfo.validTo) {
        const validityPhrase = builder.addEntity({
          type: "maltego.Phrase",
          value: `TLS CN=${tlsInfo.subject["CN"] ?? finalParsed.hostname} (${tlsInfo.validFrom ?? "?"} to ${tlsInfo.validTo ?? "?"})`,
        });
        builder.addLink(rootWebsite.id!, validityPhrase.id!, "tls-validity");
      }
    } catch (err) {
      builder.addUiMessage(
        "PartialError",
        `TLS inspection failed for ${finalParsed.hostname}:${effectivePort}: ${formatDnsError(err)}`
      );
    }
  }

  builder.addUiMessage(
    "Inform",
    `Fetched ${resp.finalUrl} (HTTP ${resp.status}): ${builder.entityCount} entities`
  );

  return finalizeTransformOutput(
    builder,
    {
      http: {
        url: targetUrl,
        final_url: resp.finalUrl,
        status: resp.status,
        headers: resp.headers,
        title: htmlInsights.title ?? null,
        tech_hints: techHints,
        extracted_links: htmlInsights.links,
        extracted_hosts: htmlInsights.hosts,
        extracted_emails: htmlInsights.emails,
      },
      ...(tlsInfo !== undefined ? { tls: tlsInfo } : {}),
    },
    { path: outputMtgxPath, context }
  );
}

// ── Tool 4: osint_extract_entities ────────────────────────────────────────────

const NON_DOMAIN_EXTENSIONS: ReadonlySet<string> = new Set([
  "txt",
  "md",
  "json",
  "js",
  "mjs",
  "cjs",
  "ts",
  "tsx",
  "jsx",
  "py",
  "rb",
  "go",
  "rs",
  "java",
  "class",
  "jar",
  "c",
  "h",
  "cpp",
  "hpp",
  "css",
  "scss",
  "html",
  "htm",
  "xml",
  "yaml",
  "yml",
  "toml",
  "ini",
  "cfg",
  "conf",
  "log",
  "csv",
  "tsv",
  "pdf",
  "doc",
  "docx",
  "xls",
  "xlsx",
  "ppt",
  "pptx",
  "png",
  "jpg",
  "jpeg",
  "gif",
  "svg",
  "webp",
  "ico",
  "bmp",
  "mp3",
  "mp4",
  "wav",
  "avi",
  "mov",
  "zip",
  "tar",
  "gz",
  "bz2",
  "xz",
  "7z",
  "rar",
  "exe",
  "dll",
  "so",
  "dylib",
  "bin",
  "dat",
  "bak",
  "tmp",
  "swp",
  "lock",
  "map",
  "sh",
  "bat",
  "ps1",
  "sql",
  "db",
  "sqlite",
  "mtgx",
  "mtgl",
  "entity",
  "transform",
]);

function extractEmailsFromText(text: string): string[] {
  const results: string[] = [];
  const emailRe = /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}\b/g;
  for (const m of text.matchAll(emailRe)) {
    try {
      results.push(assertValidEmail(m[0], "email"));
    } catch {
      // Ignore invalid match
    }
  }
  return results;
}

function extractUrlsFromText(text: string): string[] {
  const results: string[] = [];
  const urlRe = /\bhttps?:\/\/[^\s"'<>\]\)]+/gi;
  for (const m of text.matchAll(urlRe)) {
    const cleaned = m[0].replace(/[.,;:!?]+$/, "");
    try {
      results.push(assertValidHttpUrl(cleaned, "url"));
    } catch {
      // Ignore malformed URL
    }
  }
  return results;
}

function extractIpv4sFromText(text: string): string[] {
  const results: string[] = [];
  const ipRe = /(?<![0-9.])(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}(?![0-9.])/g;
  for (const m of text.matchAll(ipRe)) {
    try {
      results.push(assertValidIpv4(m[0], "ip"));
    } catch {
      // Ignore invalid IPv4 (e.g. leading zero)
    }
  }
  return results;
}

function extractDomainsFromText(text: string): string[] {
  const results: string[] = [];
  const domRe = /(?<![A-Za-z0-9._@-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}(?![A-Za-z0-9._-])/g;
  for (const m of text.matchAll(domRe)) {
    try {
      const candidate = assertValidDomain(m[0], "domain");
      const tld = candidate.split(".").pop() ?? "";
      if (NON_DOMAIN_EXTENSIONS.has(tld)) continue;
      results.push(candidate);
    } catch {
      // Ignore invalid domain
    }
  }
  return results;
}

function extractHashesFromText(
  text: string
): Array<{ value: string; algorithm: string }> {
  const results: Array<{ value: string; algorithm: string }> = [];
  const hashRe =
    /(?<![A-Fa-f0-9])([A-Fa-f0-9]{128}|[A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})(?![A-Fa-f0-9])/g;
  for (const m of text.matchAll(hashRe)) {
    const val = (m[1] ?? "").toLowerCase();
    if (!val) continue;
    const algorithm =
      val.length === 128
        ? "sha512"
        : val.length === 64
          ? "sha256"
          : val.length === 40
            ? "sha1"
            : "md5";
    results.push({ value: val, algorithm });
  }
  return results;
}

function normalizeInternationalPhoneCandidate(raw: string): string | null {
  let s = raw.trim();
  if (!s.startsWith("+")) return null;
  let body = s.slice(1);

  // Strip optional national trunk `(0)` immediately after a 1-3 digit country code
  // when sufficient subscriber digits follow (e.g. `+33 (0)6 12 34 56 78` -> `+33612345678`),
  // or bare leading `0` on French national numbers written as `+33 06 12 34 56 78`.
  const trunkMatch = /^([1-9][0-9]{0,2})[ \-]?\(0\)[ \-]?([0-9][0-9 \-()]*)$/.exec(body);
  if (trunkMatch?.[1] && trunkMatch[2]) {
    const cc = trunkMatch[1];
    const subDigits = trunkMatch[2].replace(/[^0-9]/g, "");
    if (subDigits.length >= 6) {
      body = `${cc} ${trunkMatch[2]}`;
    }
  } else {
    const bareFrTrunk = /^(33)[ \-]+0[ \-]*([1-9][0-9 \-()]*)$/.exec(body);
    if (bareFrTrunk?.[2] && bareFrTrunk[2].replace(/[^0-9]/g, "").length === 9) {
      body = `33 ${bareFrTrunk[2]}`;
    }
  }

  // Parse alternating digit groups and separators without greedy regex backtracking
  const groups: string[] = [];
  const seps: string[] = [];
  let i = 0;
  while (i < body.length) {
    let g = "";
    while (i < body.length && body[i]! >= "0" && body[i]! <= "9") {
      g += body[i]!;
      i += 1;
    }
    if (!g) break;
    groups.push(g);
    if (i >= body.length) break;

    let sep = "";
    while (
      i < body.length &&
      (body[i] === " " || body[i] === "-" || body[i] === "(" || body[i] === ")")
    ) {
      sep += body[i]!;
      i += 1;
    }
    if (!sep) break;
    seps.push(sep);
  }

  if (groups.length === 0) return null;

  // Accept valid contiguous prefix or properly grouped international number;
  // stop before trailing concatenated digits separated inconsistently (e.g. `+33 6 12 34 56 78-2026` or `+33612345678 2026`).
  const accepted: string[] = [groups[0]!];
  let totalDigits = groups[0]!.length;

  // If the first block is already >= 8 contiguous digits (e.g. `+33612345678-2026` / `+33612345678 2026`),
  // trailing separated digits belong to following text, not the phone number.
  if (totalDigits < 8) {
    let dominantSep: string | null = null;
    for (let idx = 1; idx < groups.length; idx++) {
      const prevSep = seps[idx - 1] ?? "";
      const grp = groups[idx]!;
      const normSep = prevSep.includes("(") || prevSep.includes(")") ? "paren" : prevSep.trim() === "-" ? "-" : " ";

      // NANP (+1) numbers are strictly 11 digits (1 + 10); stop before extra trailing numbers (e.g. years)
      if (groups[0] === "1" && totalDigits >= 11) break;
      // Stop before trailing 4-digit year tokens appended after an already complete >= 11-digit number
      if (totalDigits >= 11 && /^(?:19|20)[0-9]{2}$/.test(grp)) break;

      if (normSep === "paren") {
        // Only allow parens on early area-code chunk when digits remain under limit (e.g. `+1 (415) 555-0199`)
        if (idx > 2 || totalDigits >= 8 || grp.length > 5) break;
      } else {
        if (dominantSep === null) {
          dominantSep = normSep;
        } else if (dominantSep !== normSep) {
          // Allow region prefix -> dashed subscriber transitions (e.g. `+7 916 123-45-67`, `+55 11 91234-5678`),
          // while stopping when an already complete >= 10-digit number switches delimiters (e.g. `+33 6 12 34 56 78-2026`).
          if (totalDigits >= 10) break;
          dominantSep = normSep;
        }
      }

      if (totalDigits + grp.length > 15) break;
      if (grp.length > 5 && totalDigits >= 7) break;
      accepted.push(grp);
      totalDigits += grp.length;
    }
  }

  if (totalDigits < 7 || totalDigits > 15) return null;
  return `+${accepted.join("")}`;
}

function extractPhonesFromText(text: string): string[] {
  const results: string[] = [];
  const coveredRanges: Array<[number, number]> = [];
  // International `+...` candidates omit `.` from the matched body; local formats remain strict.
  const intlRe = /(?<![0-9A-Za-z.])\+[1-9](?:[0-9 \-()]*[0-9])?(?![0-9A-Za-z])/g;
  for (const m of text.matchAll(intlRe)) {
    const normalized = normalizeInternationalPhoneCandidate(m[0]);
    if (normalized) {
      results.push(normalized);
      const start = m.index ?? 0;
      coveredRanges.push([start, start + m[0].length]);
    }
  }

  const localRe =
    /(?<![0-9A-Za-z.])(?:\([0-9]{2,4}\)[ .\-]?[0-9]{3,4}[ .\-][0-9]{3,4}|[0-9]{3}[.\-][0-9]{3}[.\-][0-9]{4})(?![0-9A-Za-z]|\.\d)/g;
  for (const m of text.matchAll(localRe)) {
    const start = m.index ?? 0;
    const end = start + m[0].length;
    if (coveredRanges.some(([s, e]) => start >= s && end <= e)) continue;
    const raw = m[0].trim();
    // Reject ISO dates like 2026-11-27
    if (/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(raw)) continue;
    const digitsOnly = raw.replace(/[^0-9]/g, "");
    if (digitsOnly.length < 7 || digitsOnly.length > 15) continue;
    results.push(digitsOnly);
  }
  return results;
}

const MAX_EXTRACTION_INPUT_BYTES = 2 * 1024 * 1024;

export async function runExtractEntities(
  args: Record<string, unknown>,
  context: MaltegoServerContext
): Promise<Record<string, unknown>> {
  const outputMtgxPath = resolveOptionalOutputMtgxPath(args.output_mtgx, context);
  let content = "";
  let resolvedPath: string | undefined;

  if (args.file_path !== undefined) {
    resolvedPath = assertSafePath(args.file_path, {
      baseDir: context.config.workspaceDir,
      fieldName: "file_path",
    });
    const buf = await readFile(resolvedPath);
    if (buf.byteLength > MAX_EXTRACTION_INPUT_BYTES) {
      throw new Error(
        `Input file "${resolvedPath}" (${buf.byteLength} bytes) exceeds maximum allowed size (${MAX_EXTRACTION_INPUT_BYTES} bytes).`
      );
    }
    content = buf.toString("utf8");
  } else if (args.text !== undefined) {
    if (typeof args.text !== "string" || !args.text.trim()) {
      throw new Error("Invalid text: expected a non-empty string.");
    }
    if (Buffer.byteLength(args.text, "utf8") > MAX_EXTRACTION_INPUT_BYTES) {
      throw new Error(
        `Input text exceeds maximum allowed size (${MAX_EXTRACTION_INPUT_BYTES} bytes).`
      );
    }
    content = args.text;
  } else {
    throw new Error("Missing required input: provide either `text` or `file_path`.");
  }

  const maxEntities = Math.min(
    assertPositiveInt(args.max_entities, "max_entities", 200),
    2000
  );

  const sourceTypeArg =
    args.source_type === "phrase" || args.source_type === "document"
      ? args.source_type
      : resolvedPath
        ? "document"
        : "document";
  const rootType = sourceTypeArg === "phrase" ? "maltego.Phrase" : "maltego.Document";
  const sourceLabel =
    typeof args.source_label === "string" && args.source_label.trim()
      ? args.source_label.trim()
      : resolvedPath ?? `Text Snippet (${Buffer.byteLength(content, "utf8")} bytes)`;

  const builder = new GraphBuilder(`Entity Extraction: ${sourceLabel}`);
  const rootEntity = builder.addEntity({
    type: rootType,
    value: sourceLabel,
    ...(resolvedPath
      ? {
          properties: [
            {
              name: "file.path",
              type: "string",
              value: resolvedPath,
              displayName: "File Path",
            },
          ],
        }
      : {}),
  });

  const countMap = new Map<
    string,
    { type: string; value: string; count: number; linkLabel: string; extraProps?: MaltegoProperty[] }
  >();

  const recordMatch = (
    type: string,
    value: string,
    linkLabel: string,
    extraProps?: MaltegoProperty[]
  ) => {
    const key = canonicalEntityKey(type, value);
    const existing = countMap.get(key);
    if (existing) {
      existing.count += 1;
    } else {
      countMap.set(key, { type, value, count: 1, linkLabel, extraProps });
    }
  };

  const urls = extractUrlsFromText(content);
  for (const u of urls) {
    recordMatch("maltego.URL", u, "extracted-url");
    try {
      const host = new URL(u).hostname;
      const validDom = assertValidDomain(host, "url host");
      recordMatch("maltego.Domain", validDom, "extracted-domain");
    } catch {
      // Host may be IP or localhost
    }
  }

  const emails = extractEmailsFromText(content);
  for (const e of emails) {
    recordMatch("maltego.EmailAddress", e, "extracted-email");
    const dom = e.slice(e.indexOf("@") + 1);
    recordMatch("maltego.Domain", dom, "extracted-domain");
  }

  const ips = extractIpv4sFromText(content);
  for (const ip of ips) {
    recordMatch("maltego.IPv4Address", ip, "extracted-ip", [
      {
        name: "ipaddress.internal",
        type: "boolean",
        value: String(classifyIpv4(ip).internal),
        displayName: "Internal",
      },
    ]);
  }

  const domains = extractDomainsFromText(content);
  for (const dom of domains) {
    recordMatch("maltego.Domain", dom, "extracted-domain");
  }

  const hashes = extractHashesFromText(content);
  for (const h of hashes) {
    recordMatch("maltego.Hash", h.value, "extracted-hash", [
      {
        name: "hash.algorithm",
        type: "string",
        value: h.algorithm,
        displayName: "Hash Algorithm",
      },
    ]);
  }

  const phones = extractPhonesFromText(content);
  for (const p of phones) {
    recordMatch("maltego.PhoneNumber", p, "extracted-phone");
  }

  const byType: Record<string, number> = {};
  let totalMatches = 0;

  for (const entry of countMap.values()) {
    totalMatches += entry.count;
    if (builder.entityCount >= maxEntities + 1) continue;
    byType[entry.type] = (byType[entry.type] ?? 0) + 1;
    const ent = builder.addEntity({
      type: entry.type,
      value: entry.value,
      properties: [
        {
          name: "occurrences",
          type: "int",
          value: String(entry.count),
          displayName: "Occurrences",
        },
        ...(entry.extraProps ?? []),
      ],
    });
    builder.addLink(rootEntity.id!, ent.id!, `${entry.linkLabel} (x${entry.count})`);
  }

  const uniqueExtracted = Object.values(byType).reduce((a, b) => a + b, 0);
  builder.addUiMessage(
    "Inform",
    `Extracted ${uniqueExtracted} unique entities (${totalMatches} total matches) from ${sourceLabel}`
  );

  return finalizeTransformOutput(
    builder,
    {
      source: sourceLabel,
      ...(resolvedPath ? { file_path: resolvedPath } : {}),
      counts: {
        total_matches: totalMatches,
        unique_entities: uniqueExtracted,
        by_type: byType,
      },
    },
    { path: outputMtgxPath, context }
  );
}

// ── Tool 5: osint_run_pipeline ────────────────────────────────────────────────

type PipelineStep = "extract" | "dns" | "ip_analyze" | "website_tls";
const ALLOWED_PIPELINE_STEPS: ReadonlySet<PipelineStep> = new Set([
  "extract",
  "dns",
  "ip_analyze",
  "website_tls",
]);

function normalizeSeedType(raw: string): string {
  const lower = raw.trim().toLowerCase();
  const map: Record<string, string> = {
    domain: "maltego.Domain",
    "maltego.domain": "maltego.Domain",
    dnsname: "maltego.DNSName",
    "maltego.dnsname": "maltego.DNSName",
    ip: "maltego.IPv4Address",
    ipv4: "maltego.IPv4Address",
    "maltego.ipv4address": "maltego.IPv4Address",
    ipv6: "maltego.IPv6Address",
    "maltego.ipv6address": "maltego.IPv6Address",
    url: "maltego.URL",
    "maltego.url": "maltego.URL",
    website: "maltego.Website",
    "maltego.website": "maltego.Website",
    text: "maltego.Phrase",
    phrase: "maltego.Phrase",
    "maltego.phrase": "maltego.Phrase",
    document: "maltego.Document",
    "maltego.document": "maltego.Document",
  };
  const resolved = map[lower];
  if (!resolved) {
    throw new Error(
      `Unsupported seed_type "${raw}". Use domain, ip, ipv6, url, website, text, document, or a Maltego entity type.`
    );
  }
  return resolved;
}

interface PipelineTraceEntry {
  depth: number;
  step: PipelineStep;
  target_type: string;
  target_value: string;
  status: "ok" | "blocked" | "error";
  added_entities: number;
  added_links: number;
  message?: string;
}

function mergeGraphIntoBuilder(
  target: GraphBuilder,
  subResult: Record<string, unknown>,
  anchorEntityId: string,
  maxEntities: number
): { addedEntities: number; addedLinks: number } {
  const subGraph = subResult.graph as MaltegoGraph | undefined;
  if (!subGraph) return { addedEntities: 0, addedLinks: 0 };

  const beforeEntities = target.entityCount;
  const beforeLinks = target.linkCount;
  const subIdToMergedId = new Map<string, string>();

  for (const ent of subGraph.entities) {
    if (!target.hasEntity(ent.type, ent.value) && target.entityCount >= maxEntities) {
      continue;
    }
    const merged = target.addEntity({
      type: ent.type,
      value: ent.value,
      weight: ent.weight,
      notes: ent.notes,
      properties: ent.properties,
      displayInformation: ent.displayInformation,
    });
    if (ent.id && merged.id) {
      subIdToMergedId.set(ent.id, merged.id);
    }
  }

  for (const lnk of subGraph.links) {
    const src = subIdToMergedId.get(lnk.sourceId);
    const dst = subIdToMergedId.get(lnk.targetId);
    if (src && dst) {
      target.addLink(src, dst, lnk.label, lnk.properties);
    }
  }

  // Ensure root of subGraph connects to anchor if they differ
  const subRoot = subGraph.entities[0];
  if (subRoot?.id) {
    const mappedRoot = subIdToMergedId.get(subRoot.id);
    if (mappedRoot && mappedRoot !== anchorEntityId) {
      target.addLink(anchorEntityId, mappedRoot, "pipeline-step");
    }
  }

  return {
    addedEntities: target.entityCount - beforeEntities,
    addedLinks: target.linkCount - beforeLinks,
  };
}

export async function runOsintPipeline(
  args: Record<string, unknown>,
  context: MaltegoServerContext
): Promise<Record<string, unknown>> {
  const outputMtgxPath = resolveOptionalOutputMtgxPath(args.output_mtgx, context);
  const rawSeedType = assertNonEmptyString(args.seed_type, "seed_type", 128);
  const seedType = normalizeSeedType(rawSeedType);

  let seedValue: string;
  if (seedType === "maltego.Phrase" || seedType === "maltego.Document") {
    if (typeof args.seed_value !== "string" || !args.seed_value.trim()) {
      throw new Error("Invalid seed_value: must be a non-empty string.");
    }
    if (args.seed_value.length > 65_536) {
      throw new Error("Invalid seed_value: exceeds maximum length of 65536 characters.");
    }
    // eslint-disable-next-line no-control-regex
    if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(args.seed_value)) {
      throw new Error("Invalid seed_value: contains disallowed control characters.");
    }
    seedValue = args.seed_value.trim();
  } else {
    seedValue = assertNonEmptyString(args.seed_value, "seed_value", 65_536);
  }

  const maxDepth = assertPositiveInt(args.max_depth, "max_depth", 2);
  if (maxDepth > 5) {
    throw new Error(
      `Invalid max_depth (${maxDepth}): must be an integer between 1 and 5.`
    );
  }
  const maxEntities = Math.min(
    assertPositiveInt(args.max_entities, "max_entities", 50),
    500
  );

  let steps: PipelineStep[] = ["extract", "dns", "ip_analyze", "website_tls"];
  if (args.steps !== undefined) {
    if (!Array.isArray(args.steps) || args.steps.length === 0) {
      throw new Error("Invalid steps: expected a non-empty array of pipeline steps.");
    }
    const parsedSteps: PipelineStep[] = [];
    for (const s of args.steps) {
      if (typeof s !== "string" || !ALLOWED_PIPELINE_STEPS.has(s as PipelineStep)) {
        throw new Error(
          `Invalid pipeline step "${String(s)}". Allowed: extract, dns, ip_analyze, website_tls.`
        );
      }
      if (!parsedSteps.includes(s as PipelineStep)) {
        parsedSteps.push(s as PipelineStep);
      }
    }
    steps = parsedSteps;
  }

  const builder = new GraphBuilder(`OSINT Pipeline: ${seedType} -> ${seedValue.slice(0, 64)}`);
  const seedEntity = builder.addEntity({
    type: seedType,
    value:
      seedType === "maltego.Domain" || seedType === "maltego.DNSName"
        ? assertValidDomain(seedValue, "seed_value")
        : seedType === "maltego.URL"
          ? assertValidHttpUrl(seedValue, "seed_value")
          : seedValue,
  });

  const visited = new Set<string>();
  const trace: PipelineTraceEntry[] = [];
  let frontier: MaltegoEntity[] = [seedEntity];

  for (let depth = 0; depth < maxDepth; depth++) {
    if (frontier.length === 0 || builder.entityCount >= maxEntities) break;
    const nextFrontierMap = new Map<string, MaltegoEntity>();

    for (const node of frontier) {
      if (builder.entityCount >= maxEntities) break;

      const enqueueNew = (beforeIds: Set<string>) => {
        for (const ent of builder.getEntities()) {
          if (ent.id && !beforeIds.has(ent.id)) {
            nextFrontierMap.set(ent.id, ent);
          }
        }
      };

      const executeStep = async (
        step: PipelineStep,
        fn: () => Promise<Record<string, unknown>>
      ) => {
        const visitKey = `${step}\0${canonicalEntityKey(node.type, node.value)}`;
        if (visited.has(visitKey)) return;
        visited.add(visitKey);

        const beforeIds = new Set(
          builder.getEntities().map((e) => e.id).filter((x): x is string => Boolean(x))
        );

        try {
          const res = await fn();
          const { addedEntities, addedLinks } = mergeGraphIntoBuilder(
            builder,
            res,
            node.id!,
            maxEntities
          );
          enqueueNew(beforeIds);
          trace.push({
            depth,
            step,
            target_type: node.type,
            target_value: node.value.slice(0, 120),
            status: "ok",
            added_entities: addedEntities,
            added_links: addedLinks,
          });
        } catch (err) {
          const message = formatDnsError(err);
          const isBlocked = message.includes("External") && message.includes("blocked");
          trace.push({
            depth,
            step,
            target_type: node.type,
            target_value: node.value.slice(0, 120),
            status: isBlocked ? "blocked" : "error",
            added_entities: 0,
            added_links: 0,
            message,
          });
          builder.addUiMessage(
            "PartialError",
            `Pipeline step ${step} on ${node.value.slice(0, 64)}: ${message}`
          );
        }
      };

      if (
        steps.includes("extract") &&
        (node.type === "maltego.Phrase" || node.type === "maltego.Document")
      ) {
        await executeStep("extract", () =>
          runExtractEntities(
            {
              text: node.value,
              source_type: node.type === "maltego.Phrase" ? "phrase" : "document",
              source_label: node.value,
              max_entities: Math.max(1, maxEntities - builder.entityCount + 1),
            },
            context
          )
        );
      }

      if (
        steps.includes("dns") &&
        (node.type === "maltego.Domain" || node.type === "maltego.DNSName") &&
        !node.value.startsWith("*.")
      ) {
        await executeStep("dns", () =>
          runDomainToDns(
            {
              domain: node.value,
              ...(args.nameserver !== undefined ? { nameserver: args.nameserver } : {}),
            },
            context
          )
        );
      }

      if (
        steps.includes("ip_analyze") &&
        (node.type === "maltego.IPv4Address" || node.type === "maltego.IPv6Address")
      ) {
        await executeStep("ip_analyze", () =>
          runIpAnalyze(
            {
              ip: node.value,
              reverse_dns: Boolean(args.reverse_dns),
              include_whois: Boolean(args.include_whois),
              ...(args.nameserver !== undefined ? { nameserver: args.nameserver } : {}),
              ...(args.rdap_url !== undefined ? { rdap_url: args.rdap_url } : {}),
            },
            context
          )
        );
      }

      if (
        steps.includes("website_tls") &&
        (node.type === "maltego.URL" || node.type === "maltego.Website")
      ) {
        const targetUrl =
          node.type === "maltego.URL" ? node.value : `https://${node.value}`;
        await executeStep("website_tls", () =>
          runWebsiteAndTls(
            {
              url: targetUrl,
              reject_unauthorized:
                args.reject_unauthorized === undefined
                  ? true
                  : Boolean(args.reject_unauthorized),
            },
            context
          )
        );
      }
    }

    frontier = [...nextFrontierMap.values()];
  }

  builder.addUiMessage(
    "Inform",
    `Pipeline completed (${trace.length} steps, max_depth=${maxDepth}): ${builder.entityCount} entities, ${builder.linkCount} links`
  );

  const graph = builder.buildGraph();
  const graphml = buildGraphmlXml(graph);
  const transform_xml = buildTransformResponseXml(
    graph.entities,
    builder.getUiMessages()
  );
  const mtgxSummary = await maybeMergeIntoOutputMtgx(
    outputMtgxPath,
    graph,
    context
  );

  return {
    graph,
    graphml,
    transform_xml,
    trace,
    ui_messages: builder.getUiMessages(),
    ...(mtgxSummary !== undefined ? { output_mtgx: mtgxSummary } : {}),
  };
}

// ── Exported MCP Tool Definitions ─────────────────────────────────────────────

export const OSINT_TOOLS: McpTool[] = [
  {
    name: "osint_domain_to_dns",
    description:
      "Resolve DNS records (A, AAAA, MX, NS, TXT, CNAME) for a domain via node:dns/promises, parse SPF/DMARC policies, and return normalized Maltego entities, links, GraphML, and MaltegoTransformResponseMessage XML.",
    inputSchema: {
      type: "object",
      properties: {
        domain: {
          type: "string",
          description: "Target domain name (e.g. example.com)",
        },
        record_types: {
          type: "array",
          items: { type: "string" },
          description: "Optional subset of record types: A, AAAA, MX, NS, TXT, CNAME",
        },
        nameserver: {
          type: "string",
          description:
            "Optional custom DNS resolver IP/port (e.g. 127.0.0.1:5353). Loopback resolvers are permitted even when allowExternalTransforms is false.",
        },
        output_mtgx: {
          type: "string",
          description:
            "Optional .mtgx archive path within workspaceDir to create or merge discovered entities/links into.",
        },
      },
      required: ["domain"],
      additionalProperties: false,
    },
    handler: runDomainToDns,
  },
  {
    name: "osint_ip_analyze",
    description:
      "Validate and classify an IPv4/IPv6 address (RFC1918, loopback, link-local, CGNAT, multicast, public), optionally perform reverse DNS PTR and RDAP/WHOIS enrichment, and emit Maltego graph/XML outputs.",
    inputSchema: {
      type: "object",
      properties: {
        ip: {
          type: "string",
          description: "IPv4 or IPv6 address to analyze",
        },
        reverse_dns: {
          type: "boolean",
          description: "Perform reverse DNS PTR lookup (default: false)",
        },
        include_whois: {
          type: "boolean",
          description:
            "Perform RDAP/WHOIS query for AS/Netblock/Organization/Location (requires allowExternalTransforms=true unless rdap_url is local)",
        },
        nameserver: {
          type: "string",
          description: "Optional custom DNS nameserver for reverse_dns",
        },
        rdap_url: {
          type: "string",
          description: "Optional custom RDAP endpoint URL (useful for local/mock RDAP)",
        },
        output_mtgx: {
          type: "string",
          description:
            "Optional .mtgx archive path within workspaceDir to create or merge discovered entities/links into.",
        },
      },
      required: ["ip"],
      additionalProperties: false,
    },
    handler: runIpAnalyze,
  },
  {
    name: "osint_website_and_tls",
    description:
      "Fetch an HTTP(S) page and inspect its TLS certificate via node:tls, extracting status, headers, title, tech hints, links, hosts, emails, and TLS SANs/Issuer/Subject into Maltego entities and GraphML/Transform XML. Non-local targets require allowExternalTransforms=true.",
    inputSchema: {
      type: "object",
      properties: {
        url: {
          type: "string",
          description: "Target http:// or https:// URL",
        },
        timeout_ms: {
          type: "integer",
          description: "Request/TLS timeout in milliseconds",
        },
        max_body_bytes: {
          type: "integer",
          description: "Maximum HTTP response body bytes to inspect (default: 1048576)",
        },
        follow_redirects: {
          type: "boolean",
          description: "Follow up to 3 HTTP redirects (default: true)",
        },
        reject_unauthorized: {
          type: "boolean",
          description: "Verify TLS certificate chain (default: true; set false for self-signed targets)",
        },
        output_mtgx: {
          type: "string",
          description:
            "Optional .mtgx archive path within workspaceDir to create or merge discovered entities/links into.",
        },
      },
      required: ["url"],
      additionalProperties: false,
    },
    handler: runWebsiteAndTls,
  },
  {
    name: "osint_extract_entities",
    description:
      "Extract deduplicated Maltego entities (EmailAddress, Domain, IPv4Address, URL, Hash, PhoneNumber) from input text or a safe local file path within workspaceDir, linking back to a root Document/Phrase.",
    inputSchema: {
      type: "object",
      properties: {
        text: {
          type: "string",
          description: "Raw text to extract OSINT entities from",
        },
        file_path: {
          type: "string",
          description: "Path to a local file inside workspaceDir",
        },
        source_label: {
          type: "string",
          description: "Optional label for the root Document/Phrase entity",
        },
        source_type: {
          type: "string",
          enum: ["document", "phrase"],
          description: "Root entity type: document (maltego.Document) or phrase (maltego.Phrase)",
        },
        max_entities: {
          type: "integer",
          description: "Maximum unique extracted entities (default: 200)",
        },
        output_mtgx: {
          type: "string",
          description:
            "Optional .mtgx archive path within workspaceDir to create or merge discovered entities/links into.",
        },
      },
      additionalProperties: false,
    },
    handler: runExtractEntities,
  },
  {
    name: "osint_run_pipeline",
    description:
      "Run a bounded, cycle-free multi-step OSINT transform pipeline chaining extraction, DNS, IP analysis, and HTTP/TLS inspection, returning { graph, graphml, transform_xml, trace }.",
    inputSchema: {
      type: "object",
      properties: {
        seed_type: {
          type: "string",
          description: "Seed type: domain, ip, ipv6, url, website, text, document, or maltego.*",
        },
        seed_value: {
          type: "string",
          description: "Seed value (domain, IP, URL, or raw text)",
        },
        steps: {
          type: "array",
          items: { type: "string" },
          description: "Ordered/allowed steps: extract, dns, ip_analyze, website_tls",
        },
        max_depth: {
          type: "integer",
          minimum: 1,
          maximum: 5,
          description: "Maximum BFS hop depth (1-5, default: 2)",
        },
        max_entities: {
          type: "integer",
          description: "Maximum total entities in output graph (1-500, default: 50)",
        },
        nameserver: {
          type: "string",
          description: "Optional custom DNS resolver for dns/reverse_dns steps",
        },
        rdap_url: {
          type: "string",
          description: "Optional custom RDAP endpoint for ip_analyze step",
        },
        reverse_dns: {
          type: "boolean",
          description: "Enable reverse DNS in ip_analyze step (default: false)",
        },
        include_whois: {
          type: "boolean",
          description: "Enable RDAP/WHOIS in ip_analyze step (default: false)",
        },
        reject_unauthorized: {
          type: "boolean",
          description: "Verify TLS certificate chain in website_tls step (default: true)",
        },
        output_mtgx: {
          type: "string",
          description:
            "Optional .mtgx archive path within workspaceDir to create or merge discovered entities/links into.",
        },
      },
      required: ["seed_type", "seed_value"],
      additionalProperties: false,
    },
    handler: runOsintPipeline,
  },
];
