/**
 * Maltego MCP – .mtgx / GraphML Archive Engine
 *
 * Implements Maltego v4.13.0 .mtgx ZIP/GraphML reading, writing, merging,
 * querying, and exporting, plus structured detection/rejection of .mtgl
 * (Pandora/Lucene) archives.
 */

import { randomUUID } from "node:crypto";
import { promises as fs } from "node:fs";
import path from "node:path";

import type {
  MaltegoDisplayInfoEntry,
  MaltegoEntity,
  MaltegoGraph,
  MaltegoGraphMetadata,
  MaltegoLink,
  MaltegoMatchingRule,
  MaltegoPosition,
  MaltegoProperty,
  MaltegoServerContext,
  McpTool,
  McpToolRawResponse,
} from "../types.js";
import {
  assertNonEmptyString,
  assertNonNegativeInt,
  assertPositiveInt,
  assertSafeId,
  assertSafePath,
} from "../utils/validation.js";
import {
  type XmlElement,
  buildXml,
  findChildElement,
  findChildElements,
  getElementText,
  parseXml,
  xmlElement,
} from "../utils/xml.js";
import { listZipEntries, readZip, writeZip } from "../utils/zip.js";

// ── Constants (Maltego v4.13.0) ───────────────────────────────────────────────

const VERSION_PROPERTIES_ENTRY = "version.properties";
const GRAPH_PROPERTIES_ENTRY = "Graphs/Graph1.properties";
const GRAPHML_ENTRY = "Graphs/Graph1.graphml";

const DEFAULT_MTZ_VERSION = "1.1";
const DEFAULT_GRAPH_VERSION = "1.1";
const DEFAULT_PANDORA_VERSION = "1.4.7";

const GRAPHML_NS = "http://graphml.graphdrawing.org/xmlns";
const XSI_NS = "http://www.w3.org/2001/XMLSchema-instance";
const Y_NS = "http://www.yworks.com/xml/graphml";
const YED_NS = "http://www.yworks.com/xml/yed/3";
const MTG_NS = "http://maltego.paterva.com/xml/mtgx";
const SCHEMA_LOCATION =
  "http://graphml.graphdrawing.org/xmlns http://www.yworks.com/xml/schema/graphml/1.1/ygraphml.xsd";

const GRID_COLUMNS = 5;
const GRID_STEP_X = 200;
const GRID_STEP_Y = 140;

const PRIMARY_PROPERTY_BY_TYPE: Record<string, string> = {
  "maltego.Domain": "fqdn",
  "maltego.DNSName": "fqdn",
  "maltego.Website": "fqdn",
  "maltego.MXRecord": "fqdn",
  "maltego.NSRecord": "fqdn",
  "maltego.IPv4Address": "ipv4-address",
  "maltego.Netblock": "ipv4-range",
  "maltego.AS": "as.number",
  "maltego.URL": "url",
  "maltego.Person": "person.fullname",
  "maltego.EmailAddress": "email",
  "maltego.PhoneNumber": "phonenumber",
  "maltego.Company": "title",
  "maltego.Organization": "title",
  "maltego.Location": "location.name",
  "maltego.Phrase": "text",
  "maltego.Alias": "alias",
  "maltego.Hash": "hash",
  "maltego.Port": "port.number",
  "maltego.Service": "service.name",
  "maltego.Document": "url",
  "maltego.File": "description",
  "maltego.Affiliation": "person.name",
};

const PRIMARY_PROPERTY_TYPE_BY_TYPE: Record<string, string> = {
  "maltego.Port": "int",
  "maltego.URL": "url",
  "maltego.Document": "url",
};

const DISPLAY_NAME_BY_PROP: Record<string, string> = {
  fqdn: "Domain Name",
  "ipv4-address": "IP Address",
  "ipv4-range": "IP Range",
  "as.number": "AS Number",
  url: "URL",
  "person.fullname": "Full Name",
  "person.name": "Name",
  email: "Email Address",
  phonenumber: "Phone Number",
  title: "Title",
  "location.name": "Name",
  text: "Text",
  alias: "Alias",
  hash: "Hash",
  "port.number": "Port number",
  "service.name": "Description",
  description: "Description",
};

// ── Error Types ───────────────────────────────────────────────────────────────

export class MtgxFormatError extends Error {
  readonly code: string;
  readonly detectedFormat: string;
  readonly entries: string[];
  readonly suggestion: string;

  constructor(
    message: string,
    options: {
      code?: string;
      detectedFormat?: string;
      entries?: string[];
      suggestion?: string;
    } = {}
  ) {
    super(message);
    this.name = "MtgxFormatError";
    this.code = options.code ?? "MTGX_FORMAT_ERROR";
    this.detectedFormat = options.detectedFormat ?? "unknown";
    this.entries = options.entries ?? [];
    this.suggestion =
      options.suggestion ??
      "Save or export the graph as a GraphML .mtgx archive (maltego.graph.version=1.1).";
  }

  toStructuredError(): Record<string, unknown> {
    return {
      error: this.code,
      detected_format: this.detectedFormat,
      message: this.message,
      entries: this.entries,
      suggestion: this.suggestion,
    };
  }
}

export interface MtgxReadResult {
  graph: MaltegoGraph;
  versionProperties: Record<string, string>;
  graphProperties: Record<string, string>;
  entries: string[];
  extraEntries: Array<{ name: string; data: Buffer }>;
}

export interface ReadMtgxOptions {
  maxGraphBytes?: number;
}

export interface WriteMtgxOptions {
  author?: string;
  subtitle?: string;
  versionProperties?: Record<string, string>;
  graphProperties?: Record<string, string>;
  extraEntries?: ReadonlyArray<{ name: string; data: Buffer | string }>;
}

export interface MergeMtgxOptions {
  deduplicateEntities?: boolean;
  maxGraphBytes?: number;
  author?: string;
}

export interface MergeMtgxResult {
  filePath: string;
  addedEntities: MaltegoEntity[];
  skippedEntities: number;
  addedLinks: MaltegoLink[];
  graph: MaltegoGraph;
}

// ── Properties File Helpers ───────────────────────────────────────────────────

function parseProperties(raw: string): Record<string, string> {
  const result: Record<string, string> = {};
  const lines = raw.split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("!")) {
      continue;
    }
    const eqIdx = trimmed.indexOf("=");
    if (eqIdx <= 0) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    const val = trimmed.slice(eqIdx + 1).trim();
    if (key) {
      result[key] = val;
    }
  }
  return result;
}

function serializeProperties(props: Record<string, string>): string {
  const lines = Object.keys(props)
    .sort()
    .map((key) => `${key}=${props[key] ?? ""}`);
  return `${lines.join("\n")}\n`;
}

// ── MTG Namespace & XML Traversal Helpers ─────────────────────────────────────

function stripXmlNsPrefix(tagName: string): string {
  const colonIdx = tagName.indexOf(":");
  return colonIdx === -1 ? tagName : tagName.slice(colonIdx + 1);
}

function findChildByLocalName(
  parent: XmlElement,
  localName: string
): XmlElement | undefined {
  for (const child of parent.children) {
    if (
      child.kind === "element" &&
      stripXmlNsPrefix(child.name) === localName
    ) {
      return child;
    }
  }
  return undefined;
}

function findChildrenByLocalName(
  parent: XmlElement,
  localName: string
): XmlElement[] {
  const out: XmlElement[] = [];
  for (const child of parent.children) {
    if (
      child.kind === "element" &&
      stripXmlNsPrefix(child.name) === localName
    ) {
      out.push(child);
    }
  }
  return out;
}

function getPrimaryPropertyName(entityType: string): string {
  return PRIMARY_PROPERTY_BY_TYPE[entityType] ?? "value";
}

function getPrimaryPropertyType(entityType: string): string {
  return PRIMARY_PROPERTY_TYPE_BY_TYPE[entityType] ?? "string";
}

function getPropertyDisplayName(propName: string, fallback?: string): string {
  return fallback ?? DISPLAY_NAME_BY_PROP[propName] ?? propName;
}

// ── GraphML <-> MaltegoGraph Serialization ────────────────────────────────────

function parseXmlProperties(
  containerEl: XmlElement | undefined
): { valueAttr?: string; properties: MaltegoProperty[] } {
  if (!containerEl) {
    return { properties: [] };
  }
  const valueAttr = containerEl.attributes["value"];
  const propEls = findChildrenByLocalName(containerEl, "Property");
  const properties: MaltegoProperty[] = [];

  for (const propEl of propEls) {
    const name = propEl.attributes["name"];
    if (!name) continue;
    const type = propEl.attributes["type"] ?? "string";
    const displayName = propEl.attributes["displayName"];
    const matchingRuleRaw = propEl.attributes["matchingRule"];
    const matchingRule: MaltegoMatchingRule | undefined =
      matchingRuleRaw === "strict" || matchingRuleRaw === "loose"
        ? matchingRuleRaw
        : undefined;
    const valEl = findChildByLocalName(propEl, "Value");
    const value = valEl ? getElementText(valEl) : getElementText(propEl);

    const prop: MaltegoProperty = {
      name,
      type,
      value,
      ...(displayName !== undefined ? { displayName } : {}),
      ...(matchingRule !== undefined ? { matchingRule } : {}),
    };
    properties.push(prop);
  }

  return {
    ...(valueAttr !== undefined ? { valueAttr } : {}),
    properties,
  };
}

/** Parse a Maltego GraphML XML string into a normalized MaltegoGraph. */
export function graphmlToGraph(
  xml: string,
  metadataOverrides: MaltegoGraphMetadata = {}
): MaltegoGraph {
  const doc = parseXml(xml);
  const root = doc.root;
  if (stripXmlNsPrefix(root.name) !== "graphml") {
    throw new MtgxFormatError(
      `Invalid GraphML root element <${root.name}>; expected <graphml>.`,
      { code: "INVALID_GRAPHML" }
    );
  }

  const versionInfoEl = findChildByLocalName(root, "VersionInfo");
  const graphEl = findChildByLocalName(root, "graph");
  if (!graphEl) {
    throw new MtgxFormatError("GraphML document is missing <graph> element.", {
      code: "INVALID_GRAPHML",
    });
  }

  const metadata: MaltegoGraphMetadata = {
    ...(graphEl.attributes["id"] !== undefined
      ? { id: graphEl.attributes["id"] }
      : {}),
    ...(versionInfoEl?.attributes["subtitle"] !== undefined &&
    versionInfoEl.attributes["subtitle"] !== ""
      ? { name: versionInfoEl.attributes["subtitle"] }
      : {}),
    ...metadataOverrides,
  };

  const nodeEls = findChildrenByLocalName(graphEl, "node");
  const edgeEls = findChildrenByLocalName(graphEl, "edge");

  // Track which GraphML key ids correspond to entity/nodegraphics/link/edgegraphics
  let entityDataKey = "d0";
  let nodeGraphicsKey = "d1";
  let linkDataKey = "d2";
  for (const keyEl of findChildrenByLocalName(root, "key")) {
    const keyId = keyEl.attributes["id"];
    if (!keyId) continue;
    const attrName = keyEl.attributes["attr.name"];
    const yType = keyEl.attributes["yfiles.type"];
    const keyFor = keyEl.attributes["for"];
    if (attrName === "MaltegoEntity" || (keyFor === "node" && keyId === "d0")) {
      entityDataKey = keyId;
    } else if (yType === "nodegraphics" || (keyFor === "node" && keyId === "d1")) {
      nodeGraphicsKey = keyId;
    } else if (attrName === "MaltegoLink" || (keyFor === "edge" && keyId === "d2")) {
      linkDataKey = keyId;
    }
  }

  const nodeIdToEntityId = new Map<string, string>();
  const entities: MaltegoEntity[] = [];

  for (const nodeEl of nodeEls) {
    const nodeId = nodeEl.attributes["id"];
    const dataEls = findChildElements(nodeEl, "data");
    const entityDataEl =
      dataEls.find((d) => d.attributes["key"] === entityDataKey) ??
      dataEls.find((d) => findChildByLocalName(d, "MaltegoEntity") !== undefined);
    const graphicsDataEl =
      dataEls.find((d) => d.attributes["key"] === nodeGraphicsKey) ??
      dataEls.find((d) => findChildByLocalName(d, "EntityRenderer") !== undefined);

    const mtgEntityEl = entityDataEl
      ? findChildByLocalName(entityDataEl, "MaltegoEntity")
      : undefined;
    if (!mtgEntityEl) {
      continue;
    }

    const entityId = mtgEntityEl.attributes["id"] ?? nodeId;
    const entityType = mtgEntityEl.attributes["type"] ?? "maltego.Unknown";
    if (nodeId && entityId) {
      nodeIdToEntityId.set(nodeId, entityId);
    }

    const propsEl = findChildByLocalName(mtgEntityEl, "Properties");
    const { valueAttr, properties } = parseXmlProperties(propsEl);

    const primaryPropName = valueAttr ?? getPrimaryPropertyName(entityType);
    const primaryProp =
      properties.find((p) => p.name === primaryPropName) ?? properties[0];
    const entityValue = primaryProp?.value ?? "";

    const weightEl = findChildByLocalName(mtgEntityEl, "Weight");
    let weight: number | undefined;
    if (weightEl) {
      const parsedWeight = Number(getElementText(weightEl).trim());
      if (Number.isFinite(parsedWeight)) {
        weight = parsedWeight;
      }
    }

    const notesEl = findChildByLocalName(mtgEntityEl, "Notes");
    const notesText = notesEl ? getElementText(notesEl) : "";
    const notes = notesText.length > 0 ? notesText : undefined;

    const bookmarksEl = findChildByLocalName(mtgEntityEl, "Bookmarks");
    let bookmark: number | undefined;
    if (bookmarksEl) {
      const rawBm = getElementText(bookmarksEl).trim();
      if (rawBm.length > 0) {
        const parsedBm = Number.parseInt(rawBm, 10);
        if (Number.isInteger(parsedBm) && parsedBm >= 0) {
          bookmark = parsedBm;
        }
      }
    }

    const displayInfoEl = findChildByLocalName(
      mtgEntityEl,
      "DisplayInformation"
    );
    const displayInformation: MaltegoDisplayInfoEntry[] = [];
    if (displayInfoEl) {
      for (const itemEl of findChildrenByLocalName(
        displayInfoEl,
        "DisplayElement"
      )) {
        const name = itemEl.attributes["name"];
        if (name) {
          displayInformation.push({
            name,
            content: getElementText(itemEl),
          });
        }
      }
    }

    let position: MaltegoPosition | undefined;
    const rendererEl = graphicsDataEl
      ? findChildByLocalName(graphicsDataEl, "EntityRenderer")
      : undefined;
    const posEl = rendererEl
      ? findChildByLocalName(rendererEl, "Position")
      : undefined;
    if (posEl) {
      const x = Number(posEl.attributes["x"]);
      const y = Number(posEl.attributes["y"]);
      if (Number.isFinite(x) && Number.isFinite(y)) {
        position = { x, y };
      }
    }

    const entity: MaltegoEntity = {
      ...(entityId !== undefined ? { id: entityId } : {}),
      type: entityType,
      value: entityValue,
      ...(weight !== undefined ? { weight } : {}),
      ...(bookmark !== undefined ? { bookmark } : {}),
      ...(notes !== undefined ? { notes } : {}),
      ...(position !== undefined ? { position } : {}),
      properties,
      ...(displayInformation.length > 0 ? { displayInformation } : {}),
    };
    entities.push(entity);
  }

  const links: MaltegoLink[] = [];
  for (const edgeEl of edgeEls) {
    const rawSource = edgeEl.attributes["source"];
    const rawTarget = edgeEl.attributes["target"];
    if (!rawSource || !rawTarget) continue;

    const sourceId = nodeIdToEntityId.get(rawSource) ?? rawSource;
    const targetId = nodeIdToEntityId.get(rawTarget) ?? rawTarget;

    const dataEls = findChildElements(edgeEl, "data");
    const linkDataEl =
      dataEls.find((d) => d.attributes["key"] === linkDataKey) ??
      dataEls.find((d) => findChildByLocalName(d, "MaltegoLink") !== undefined);
    const mtgLinkEl = linkDataEl
      ? findChildByLocalName(linkDataEl, "MaltegoLink")
      : undefined;

    const linkId = mtgLinkEl?.attributes["id"] ?? edgeEl.attributes["id"];
    const reversedAttr = mtgLinkEl?.attributes["reversed"];
    const reversed =
      reversedAttr === "true" ? true : reversedAttr === "false" ? false : undefined;

    const linkPropsEl = mtgLinkEl
      ? findChildByLocalName(mtgLinkEl, "Properties")
      : undefined;
    const { properties } = parseXmlProperties(linkPropsEl);

    let label: string | undefined;
    let style: number | undefined;
    let thickness: number | undefined;
    let color: string | undefined;
    const extraProps: MaltegoProperty[] = [];

    for (const prop of properties) {
      if (
        prop.name === "maltego.link.manual.description" ||
        prop.name === "maltego.link.label" ||
        prop.name === "label"
      ) {
        if (prop.value.length > 0) {
          label = prop.value;
        }
      } else if (prop.name === "maltego.link.style") {
        const parsedStyle = Number.parseInt(prop.value, 10);
        if (Number.isInteger(parsedStyle)) style = parsedStyle;
      } else if (prop.name === "maltego.link.thickness") {
        const parsedThick = Number(prop.value);
        if (Number.isFinite(parsedThick)) thickness = parsedThick;
      } else if (prop.name === "maltego.link.color") {
        if (prop.value.length > 0) color = prop.value;
      } else {
        extraProps.push(prop);
      }
    }

    const link: MaltegoLink = {
      ...(linkId !== undefined ? { id: linkId } : {}),
      sourceId,
      targetId,
      ...(label !== undefined ? { label } : {}),
      ...(style !== undefined ? { style } : {}),
      ...(color !== undefined ? { color } : {}),
      ...(thickness !== undefined ? { thickness } : {}),
      ...(reversed !== undefined ? { reversed } : {}),
      ...(extraProps.length > 0 ? { properties: extraProps } : {}),
    };
    links.push(link);
  }

  return { metadata, entities, links };
}

function buildPropertyElement(prop: MaltegoProperty): XmlElement {
  return xmlElement(
    "mtg:Property",
    {
      name: prop.name,
      type: prop.type || "string",
      displayName: getPropertyDisplayName(prop.name, prop.displayName),
      hidden: "false",
      nullable: "true",
      readonly: "false",
      ...(prop.matchingRule ? { matchingRule: prop.matchingRule } : {}),
    },
    [xmlElement("mtg:Value", {}, [prop.value])]
  );
}

/** Serialize a MaltegoGraph to a Maltego v4.13.0 compatible GraphML XML string. */
export function graphToGraphml(
  graph: MaltegoGraph,
  options: { pretty?: boolean; subtitle?: string } = {}
): string {
  const pretty = options.pretty ?? true;
  const subtitle = options.subtitle ?? graph.metadata.name ?? "";
  const graphId = graph.metadata.id ?? "G";

  const entityIdToNodeId = new Map<string, string>();
  const nodeElements: XmlElement[] = [];

  for (let i = 0; i < graph.entities.length; i++) {
    const entity = graph.entities[i]!;
    const entityId = entity.id ?? `ent${i + 1}`;
    const nodeId = `n${i}`;
    entityIdToNodeId.set(entityId, nodeId);

    const primaryPropName = getPrimaryPropertyName(entity.type);
    const primaryPropType = getPrimaryPropertyType(entity.type);
    const hasPrimaryProp = entity.properties.some(
      (p) => p.name === primaryPropName
    );
    const serializedProps: MaltegoProperty[] = hasPrimaryProp
      ? entity.properties.map((p) =>
          p.name === primaryPropName ? { ...p, value: entity.value } : p
        )
      : [
          {
            name: primaryPropName,
            type: primaryPropType,
            value: entity.value,
            displayName: getPropertyDisplayName(primaryPropName),
          },
          ...entity.properties,
        ];

    const entityChildren: XmlElement[] = [];
    if (entity.weight !== undefined) {
      entityChildren.push(xmlElement("mtg:Weight", {}, [String(entity.weight)]));
    }
    if (entity.displayInformation && entity.displayInformation.length > 0) {
      entityChildren.push(
        xmlElement(
          "mtg:DisplayInformation",
          {},
          entity.displayInformation.map((entry) =>
            xmlElement("mtg:DisplayElement", { name: entry.name }, [
              entry.content,
            ])
          )
        )
      );
    }

    entityChildren.push(
      xmlElement(
        "mtg:Properties",
        { value: primaryPropName },
        serializedProps.map(buildPropertyElement)
      )
    );
    entityChildren.push(
      xmlElement(
        "mtg:Notes",
        { show: "false" },
        entity.notes !== undefined && entity.notes.length > 0
          ? [entity.notes]
          : []
      )
    );
    entityChildren.push(
      xmlElement(
        "mtg:Bookmarks",
        {},
        entity.bookmark !== undefined ? [String(entity.bookmark)] : []
      )
    );
    entityChildren.push(xmlElement("mtg:Overlays", {}, []));

    const pos = entity.position ?? {
      x: (i % GRID_COLUMNS) * GRID_STEP_X,
      y: Math.floor(i / GRID_COLUMNS) * GRID_STEP_Y,
    };

    nodeElements.push(
      xmlElement("node", { id: nodeId }, [
        xmlElement("data", { key: "d0" }, [
          xmlElement(
            "mtg:MaltegoEntity",
            { id: entityId, type: entity.type },
            entityChildren
          ),
        ]),
        xmlElement("data", { key: "d1" }, [
          xmlElement("mtg:EntityRenderer", {}, [
            xmlElement("mtg:Position", {
              x: Number(pos.x).toFixed(1),
              y: Number(pos.y).toFixed(1),
            }),
          ]),
        ]),
      ])
    );
  }

  const edgeElements: XmlElement[] = [];
  for (let i = 0; i < graph.links.length; i++) {
    const link = graph.links[i]!;
    const sourceNode = entityIdToNodeId.get(link.sourceId);
    const targetNode = entityIdToNodeId.get(link.targetId);
    if (!sourceNode || !targetNode) {
      throw new Error(
        `Cannot serialize link "${link.id ?? `e${i}`}": missing endpoint (${link.sourceId} -> ${link.targetId})`
      );
    }

    const linkId = link.id ?? `lnk${i + 1}`;
    const linkProps: MaltegoProperty[] = [];
    if (link.label !== undefined) {
      linkProps.push({
        name: "maltego.link.manual.description",
        type: "string",
        value: link.label,
        displayName: "Description",
      });
    }
    if (link.style !== undefined) {
      linkProps.push({
        name: "maltego.link.style",
        type: "int",
        value: String(link.style),
        displayName: "Style",
      });
    }
    if (link.thickness !== undefined) {
      linkProps.push({
        name: "maltego.link.thickness",
        type: "int",
        value: String(link.thickness),
        displayName: "Thickness",
      });
    }
    if (link.color !== undefined) {
      linkProps.push({
        name: "maltego.link.color",
        type: "string",
        value: link.color,
        displayName: "Color",
      });
    }
    if (link.properties) {
      for (const prop of link.properties) {
        linkProps.push(prop);
      }
    }

    const linkAttrs: Record<string, string> = {
      id: linkId,
      type: "maltego.link.manual-link",
    };
    if (link.reversed !== undefined) {
      linkAttrs["reversed"] = link.reversed ? "true" : "false";
    }

    edgeElements.push(
      xmlElement(
        "edge",
        { id: `e${i}`, source: sourceNode, target: targetNode },
        [
          xmlElement("data", { key: "d2" }, [
            xmlElement("mtg:MaltegoLink", linkAttrs, [
              xmlElement(
                "mtg:Properties",
                {},
                linkProps.map(buildPropertyElement)
              ),
            ]),
          ]),
          xmlElement("data", { key: "d3" }, [
            xmlElement("mtg:LinkRenderer", {}, []),
          ]),
        ]
      )
    );
  }

  const root = xmlElement(
    "graphml",
    {
      xmlns: GRAPHML_NS,
      "xmlns:xsi": XSI_NS,
      "xmlns:y": Y_NS,
      "xmlns:yed": YED_NS,
      "xmlns:mtg": MTG_NS,
      "xsi:schemaLocation": SCHEMA_LOCATION,
    },
    [
      xmlElement("mtg:VersionInfo", {
        createdBy: "Maltego",
        subtitle,
        version: DEFAULT_GRAPH_VERSION,
      }),
      xmlElement("key", {
        "attr.name": "MaltegoEntity",
        for: "node",
        id: "d0",
      }),
      xmlElement("key", {
        for: "node",
        id: "d1",
        "yfiles.type": "nodegraphics",
      }),
      xmlElement("key", {
        "attr.name": "MaltegoLink",
        for: "edge",
        id: "d2",
      }),
      xmlElement("key", {
        for: "edge",
        id: "d3",
        "yfiles.type": "edgegraphics",
      }),
      xmlElement("graph", { edgedefault: "directed", id: graphId }, [
        ...nodeElements,
        ...edgeElements,
      ]),
    ]
  );

  return buildXml(
    {
      declaration: { version: "1.0", encoding: "UTF-8" },
      root,
    },
    {
      includeDeclaration: true,
      ...(pretty ? { indent: 2 } : {}),
    }
  );
}

// ── .mtgx / .mtgl Archive Reader & Atomic Writer ──────────────────────────────

function detectMtglFormat(
  filePath: string,
  entryNames: string[],
  versionProps: Record<string, string>
): MtgxFormatError | undefined {
  const hasGraphml = entryNames.some(
    (name) =>
      name === GRAPHML_ENTRY ||
      (name.startsWith("Graphs/") && name.endsWith(".graphml"))
  );
  const hasPandoraEntries = entryNames.some(
    (name) =>
      name.includes("/DataEntities") ||
      name.includes("/DataLinks") ||
      name.includes("/LayoutEntities") ||
      name.includes("/LayoutLinks") ||
      name === "Collection/collection-nodes.data" ||
      name.startsWith("Collection/")
  );
  const graphVersion = versionProps["maltego.graph.version"];
  const isMtglExtension = path.extname(filePath).toLowerCase() === ".mtgl";

  if (
    hasPandoraEntries ||
    (!hasGraphml && (isMtglExtension || (graphVersion !== undefined && graphVersion !== "1.1")))
  ) {
    return new MtgxFormatError(
      `Unsupported Maltego .mtgl (Pandora/Lucene) archive "${path.basename(filePath)}": ` +
        `this file uses Maltego's binary Lucene store (maltego.graph.version=${graphVersion ?? "1.3"}) ` +
        `instead of the GraphML XML .mtgx format (Graphs/Graph1.graphml, maltego.graph.version=1.1).`,
      {
        code: "UNSUPPORTED_MTGL_FORMAT",
        detectedFormat: "mtgl-pandora-lucene",
        entries: entryNames.slice(0, 50),
        suggestion:
          "Open the graph in Maltego Desktop and save/export it as GraphML (.mtgx) before inspecting or editing.",
      }
    );
  }

  return undefined;
}

async function atomicWriteFile(filePath: string, content: Buffer | string): Promise<void> {
  const dir = path.dirname(filePath);
  await fs.mkdir(dir, { recursive: true });
  const tmpPath = path.join(
    dir,
    `.${path.basename(filePath)}.tmp-${process.pid}-${randomUUID()}`
  );
  try {
    await fs.writeFile(tmpPath, content);
    await fs.rename(tmpPath, filePath);
  } catch (err) {
    await fs.unlink(tmpPath).catch(() => undefined);
    throw err;
  }
}

/** Read and parse a Maltego .mtgx archive file, rejecting .mtgl with MtgxFormatError. */
export async function readMtgxFile(
  filePath: string,
  options: ReadMtgxOptions = {}
): Promise<MtgxReadResult> {
  const maxGraphBytes = options.maxGraphBytes ?? 32 * 1024 * 1024;
  const stat = await fs.stat(filePath);
  if (stat.size > maxGraphBytes) {
    throw new MtgxFormatError(
      `Archive "${path.basename(filePath)}" (${stat.size} bytes) exceeds maxGraphBytes (${maxGraphBytes} bytes).`,
      { code: "GRAPH_TOO_LARGE" }
    );
  }

  const rawBuf = await fs.readFile(filePath);
  const infos = listZipEntries(rawBuf, { maxTotalBytes: maxGraphBytes * 2 });
  const entryNames = infos.map((e) => e.name);

  const archive = readZip(rawBuf, { maxTotalBytes: maxGraphBytes * 2 });

  const versionBuf = archive.entries.get(VERSION_PROPERTIES_ENTRY);
  const versionProperties = versionBuf
    ? parseProperties(versionBuf.toString("utf8"))
    : {};

  const mtglErr = detectMtglFormat(filePath, entryNames, versionProperties);
  if (mtglErr) {
    throw mtglErr;
  }

  const graphmlEntryName = archive.entries.has(GRAPHML_ENTRY)
    ? GRAPHML_ENTRY
    : entryNames.find(
        (n) => n.startsWith("Graphs/") && n.endsWith(".graphml")
      );

  if (!graphmlEntryName) {
    throw new MtgxFormatError(
      `Archive "${path.basename(filePath)}" is missing ${GRAPHML_ENTRY} and cannot be parsed as a GraphML .mtgx file.`,
      {
        code: "MISSING_GRAPHML_ENTRY",
        detectedFormat: "unknown-zip",
        entries: entryNames.slice(0, 50),
      }
    );
  }

  const graphmlBuf = archive.entries.get(graphmlEntryName);
  if (!graphmlBuf) {
    throw new MtgxFormatError(
      `Unable to read entry "${graphmlEntryName}" from "${path.basename(filePath)}".`,
      { code: "MISSING_GRAPHML_ENTRY", entries: entryNames.slice(0, 50) }
    );
  }

  const propsEntryName = graphmlEntryName.replace(/\.graphml$/i, ".properties");
  const graphPropsBuf =
    archive.entries.get(propsEntryName) ??
    archive.entries.get(GRAPH_PROPERTIES_ENTRY);
  const graphProperties = graphPropsBuf
    ? parseProperties(graphPropsBuf.toString("utf8"))
    : {};

  const metadataOverrides: MaltegoGraphMetadata = {
    ...(graphProperties["name"] ? { name: graphProperties["name"] } : {}),
    ...(graphProperties["view"] ? { view: graphProperties["view"] } : {}),
    ...(graphProperties["layout"] ? { layout: graphProperties["layout"] } : {}),
    ...(graphProperties["created"] ? { createdAt: graphProperties["created"] } : {}),
    ...(graphProperties["modified"] ? { modifiedAt: graphProperties["modified"] } : {}),
  };

  const graph = graphmlToGraph(graphmlBuf.toString("utf8"), metadataOverrides);

  const reservedEntries = new Set<string>([
    VERSION_PROPERTIES_ENTRY,
    GRAPH_PROPERTIES_ENTRY,
    propsEntryName,
    graphmlEntryName,
  ]);
  const extraEntries: Array<{ name: string; data: Buffer }> = [];
  for (const [entryName, entryData] of archive.entries.entries()) {
    if (!reservedEntries.has(entryName)) {
      extraEntries.push({ name: entryName, data: entryData });
    }
  }

  return {
    graph,
    versionProperties,
    graphProperties,
    entries: entryNames,
    extraEntries,
  };
}

function buildWriteOptionsFromRead(
  readRes: MtgxReadResult,
  authorOverride?: string
): WriteMtgxOptions {
  return {
    ...(authorOverride !== undefined
      ? { author: authorOverride }
      : readRes.graphProperties["author"] !== undefined
        ? { author: readRes.graphProperties["author"] }
        : {}),
    versionProperties: readRes.versionProperties,
    graphProperties: readRes.graphProperties,
    extraEntries: readRes.extraEntries,
  };
}

/** Write a MaltegoGraph into a Maltego v4.13.0 .mtgx ZIP archive atomically. */
export async function writeMtgxFile(
  filePath: string,
  graph: MaltegoGraph,
  options: WriteMtgxOptions = {}
): Promise<void> {
  const now = new Date().toISOString();
  const created =
    graph.metadata.createdAt ?? options.graphProperties?.["created"] ?? now;
  const modified = now;

  const versionProperties: Record<string, string> = {
    ...options.versionProperties,
    "maltego.mtz.version":
      options.versionProperties?.["maltego.mtz.version"] ?? DEFAULT_MTZ_VERSION,
    "maltego.graph.version":
      options.versionProperties?.["maltego.graph.version"] ??
      DEFAULT_GRAPH_VERSION,
    "maltego.pandora.version":
      options.versionProperties?.["maltego.pandora.version"] ??
      DEFAULT_PANDORA_VERSION,
  };

  const graphProperties: Record<string, string> = {
    ...options.graphProperties,
    created,
    modified,
    author:
      options.author ?? options.graphProperties?.["author"] ?? "maltego-mcp",
    ...(graph.metadata.name ? { name: graph.metadata.name } : {}),
    ...(graph.metadata.view ? { view: graph.metadata.view } : {}),
    ...(graph.metadata.layout ? { layout: graph.metadata.layout } : {}),
  };

  const graphmlXml = graphToGraphml(graph, {
    pretty: true,
    ...(options.subtitle !== undefined ? { subtitle: options.subtitle } : {}),
  });

  const zipEntries: Array<{ name: string; data: Buffer | string }> = [
    {
      name: VERSION_PROPERTIES_ENTRY,
      data: serializeProperties(versionProperties),
    },
    {
      name: GRAPH_PROPERTIES_ENTRY,
      data: serializeProperties(graphProperties),
    },
    {
      name: GRAPHML_ENTRY,
      data: graphmlXml,
    },
  ];

  if (options.extraEntries) {
    for (const extra of options.extraEntries) {
      if (
        extra.name !== VERSION_PROPERTIES_ENTRY &&
        extra.name !== GRAPH_PROPERTIES_ENTRY &&
        extra.name !== GRAPHML_ENTRY
      ) {
        zipEntries.push({ name: extra.name, data: extra.data });
      }
    }
  }

  const zipBuffer = writeZip(zipEntries);
  await atomicWriteFile(filePath, zipBuffer);
}

// ── Entity / Link Normalization & Grid Layout ─────────────────────────────────

function allocateNextId(prefix: string, existingIds: Set<string>): string {
  let counter = 1;
  while (existingIds.has(`${prefix}${counter.toString(36)}`)) {
    counter += 1;
  }
  const id = `${prefix}${counter.toString(36)}`;
  existingIds.add(id);
  return id;
}

function normalizePropertiesInput(raw: unknown): MaltegoProperty[] {
  if (raw === undefined) return [];
  if (Array.isArray(raw)) {
    return raw.map((item, idx) => {
      if (item === null || typeof item !== "object") {
        throw new Error(`Invalid property at index ${idx}: expected object`);
      }
      const obj = item as Record<string, unknown>;
      const name = assertNonEmptyString(obj["name"], `properties[${idx}].name`, 256);
      const type =
        obj["type"] !== undefined
          ? assertNonEmptyString(obj["type"], `properties[${idx}].type`, 64)
          : "string";
      const valRaw = obj["value"];
      const value =
        typeof valRaw === "string"
          ? valRaw
          : typeof valRaw === "number" || typeof valRaw === "boolean"
            ? String(valRaw)
            : (() => {
                throw new Error(
                  `Invalid properties[${idx}].value: expected string, number, or boolean`
                );
              })();
      const displayName =
        obj["displayName"] !== undefined
          ? assertNonEmptyString(
              obj["displayName"],
              `properties[${idx}].displayName`,
              256
            )
          : undefined;
      const matchingRuleRaw = obj["matchingRule"];
      let matchingRule: MaltegoMatchingRule | undefined;
      if (matchingRuleRaw !== undefined) {
        if (matchingRuleRaw !== "strict" && matchingRuleRaw !== "loose") {
          throw new Error(
            `Invalid properties[${idx}].matchingRule: must be "strict" or "loose"`
          );
        }
        matchingRule = matchingRuleRaw;
      }
      return {
        name,
        type,
        value,
        ...(displayName !== undefined ? { displayName } : {}),
        ...(matchingRule !== undefined ? { matchingRule } : {}),
      };
    });
  }

  if (typeof raw === "object" && raw !== null) {
    const out: MaltegoProperty[] = [];
    for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
      const name = assertNonEmptyString(k, "property key", 256);
      if (
        typeof v !== "string" &&
        typeof v !== "number" &&
        typeof v !== "boolean"
      ) {
        throw new Error(
          `Invalid property "${name}" value: expected string, number, or boolean`
        );
      }
      out.push({
        name,
        type:
          typeof v === "boolean"
            ? "boolean"
            : typeof v === "number"
              ? Number.isInteger(v)
                ? "int"
                : "float"
              : "string",
        value: String(v),
      });
    }
    return out;
  }

  throw new Error("Invalid properties: expected array or key/value object");
}

function normalizePositionInput(
  raw: unknown,
  fieldName = "position"
): MaltegoPosition | undefined {
  if (raw === undefined) return undefined;
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error(`Invalid ${fieldName}: expected { x, y } object`);
  }
  const obj = raw as Record<string, unknown>;
  const x = obj["x"];
  const y = obj["y"];
  if (
    typeof x !== "number" ||
    !Number.isFinite(x) ||
    typeof y !== "number" ||
    !Number.isFinite(y)
  ) {
    throw new Error(`Invalid ${fieldName}: x and y must be finite numbers`);
  }
  return { x, y };
}

function normalizeEntityInput(
  raw: unknown,
  index: number,
  existingIds: Set<string>,
  gridOffset: number
): MaltegoEntity {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error(`Invalid entities[${index}]: expected entity object`);
  }
  const obj = raw as Record<string, unknown>;
  const type = assertNonEmptyString(obj["type"], `entities[${index}].type`, 256);
  const value = assertNonEmptyString(
    obj["value"],
    `entities[${index}].value`,
    4096
  );

  let id: string;
  if (obj["id"] !== undefined) {
    id = assertSafeId(obj["id"], `entities[${index}].id`);
    if (existingIds.has(id)) {
      throw new Error(`Duplicate entity ID "${id}"`);
    }
    existingIds.add(id);
  } else {
    id = allocateNextId("ent", existingIds);
  }

  let weight: number | undefined;
  if (obj["weight"] !== undefined) {
    if (typeof obj["weight"] !== "number" || !Number.isFinite(obj["weight"])) {
      throw new Error(`Invalid entities[${index}].weight: expected finite number`);
    }
    weight = obj["weight"];
  }

  let bookmark: number | undefined;
  if (obj["bookmark"] !== undefined) {
    bookmark = assertNonNegativeInt(
      obj["bookmark"],
      `entities[${index}].bookmark`
    );
  }

  let notes: string | undefined;
  if (obj["notes"] !== undefined) {
    if (typeof obj["notes"] !== "string") {
      throw new Error(`Invalid entities[${index}].notes: expected string`);
    }
    notes = obj["notes"];
  }

  const explicitPos = normalizePositionInput(
    obj["position"],
    `entities[${index}].position`
  );
  const gridSlot = gridOffset + index;
  const position = explicitPos ?? {
    x: (gridSlot % GRID_COLUMNS) * GRID_STEP_X,
    y: Math.floor(gridSlot / GRID_COLUMNS) * GRID_STEP_Y,
  };

  const properties = normalizePropertiesInput(obj["properties"]);

  return {
    id,
    type,
    value,
    ...(weight !== undefined ? { weight } : {}),
    ...(bookmark !== undefined ? { bookmark } : {}),
    ...(notes !== undefined ? { notes } : {}),
    position,
    properties,
  };
}

function normalizeLinkInput(
  raw: unknown,
  index: number,
  existingLinkIds: Set<string>,
  validEntityIds: Set<string>
): MaltegoLink {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error(`Invalid links[${index}]: expected link object`);
  }
  const obj = raw as Record<string, unknown>;
  const sourceId = assertSafeId(obj["sourceId"], `links[${index}].sourceId`);
  const targetId = assertSafeId(obj["targetId"], `links[${index}].targetId`);

  if (!validEntityIds.has(sourceId)) {
    throw new Error(
      `Invalid links[${index}]: sourceId "${sourceId}" does not exist in graph`
    );
  }
  if (!validEntityIds.has(targetId)) {
    throw new Error(
      `Invalid links[${index}]: targetId "${targetId}" does not exist in graph`
    );
  }

  let id: string;
  if (obj["id"] !== undefined) {
    id = assertSafeId(obj["id"], `links[${index}].id`);
    if (existingLinkIds.has(id)) {
      throw new Error(`Duplicate link ID "${id}"`);
    }
    existingLinkIds.add(id);
  } else {
    id = allocateNextId("lnk", existingLinkIds);
  }

  const label =
    obj["label"] !== undefined
      ? assertNonEmptyString(obj["label"], `links[${index}].label`, 1024)
      : undefined;
  const color =
    obj["color"] !== undefined
      ? assertNonEmptyString(obj["color"], `links[${index}].color`, 64)
      : undefined;

  let style: number | undefined;
  if (obj["style"] !== undefined) {
    style = assertNonNegativeInt(obj["style"], `links[${index}].style`);
  }

  let thickness: number | undefined;
  if (obj["thickness"] !== undefined) {
    if (
      typeof obj["thickness"] !== "number" ||
      !Number.isFinite(obj["thickness"]) ||
      obj["thickness"] <= 0
    ) {
      throw new Error(
        `Invalid links[${index}].thickness: expected positive number`
      );
    }
    thickness = obj["thickness"];
  }

  let reversed: boolean | undefined;
  if (obj["reversed"] !== undefined) {
    if (typeof obj["reversed"] !== "boolean") {
      throw new Error(`Invalid links[${index}].reversed: expected boolean`);
    }
    reversed = obj["reversed"];
  }

  const properties =
    obj["properties"] !== undefined
      ? normalizePropertiesInput(obj["properties"])
      : undefined;

  return {
    id,
    sourceId,
    targetId,
    ...(label !== undefined ? { label } : {}),
    ...(style !== undefined ? { style } : {}),
    ...(color !== undefined ? { color } : {}),
    ...(thickness !== undefined ? { thickness } : {}),
    ...(reversed !== undefined ? { reversed } : {}),
    ...(properties && properties.length > 0 ? { properties } : {}),
  };
}

/** Merge incoming entities and links into an existing .mtgx archive atomically. */
export async function mergeGraphIntoMtgx(
  filePath: string,
  incoming: {
    entities?: ReadonlyArray<MaltegoEntity>;
    links?: ReadonlyArray<MaltegoLink>;
  },
  options: MergeMtgxOptions = {}
): Promise<MergeMtgxResult> {
  const readResult = await readMtgxFile(filePath, {
    ...(options.maxGraphBytes !== undefined
      ? { maxGraphBytes: options.maxGraphBytes }
      : {}),
  });
  const graph = readResult.graph;
  const deduplicate = options.deduplicateEntities ?? false;

  const existingEntityIds = new Set<string>(
    graph.entities.map((e, i) => e.id ?? `ent${i + 1}`)
  );
  const existingByTypeValue = new Map<string, string>();
  for (let i = 0; i < graph.entities.length; i++) {
    const e = graph.entities[i]!;
    const id = e.id ?? `ent${i + 1}`;
    if (!e.id) e.id = id;
    existingByTypeValue.set(`${e.type}\0${e.value}`, id);
  }

  const existingLinkIds = new Set<string>(
    graph.links.map((l, i) => l.id ?? `lnk${i + 1}`)
  );
  for (let i = 0; i < graph.links.length; i++) {
    const l = graph.links[i]!;
    if (!l.id) l.id = `lnk${i + 1}`;
  }

  // Compute grid start row below existing nodes
  let maxRow = 0;
  for (const e of graph.entities) {
    if (e.position) {
      const row = Math.max(0, Math.floor(e.position.y / GRID_STEP_Y) + 1);
      if (row > maxRow) maxRow = row;
    }
  }
  const gridStartOffset = Math.max(graph.entities.length, maxRow * GRID_COLUMNS);

  const incomingIdMap = new Map<string, string>();
  const addedEntities: MaltegoEntity[] = [];
  let skippedEntities = 0;

  const incomingEntities = incoming.entities ?? [];
  for (let i = 0; i < incomingEntities.length; i++) {
    const rawEntity = incomingEntities[i]!;
    const key = `${rawEntity.type}\0${rawEntity.value}`;
    const existingMatchId = existingByTypeValue.get(key);
    if (deduplicate && existingMatchId !== undefined) {
      if (rawEntity.id) {
        incomingIdMap.set(rawEntity.id, existingMatchId);
      }
      skippedEntities += 1;
      continue;
    }

    const assignedId =
      rawEntity.id && !existingEntityIds.has(rawEntity.id)
        ? (existingEntityIds.add(rawEntity.id), rawEntity.id)
        : allocateNextId("ent", existingEntityIds);

    if (rawEntity.id) {
      incomingIdMap.set(rawEntity.id, assignedId);
    }
    existingByTypeValue.set(key, assignedId);

    const gridIdx = gridStartOffset + addedEntities.length;
    const entity: MaltegoEntity = {
      ...rawEntity,
      id: assignedId,
      position: rawEntity.position ?? {
        x: (gridIdx % GRID_COLUMNS) * GRID_STEP_X,
        y: Math.floor(gridIdx / GRID_COLUMNS) * GRID_STEP_Y,
      },
      properties: [...rawEntity.properties],
    };
    graph.entities.push(entity);
    addedEntities.push(entity);
  }

  const addedLinks: MaltegoLink[] = [];
  const incomingLinks = incoming.links ?? [];
  for (const rawLink of incomingLinks) {
    const sourceId = incomingIdMap.get(rawLink.sourceId) ?? rawLink.sourceId;
    const targetId = incomingIdMap.get(rawLink.targetId) ?? rawLink.targetId;
    if (!existingEntityIds.has(sourceId)) {
      throw new Error(
        `Cannot merge link: sourceId "${sourceId}" does not exist in graph`
      );
    }
    if (!existingEntityIds.has(targetId)) {
      throw new Error(
        `Cannot merge link: targetId "${targetId}" does not exist in graph`
      );
    }

    const linkId =
      rawLink.id && !existingLinkIds.has(rawLink.id)
        ? (existingLinkIds.add(rawLink.id), rawLink.id)
        : allocateNextId("lnk", existingLinkIds);

    const link: MaltegoLink = {
      ...rawLink,
      id: linkId,
      sourceId,
      targetId,
    };
    graph.links.push(link);
    addedLinks.push(link);
  }

  await writeMtgxFile(
    filePath,
    graph,
    buildWriteOptionsFromRead(readResult, options.author)
  );

  return {
    filePath,
    addedEntities,
    skippedEntities,
    addedLinks,
    graph,
  };
}

// ── Tool Helper Utilities ─────────────────────────────────────────────────────

function formatMtgxErrorResponse(err: MtgxFormatError): McpToolRawResponse {
  return {
    content: [
      {
        type: "text",
        text: JSON.stringify(err.toStructuredError(), null, 2),
      },
    ],
    isError: true,
  };
}

function resolveGraphPath(
  rawPath: unknown,
  context: MaltegoServerContext,
  allowedExtensions: readonly string[] = [".mtgx", ".mtgl"]
): string {
  return assertSafePath(rawPath, {
    baseDir: context.config.workspaceDir,
    fieldName: "path",
    allowedExtensions,
  });
}

function stripEntityProperties(
  entity: MaltegoEntity,
  includeProperties: boolean
): Record<string, unknown> {
  if (includeProperties) {
    return { ...entity };
  }
  const { properties: _props, displayInformation: _disp, ...rest } = entity;
  return rest;
}

function stripLinkProperties(
  link: MaltegoLink,
  includeProperties: boolean
): Record<string, unknown> {
  if (includeProperties) {
    return { ...link };
  }
  const { properties: _props, ...rest } = link;
  return rest;
}

// ── MCP Tools ─────────────────────────────────────────────────────────────────

const mtgxInspectTool: McpTool = {
  name: "mtgx_inspect",
  description:
    "Inspect a Maltego .mtgx archive: returns metadata, entity/link type counts, and paginated entities and links. Cleanly detects and explains .mtgl (Pandora/Lucene) files.",
  inputSchema: {
    type: "object",
    properties: {
      path: {
        type: "string",
        description: "Path to the .mtgx file (within workspace)",
      },
      limit: {
        type: "integer",
        description: "Max entities/links per page (1-1000, default 100)",
      },
      offset: {
        type: "integer",
        description: "Pagination offset (default 0)",
      },
      include_properties: {
        type: "boolean",
        description:
          "Include full entity/link properties and displayInformation (default true)",
      },
    },
    required: ["path"],
    additionalProperties: false,
  },
  handler: async (args, context) => {
    const filePath = resolveGraphPath(args["path"], context);
    const limit = assertPositiveInt(args["limit"], "limit", 100);
    if (limit > 1000) {
      throw new Error("Invalid limit: must be <= 1000");
    }
    const offset = assertNonNegativeInt(args["offset"], "offset", 0);
    const includeProperties =
      args["include_properties"] !== undefined
        ? Boolean(args["include_properties"])
        : true;

    let readRes: MtgxReadResult;
    try {
      readRes = await readMtgxFile(filePath, {
        maxGraphBytes: context.config.maxGraphBytes,
      });
    } catch (err) {
      if (err instanceof MtgxFormatError) {
        return formatMtgxErrorResponse(err);
      }
      throw err;
    }

    const { graph, versionProperties, graphProperties, entries } = readRes;
    const entityTypes: Record<string, number> = {};
    let bookmarkedCount = 0;
    for (const entity of graph.entities) {
      entityTypes[entity.type] = (entityTypes[entity.type] ?? 0) + 1;
      if (entity.bookmark !== undefined) {
        bookmarkedCount += 1;
      }
    }

    const pagedEntities = graph.entities
      .slice(offset, offset + limit)
      .map((e) => stripEntityProperties(e, includeProperties));
    const pagedLinks = graph.links
      .slice(offset, offset + limit)
      .map((l) => stripLinkProperties(l, includeProperties));

    return {
      path: filePath,
      archive: {
        format: "mtgx",
        entries,
        versionProperties,
        graphProperties,
      },
      metadata: graph.metadata,
      summary: {
        entityCount: graph.entities.length,
        linkCount: graph.links.length,
        entityTypes,
        bookmarkedCount,
      },
      pagination: {
        limit,
        offset,
        returnedEntities: pagedEntities.length,
        returnedLinks: pagedLinks.length,
        hasMoreEntities: offset + pagedEntities.length < graph.entities.length,
        hasMoreLinks: offset + pagedLinks.length < graph.links.length,
      },
      entities: pagedEntities,
      links: pagedLinks,
    };
  },
};

const mtgxCreateTool: McpTool = {
  name: "mtgx_create",
  description:
    "Create a new Maltego v4.13.0 .mtgx archive atomically from entities and directed links.",
  inputSchema: {
    type: "object",
    properties: {
      path: {
        type: "string",
        description: "Destination .mtgx file path (within workspace)",
      },
      overwrite: {
        type: "boolean",
        description: "Overwrite if file already exists (default false)",
      },
      metadata: {
        type: "object",
        description: "Optional graph metadata ({ name, view, layout, author })",
      },
      entities: {
        type: "array",
        description: "Initial entities to include in the graph",
      },
      links: {
        type: "array",
        description: "Initial directed links referencing entity IDs",
      },
    },
    required: ["path"],
    additionalProperties: false,
  },
  handler: async (args, context) => {
    const filePath = resolveGraphPath(args["path"], context, [".mtgx"]);
    const overwrite = args["overwrite"] === true;

    if (!overwrite) {
      try {
        await fs.access(filePath);
        throw new Error(
          `File already exists at "${filePath}". Set overwrite=true to replace it.`
        );
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
          throw err;
        }
      }
    }

    const rawMeta = args["metadata"];
    let author: string | undefined;
    const metadata: MaltegoGraphMetadata = {};
    if (rawMeta !== undefined) {
      if (rawMeta === null || typeof rawMeta !== "object" || Array.isArray(rawMeta)) {
        throw new Error("Invalid metadata: expected object");
      }
      const m = rawMeta as Record<string, unknown>;
      if (m["name"] !== undefined) {
        metadata.name = assertNonEmptyString(m["name"], "metadata.name", 256);
      }
      if (m["view"] !== undefined) {
        metadata.view = assertNonEmptyString(m["view"], "metadata.view", 128);
      }
      if (m["layout"] !== undefined) {
        metadata.layout = assertNonEmptyString(m["layout"], "metadata.layout", 128);
      }
      if (m["author"] !== undefined) {
        author = assertNonEmptyString(m["author"], "metadata.author", 128);
      }
    }

    const rawEntities = args["entities"] ?? [];
    if (!Array.isArray(rawEntities)) {
      throw new Error("Invalid entities: expected an array");
    }
    const rawLinks = args["links"] ?? [];
    if (!Array.isArray(rawLinks)) {
      throw new Error("Invalid links: expected an array");
    }

    const entityIds = new Set<string>();
    const entities = rawEntities.map((item, idx) =>
      normalizeEntityInput(item, idx, entityIds, 0)
    );

    const linkIds = new Set<string>();
    const links = rawLinks.map((item, idx) =>
      normalizeLinkInput(item, idx, linkIds, entityIds)
    );

    const now = new Date().toISOString();
    metadata.createdAt = now;
    metadata.modifiedAt = now;

    const graph: MaltegoGraph = { metadata, entities, links };
    await writeMtgxFile(filePath, graph, {
      ...(author !== undefined ? { author } : {}),
    });

    return {
      path: filePath,
      created: true,
      metadata,
      entityCount: entities.length,
      linkCount: links.length,
      entities,
      links,
    };
  },
};

const mtgxAddEntitiesTool: McpTool = {
  name: "mtgx_add_entities",
  description:
    "Add one or more entities to an existing .mtgx archive with auto-generated IDs and automatic grid layout when position is omitted.",
  inputSchema: {
    type: "object",
    properties: {
      path: {
        type: "string",
        description: "Path to existing .mtgx archive",
      },
      entities: {
        type: "array",
        description: "Non-empty array of entities to add",
      },
      deduplicate: {
        type: "boolean",
        description:
          "Skip entities whose (type, value) pair already exists in the graph (default false)",
      },
    },
    required: ["path", "entities"],
    additionalProperties: false,
  },
  handler: async (args, context) => {
    const filePath = resolveGraphPath(args["path"], context);
    const rawEntities = args["entities"];
    if (!Array.isArray(rawEntities) || rawEntities.length === 0) {
      throw new Error("Invalid entities: must be a non-empty array");
    }
    const deduplicate = args["deduplicate"] === true;

    let readRes: MtgxReadResult;
    try {
      readRes = await readMtgxFile(filePath, {
        maxGraphBytes: context.config.maxGraphBytes,
      });
    } catch (err) {
      if (err instanceof MtgxFormatError) {
        return formatMtgxErrorResponse(err);
      }
      throw err;
    }

    const graph = readRes.graph;
    const existingIds = new Set<string>();
    const existingTypeValue = new Set<string>();
    let maxRow = 0;

    for (let i = 0; i < graph.entities.length; i++) {
      const e = graph.entities[i]!;
      const id = e.id ?? `ent${i + 1}`;
      if (!e.id) e.id = id;
      existingIds.add(id);
      existingTypeValue.add(`${e.type}\0${e.value}`);
      if (e.position) {
        const row = Math.max(0, Math.floor(e.position.y / GRID_STEP_Y) + 1);
        if (row > maxRow) maxRow = row;
      }
    }
    const gridOffset = Math.max(graph.entities.length, maxRow * GRID_COLUMNS);

    const addedEntities: MaltegoEntity[] = [];
    let skippedCount = 0;

    for (let i = 0; i < rawEntities.length; i++) {
      const rawItem = rawEntities[i];
      if (rawItem === null || typeof rawItem !== "object" || Array.isArray(rawItem)) {
        throw new Error(`Invalid entities[${i}]: expected object`);
      }
      const rawObj = rawItem as Record<string, unknown>;
      const typePreview = assertNonEmptyString(
        rawObj["type"],
        `entities[${i}].type`,
        256
      );
      const valPreview = assertNonEmptyString(
        rawObj["value"],
        `entities[${i}].value`,
        4096
      );
      const tvKey = `${typePreview}\0${valPreview}`;
      if (deduplicate && existingTypeValue.has(tvKey)) {
        skippedCount += 1;
        continue;
      }

      const entity = normalizeEntityInput(
        rawItem,
        addedEntities.length,
        existingIds,
        gridOffset
      );
      // Note: gridOffset + addedEntities.length assigns sequential non-overlapping grid positions
      existingTypeValue.add(tvKey);
      graph.entities.push(entity);
      addedEntities.push(entity);
    }

    await writeMtgxFile(filePath, graph, buildWriteOptionsFromRead(readRes));

    return {
      path: filePath,
      addedCount: addedEntities.length,
      skippedCount,
      totalEntities: graph.entities.length,
      addedEntities,
    };
  },
};

const mtgxAddLinksTool: McpTool = {
  name: "mtgx_add_links",
  description:
    "Add directed links between existing entities in a .mtgx archive (validates that sourceId and targetId exist).",
  inputSchema: {
    type: "object",
    properties: {
      path: {
        type: "string",
        description: "Path to existing .mtgx archive",
      },
      links: {
        type: "array",
        description: "Non-empty array of links ({ sourceId, targetId, label?, ... })",
      },
    },
    required: ["path", "links"],
    additionalProperties: false,
  },
  handler: async (args, context) => {
    const filePath = resolveGraphPath(args["path"], context);
    const rawLinks = args["links"];
    if (!Array.isArray(rawLinks) || rawLinks.length === 0) {
      throw new Error("Invalid links: must be a non-empty array");
    }

    let readRes: MtgxReadResult;
    try {
      readRes = await readMtgxFile(filePath, {
        maxGraphBytes: context.config.maxGraphBytes,
      });
    } catch (err) {
      if (err instanceof MtgxFormatError) {
        return formatMtgxErrorResponse(err);
      }
      throw err;
    }

    const graph = readRes.graph;
    const validEntityIds = new Set<string>(
      graph.entities.map((e, i) => e.id ?? `ent${i + 1}`)
    );
    const existingLinkIds = new Set<string>(
      graph.links.map((l, i) => l.id ?? `lnk${i + 1}`)
    );

    const addedLinks: MaltegoLink[] = [];
    for (let i = 0; i < rawLinks.length; i++) {
      const link = normalizeLinkInput(
        rawLinks[i],
        i,
        existingLinkIds,
        validEntityIds
      );
      graph.links.push(link);
      addedLinks.push(link);
    }

    await writeMtgxFile(filePath, graph, buildWriteOptionsFromRead(readRes));

    return {
      path: filePath,
      addedCount: addedLinks.length,
      totalLinks: graph.links.length,
      addedLinks,
    };
  },
};

const mtgxQueryGraphTool: McpTool = {
  name: "mtgx_query_graph",
  description:
    "Query entities and induced links in a .mtgx archive by entity type, value substring, property match, bookmark, or k-hop BFS neighborhood from an entity_id.",
  inputSchema: {
    type: "object",
    properties: {
      path: {
        type: "string",
        description: "Path to .mtgx archive",
      },
      type: {
        type: "string",
        description: "Exact entity type filter (e.g. maltego.Domain)",
      },
      value_substring: {
        type: "string",
        description: "Case-insensitive substring match against entity value",
      },
      property: {
        type: "object",
        description:
          "Filter by property ({ name, value?, substring? })",
      },
      bookmark: {
        type: "integer",
        description: "Exact bookmark color/index filter (>= 0)",
      },
      has_bookmark: {
        type: "boolean",
        description: "Filter entities that have any bookmark set",
      },
      entity_id: {
        type: "string",
        description: "Seed entity ID for k-hop BFS neighborhood query",
      },
      hops: {
        type: "integer",
        description: "Max BFS hop distance from entity_id (default 1, >= 0)",
      },
      direction: {
        type: "string",
        enum: ["both", "outgoing", "incoming"],
        description: "Edge traversal direction for BFS (default 'both')",
      },
      limit: {
        type: "integer",
        description: "Pagination limit (default 100, max 1000)",
      },
      offset: {
        type: "integer",
        description: "Pagination offset (default 0)",
      },
    },
    required: ["path"],
    additionalProperties: false,
  },
  handler: async (args, context) => {
    const filePath = resolveGraphPath(args["path"], context);
    const limit = assertPositiveInt(args["limit"], "limit", 100);
    if (limit > 1000) {
      throw new Error("Invalid limit: must be <= 1000");
    }
    const offset = assertNonNegativeInt(args["offset"], "offset", 0);

    const typeFilter =
      args["type"] !== undefined
        ? assertNonEmptyString(args["type"], "type", 256)
        : undefined;
    const valueSub =
      args["value_substring"] !== undefined
        ? assertNonEmptyString(args["value_substring"], "value_substring", 1024).toLowerCase()
        : undefined;

    let propFilter:
      | { name: string; value?: string; substring?: string }
      | undefined;
    if (args["property"] !== undefined) {
      const rawProp = args["property"];
      if (rawProp === null || typeof rawProp !== "object" || Array.isArray(rawProp)) {
        throw new Error("Invalid property filter: expected object { name, value?, substring? }");
      }
      const pObj = rawProp as Record<string, unknown>;
      const name = assertNonEmptyString(pObj["name"], "property.name", 256);
      const value =
        pObj["value"] !== undefined ? String(pObj["value"]) : undefined;
      const substring =
        pObj["substring"] !== undefined
          ? assertNonEmptyString(pObj["substring"], "property.substring", 1024).toLowerCase()
          : undefined;
      propFilter = {
        name,
        ...(value !== undefined ? { value } : {}),
        ...(substring !== undefined ? { substring } : {}),
      };
    }

    const bookmarkFilter =
      args["bookmark"] !== undefined
        ? assertNonNegativeInt(args["bookmark"], "bookmark")
        : undefined;
    const hasBookmarkFilter =
      args["has_bookmark"] !== undefined
        ? (() => {
            if (typeof args["has_bookmark"] !== "boolean") {
              throw new Error("Invalid has_bookmark: expected boolean");
            }
            return args["has_bookmark"];
          })()
        : undefined;

    const seedId =
      args["entity_id"] !== undefined
        ? assertSafeId(args["entity_id"], "entity_id")
        : undefined;
    const hops = assertNonNegativeInt(args["hops"], "hops", 1);
    const directionRaw = args["direction"] ?? "both";
    if (
      directionRaw !== "both" &&
      directionRaw !== "outgoing" &&
      directionRaw !== "incoming"
    ) {
      throw new Error(
        `Invalid direction ("${String(directionRaw)}"): must be "both", "outgoing", or "incoming"`
      );
    }

    let readRes: MtgxReadResult;
    try {
      readRes = await readMtgxFile(filePath, {
        maxGraphBytes: context.config.maxGraphBytes,
      });
    } catch (err) {
      if (err instanceof MtgxFormatError) {
        return formatMtgxErrorResponse(err);
      }
      throw err;
    }

    const { graph } = readRes;
    const entityById = new Map<string, MaltegoEntity>();
    for (let i = 0; i < graph.entities.length; i++) {
      const e = graph.entities[i]!;
      const id = e.id ?? `ent${i + 1}`;
      if (!e.id) e.id = id;
      entityById.set(id, e);
    }

    let distances: Map<string, number> | undefined;
    if (seedId !== undefined) {
      if (!entityById.has(seedId)) {
        throw new Error(`Seed entity_id "${seedId}" not found in graph`);
      }
      distances = new Map<string, number>([[seedId, 0]]);
      const adj = new Map<string, Set<string>>();
      const addAdj = (u: string, v: string) => {
        let set = adj.get(u);
        if (!set) {
          set = new Set<string>();
          adj.set(u, set);
        }
        set.add(v);
      };

      for (const link of graph.links) {
        if (directionRaw === "both" || directionRaw === "outgoing") {
          addAdj(link.sourceId, link.targetId);
        }
        if (directionRaw === "both" || directionRaw === "incoming") {
          addAdj(link.targetId, link.sourceId);
        }
      }

      const queue: string[] = [seedId];
      let head = 0;
      while (head < queue.length) {
        const curr = queue[head++]!;
        const currDist = distances.get(curr) ?? 0;
        if (currDist >= hops) continue;
        const neighbors = adj.get(curr);
        if (!neighbors) continue;
        for (const next of neighbors) {
          if (!distances.has(next)) {
            distances.set(next, currDist + 1);
            queue.push(next);
          }
        }
      }
    }

    const matchedEntities = graph.entities.filter((entity) => {
      const id = entity.id ?? "";
      if (distances !== undefined && !distances.has(id)) {
        return false;
      }
      if (typeFilter !== undefined && entity.type !== typeFilter) {
        return false;
      }
      if (
        valueSub !== undefined &&
        !entity.value.toLowerCase().includes(valueSub)
      ) {
        return false;
      }
      if (
        bookmarkFilter !== undefined &&
        entity.bookmark !== bookmarkFilter
      ) {
        return false;
      }
      if (hasBookmarkFilter !== undefined) {
        const hasBm = entity.bookmark !== undefined;
        if (hasBm !== hasBookmarkFilter) return false;
      }
      if (propFilter !== undefined) {
        const propMatch = entity.properties.some((p) => {
          if (p.name !== propFilter.name) return false;
          if (propFilter.value !== undefined && p.value !== propFilter.value) {
            return false;
          }
          if (
            propFilter.substring !== undefined &&
            !p.value.toLowerCase().includes(propFilter.substring)
          ) {
            return false;
          }
          return true;
        });
        if (!propMatch) return false;
      }
      return true;
    });

    const matchedIdSet = new Set(
      matchedEntities.map((e) => e.id ?? "")
    );
    const inducedLinks = graph.links.filter(
      (l) => matchedIdSet.has(l.sourceId) && matchedIdSet.has(l.targetId)
    );

    const pagedEntities = matchedEntities.slice(offset, offset + limit);
    const pagedLinks = inducedLinks.slice(offset, offset + limit);

    const distanceRecord: Record<string, number> | undefined =
      distances !== undefined
        ? Object.fromEntries(
            matchedEntities
              .map((e) => e.id ?? "")
              .filter((id) => distances.has(id))
              .map((id) => [id, distances.get(id)!])
          )
        : undefined;

    return {
      path: filePath,
      matchedEntityCount: matchedEntities.length,
      inducedLinkCount: inducedLinks.length,
      pagination: {
        limit,
        offset,
        hasMoreEntities: offset + pagedEntities.length < matchedEntities.length,
        hasMoreLinks: offset + pagedLinks.length < inducedLinks.length,
      },
      entities: pagedEntities,
      links: pagedLinks,
      ...(distanceRecord !== undefined ? { distances: distanceRecord } : {}),
    };
  },
};

const mtgxUpdateEntityTool: McpTool = {
  name: "mtgx_update_entity",
  description:
    "Update an entity's value, properties, notes, bookmark, position, or weight in a .mtgx archive.",
  inputSchema: {
    type: "object",
    properties: {
      path: {
        type: "string",
        description: "Path to .mtgx archive",
      },
      entity_id: {
        type: "string",
        description: "ID of the entity to update",
      },
      value: {
        type: "string",
        description: "New primary entity value",
      },
      properties: {
        type: ["array", "object"],
        description:
          "Properties to merge/upsert (or replace when replace_properties=true)",
      },
      replace_properties: {
        type: "boolean",
        description:
          "Replace existing properties instead of merging by name (default false)",
      },
      notes: {
        type: ["string", "null"],
        description: "Updated notes string, or null to clear",
      },
      bookmark: {
        type: ["integer", "null"],
        description: "Updated bookmark index (>= 0), or null to clear",
      },
      position: {
        type: "object",
        description: "New node coordinates { x, y }",
      },
      weight: {
        type: ["number", "null"],
        description: "New entity weight, or null to clear",
      },
    },
    required: ["path", "entity_id"],
    additionalProperties: false,
  },
  handler: async (args, context) => {
    const filePath = resolveGraphPath(args["path"], context);
    const entityId = assertSafeId(args["entity_id"], "entity_id");

    let readRes: MtgxReadResult;
    try {
      readRes = await readMtgxFile(filePath, {
        maxGraphBytes: context.config.maxGraphBytes,
      });
    } catch (err) {
      if (err instanceof MtgxFormatError) {
        return formatMtgxErrorResponse(err);
      }
      throw err;
    }

    const graph = readRes.graph;
    const target = graph.entities.find((e) => e.id === entityId);
    if (!target) {
      throw new Error(`Entity "${entityId}" not found in "${filePath}"`);
    }

    const primaryPropName = getPrimaryPropertyName(target.type);

    if (args["value"] !== undefined) {
      const nextValue = assertNonEmptyString(args["value"], "value", 4096);
      target.value = nextValue;
      const existingPrimary = target.properties.find(
        (p) => p.name === primaryPropName
      );
      if (existingPrimary) {
        existingPrimary.value = nextValue;
      } else {
        target.properties.unshift({
          name: primaryPropName,
          type: getPrimaryPropertyType(target.type),
          value: nextValue,
          displayName: getPropertyDisplayName(primaryPropName),
        });
      }
    }

    if (args["properties"] !== undefined) {
      const incomingProps = normalizePropertiesInput(args["properties"]);
      if (args["replace_properties"] === true) {
        target.properties = incomingProps;
      } else {
        const byName = new Map(target.properties.map((p) => [p.name, p]));
        for (const prop of incomingProps) {
          byName.set(prop.name, prop);
        }
        target.properties = Array.from(byName.values());
      }
      if (args["value"] === undefined) {
        const updatedPrimary = target.properties.find(
          (p) => p.name === primaryPropName
        );
        if (updatedPrimary) {
          target.value = updatedPrimary.value;
        }
      }
    }

    if (args["notes"] !== undefined) {
      if (args["notes"] === null) {
        delete target.notes;
      } else if (typeof args["notes"] === "string") {
        if (args["notes"].length === 0) {
          delete target.notes;
        } else {
          target.notes = args["notes"];
        }
      } else {
        throw new Error("Invalid notes: expected string or null");
      }
    }

    if (args["bookmark"] !== undefined) {
      if (args["bookmark"] === null) {
        delete target.bookmark;
      } else {
        target.bookmark = assertNonNegativeInt(args["bookmark"], "bookmark");
      }
    }

    if (args["position"] !== undefined) {
      const pos = normalizePositionInput(args["position"], "position");
      if (pos) {
        target.position = pos;
      }
    }

    if (args["weight"] !== undefined) {
      if (args["weight"] === null) {
        delete target.weight;
      } else if (
        typeof args["weight"] === "number" &&
        Number.isFinite(args["weight"])
      ) {
        target.weight = args["weight"];
      } else {
        throw new Error("Invalid weight: expected finite number or null");
      }
    }

    await writeMtgxFile(filePath, graph, buildWriteOptionsFromRead(readRes));

    return {
      path: filePath,
      updated: true,
      entity: target,
    };
  },
};

const mtgxRemoveEntitiesTool: McpTool = {
  name: "mtgx_remove_entities",
  description:
    "Remove one or more entities by ID from a .mtgx archive and cascade-delete all incident links.",
  inputSchema: {
    type: "object",
    properties: {
      path: {
        type: "string",
        description: "Path to .mtgx archive",
      },
      entity_ids: {
        type: "array",
        description: "Non-empty array of entity IDs to remove",
      },
    },
    required: ["path", "entity_ids"],
    additionalProperties: false,
  },
  handler: async (args, context) => {
    const filePath = resolveGraphPath(args["path"], context);
    const rawIds = args["entity_ids"];
    if (!Array.isArray(rawIds) || rawIds.length === 0) {
      throw new Error("Invalid entity_ids: must be a non-empty array");
    }

    const requestedIds = new Set<string>();
    for (let i = 0; i < rawIds.length; i++) {
      requestedIds.add(assertSafeId(rawIds[i], `entity_ids[${i}]`));
    }

    let readRes: MtgxReadResult;
    try {
      readRes = await readMtgxFile(filePath, {
        maxGraphBytes: context.config.maxGraphBytes,
      });
    } catch (err) {
      if (err instanceof MtgxFormatError) {
        return formatMtgxErrorResponse(err);
      }
      throw err;
    }

    const graph = readRes.graph;
    const removedEntityIds: string[] = [];
    const remainingEntities: MaltegoEntity[] = [];

    for (const entity of graph.entities) {
      const id = entity.id ?? "";
      if (requestedIds.has(id)) {
        removedEntityIds.push(id);
      } else {
        remainingEntities.push(entity);
      }
    }

    const removedSet = new Set(removedEntityIds);
    const missingEntityIds = Array.from(requestedIds).filter(
      (id) => !removedSet.has(id)
    );

    const removedLinkIds: string[] = [];
    const remainingLinks: MaltegoLink[] = [];
    for (const link of graph.links) {
      if (removedSet.has(link.sourceId) || removedSet.has(link.targetId)) {
        removedLinkIds.push(link.id ?? `${link.sourceId}->${link.targetId}`);
      } else {
        remainingLinks.push(link);
      }
    }

    if (removedEntityIds.length > 0) {
      graph.entities = remainingEntities;
      graph.links = remainingLinks;
      await writeMtgxFile(filePath, graph, buildWriteOptionsFromRead(readRes));
    }

    return {
      path: filePath,
      removedEntityIds,
      missingEntityIds,
      removedLinkIds,
      remainingEntityCount: remainingEntities.length,
      remainingLinkCount: remainingLinks.length,
    };
  },
};

const mtgxExportGraphmlTool: McpTool = {
  name: "mtgx_export_graphml",
  description:
    "Export a .mtgx archive as a standalone GraphML XML string or JSON, optionally writing atomically to an output .graphml or .json file.",
  inputSchema: {
    type: "object",
    properties: {
      path: {
        type: "string",
        description: "Source .mtgx file path",
      },
      output_path: {
        type: "string",
        description: "Optional output .graphml or .json path (within workspace)",
      },
      format: {
        type: "string",
        enum: ["graphml", "json"],
        description: "Export format (defaults to 'graphml', or inferred from output_path)",
      },
      pretty: {
        type: "boolean",
        description: "Pretty-print output XML/JSON (default true)",
      },
    },
    required: ["path"],
    additionalProperties: false,
  },
  handler: async (args, context) => {
    const sourcePath = resolveGraphPath(args["path"], context);
    const pretty = args["pretty"] !== undefined ? Boolean(args["pretty"]) : true;

    let outputPath: string | undefined;
    if (args["output_path"] !== undefined) {
      outputPath = resolveGraphPath(args["output_path"], context, [
        ".graphml",
        ".xml",
        ".json",
      ]);
    }

    let format: "graphml" | "json";
    if (args["format"] !== undefined) {
      if (args["format"] !== "graphml" && args["format"] !== "json") {
        throw new Error(
          `Invalid format ("${String(args["format"])}"): must be "graphml" or "json"`
        );
      }
      format = args["format"];
    } else if (
      outputPath !== undefined &&
      path.extname(outputPath).toLowerCase() === ".json"
    ) {
      format = "json";
    } else {
      format = "graphml";
    }

    let readRes: MtgxReadResult;
    try {
      readRes = await readMtgxFile(sourcePath, {
        maxGraphBytes: context.config.maxGraphBytes,
      });
    } catch (err) {
      if (err instanceof MtgxFormatError) {
        return formatMtgxErrorResponse(err);
      }
      throw err;
    }

    const content =
      format === "json"
        ? JSON.stringify(readRes.graph, null, pretty ? 2 : 0)
        : graphToGraphml(readRes.graph, { pretty });

    if (outputPath !== undefined) {
      const buf = Buffer.from(content, "utf8");
      await atomicWriteFile(outputPath, buf);
      return {
        sourcePath,
        outputPath,
        format,
        bytesWritten: buf.length,
        entityCount: readRes.graph.entities.length,
        linkCount: readRes.graph.links.length,
      };
    }

    return {
      sourcePath,
      format,
      entityCount: readRes.graph.entities.length,
      linkCount: readRes.graph.links.length,
      content,
    };
  },
};

export const MTGX_TOOLS: McpTool[] = [
  mtgxInspectTool,
  mtgxCreateTool,
  mtgxAddEntitiesTool,
  mtgxAddLinksTool,
  mtgxQueryGraphTool,
  mtgxUpdateEntityTool,
  mtgxRemoveEntitiesTool,
  mtgxExportGraphmlTool,
];
