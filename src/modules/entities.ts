/**
 * Maltego MCP – Entity Schema & Builder Module
 *
 * Provides:
 * - Accurate built-in catalog of Maltego v4.13.0 entity types
 * - Safe recursive scanning & parsing of plain-XML `.entity` files
 *   (skipping encrypted/binary `.entity` files gracefully with warnings)
 * - Strict entity field & primary value validation using `src/utils/validation.ts`
 * - Canonical JSON <-> Transform `<Entity>` XML <-> GraphML `<mtg:MaltegoEntity>` XML
 * - Safe `.entity` definition XML generation & optional disk persistence
 */

import { randomBytes } from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";

import type {
  MaltegoDisplayInfoEntry,
  MaltegoEntity,
  MaltegoMatchingRule,
  MaltegoPosition,
  MaltegoProperty,
  MaltegoServerContext,
  McpTool,
} from "../types.js";
import {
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
} from "../utils/validation.js";
import {
  type XmlElement,
  buildXml,
  findChildElement,
  findChildElements,
  getElementText,
  parseXml,
  xmlCdata,
  xmlElement,
} from "../utils/xml.js";

// ── Types & Interfaces ────────────────────────────────────────────────────────

export const MALTEGO_FIELD_TYPES = [
  "string",
  "boolean",
  "int",
  "int[]",
  "float",
  "date",
  "datetime",
  "timespan",
  "url",
] as const;

export type MaltegoFieldType = (typeof MALTEGO_FIELD_TYPES)[number];

export interface MaltegoEntityFieldSchema {
  name: string;
  type: MaltegoFieldType;
  displayName: string;
  description?: string;
  nullable: boolean;
  hidden: boolean;
  readonly: boolean;
  sampleValue?: string;
  defaultValue?: string;
  evaluator?: string;
}

export interface MaltegoEntityOverlaySchema {
  propertyName: string;
  position: string;
  type: string;
}

export interface MaltegoEntityConverterSchema {
  regex: string;
  regexGroups?: string[];
}

export interface MaltegoEntitySchema {
  id: string;
  displayName: string;
  displayNamePlural: string;
  description: string;
  category: string;
  largeIconResource: string;
  allowedRoot: boolean;
  conversionOrder: number;
  baseEntities: string[];
  primaryProperty: string;
  displayValueProperty?: string;
  fields: MaltegoEntityFieldSchema[];
  converter?: MaltegoEntityConverterSchema;
  overlays?: MaltegoEntityOverlaySchema[];
  source: "builtin" | "custom";
  filePath?: string;
}

export interface MaltegoEntityResolvedField extends MaltegoEntityFieldSchema {
  inheritedFrom?: string;
}

export interface EntityScanWarning {
  file: string;
  reason: string;
}

export interface CustomEntityScanResult {
  directory: string;
  schemas: MaltegoEntitySchema[];
  warnings: EntityScanWarning[];
}

export type EntityXmlFormat = "json" | "transform_xml" | "graphml_xml" | "all";

export type ParsedEntityXmlKind =
  | "transform_entity"
  | "graphml_entity"
  | "entity_definition";

export interface ParsedEntityXmlResult {
  kind: ParsedEntityXmlKind;
  entity?: MaltegoEntity;
  entities?: MaltegoEntity[];
  schema?: MaltegoEntitySchema;
}

export interface BuildEntityInput {
  type: string;
  value: string | number | boolean;
  id?: string;
  weight?: number;
  iconUrl?: string;
  bookmark?: number;
  notes?: string;
  position?: { x: number; y: number };
  properties?: Record<string, unknown> | MaltegoPropertyInput[];
  displayInformation?: Array<{
    name: string;
    content: string;
    type?: string;
  }>;
  strictFields?: boolean;
  allowUnknownType?: boolean;
}

export interface MaltegoPropertyInput {
  name: string;
  value: unknown;
  type?: string;
  displayName?: string;
  matchingRule?: MaltegoMatchingRule;
}

export interface CreateEntityDefinitionInput {
  id: string;
  displayName: string;
  displayNamePlural?: string;
  description?: string;
  category?: string;
  largeIconResource?: string;
  allowedRoot?: boolean;
  conversionOrder?: number;
  baseEntities?: string[];
  primaryProperty: string;
  displayValueProperty?: string;
  converterRegex?: string;
  converterRegexGroups?: string[];
  fields?: Array<{
    name: string;
    type?: MaltegoFieldType;
    displayName?: string;
    description?: string;
    nullable?: boolean;
    hidden?: boolean;
    readonly?: boolean;
    sampleValue?: string;
    defaultValue?: string;
    evaluator?: string;
  }>;
}

// ── Built-in Maltego v4.13.0 Entity Catalog ──────────────────────────────────

function field(
  name: string,
  type: MaltegoFieldType,
  displayName: string,
  extra: Partial<Omit<MaltegoEntityFieldSchema, "name" | "type" | "displayName">> = {}
): MaltegoEntityFieldSchema {
  const out: MaltegoEntityFieldSchema = {
    name,
    type,
    displayName,
    nullable: extra.nullable ?? true,
    hidden: extra.hidden ?? false,
    readonly: extra.readonly ?? false,
  };
  if (extra.description !== undefined) out.description = extra.description;
  if (extra.sampleValue !== undefined) out.sampleValue = extra.sampleValue;
  if (extra.defaultValue !== undefined) out.defaultValue = extra.defaultValue;
  if (extra.evaluator !== undefined) out.evaluator = extra.evaluator;
  return out;
}

function builtinSchema(
  spec: Omit<MaltegoEntitySchema, "source">
): MaltegoEntitySchema {
  return { ...spec, source: "builtin" };
}

export const BUILTIN_ENTITY_SCHEMAS: ReadonlyArray<MaltegoEntitySchema> = [
  builtinSchema({
    id: "maltego.Domain",
    displayName: "Domain",
    displayNamePlural: "Domains",
    description: "An internet domain",
    category: "Infrastructure",
    largeIconResource: "Domain",
    allowedRoot: true,
    conversionOrder: 120,
    baseEntities: [],
    primaryProperty: "fqdn",
    converter: { regex: "[-\\w]{1,120}\\.[-\\w]{1,4}\\.*[-\\w]{0,4}" },
    fields: [
      field("fqdn", "string", "Domain Name", { sampleValue: "paterva.com" }),
      field("whois-info", "string", "WHOIS Info"),
    ],
  }),
  builtinSchema({
    id: "maltego.DNSName",
    displayName: "DNS Name",
    displayNamePlural: "DNS Names",
    description: "Domain Name System server name",
    category: "Infrastructure",
    largeIconResource: "DNS Name",
    allowedRoot: true,
    conversionOrder: 100,
    baseEntities: [],
    primaryProperty: "fqdn",
    converter: {
      regex:
        "[-\\w]{1,120}\\.[-\\w]{1,120}\\.[-\\w]{0,120}\\.*[-\\w]{1,4}\\.*[a-zA-Z]+[-\\w]{1,3}",
    },
    fields: [
      field("fqdn", "string", "DNS Name", { sampleValue: "alpine.paterva.com" }),
    ],
  }),
  builtinSchema({
    id: "maltego.Website",
    displayName: "Website",
    displayNamePlural: "Websites",
    description: "An internet website",
    category: "Infrastructure",
    largeIconResource: "Website",
    allowedRoot: true,
    conversionOrder: 100,
    baseEntities: ["maltego.DNSName"],
    primaryProperty: "fqdn",
    converter: { regex: "(http://|https://)[-\\w\\.\\:]*/*" },
    fields: [
      field("fqdn", "string", "Website", { sampleValue: "www.paterva.com" }),
      field("website.ssl-enabled", "boolean", "SSL Enabled", {
        defaultValue: "false",
      }),
      field("ports", "int[]", "Ports", { defaultValue: "80" }),
    ],
    overlays: [
      {
        propertyName: "$property(fqdn)/favicon.ico",
        position: "SW",
        type: "image",
      },
    ],
  }),
  builtinSchema({
    id: "maltego.IPv4Address",
    displayName: "IPv4 Address",
    displayNamePlural: "IPv4 Addresses",
    description: "An IP version 4 address",
    category: "Infrastructure",
    largeIconResource: "NetCardGolden",
    allowedRoot: true,
    conversionOrder: 60,
    baseEntities: [],
    primaryProperty: "ipv4-address",
    converter: {
      regex:
        "(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)",
    },
    fields: [
      field("ipv4-address", "string", "IP Address", {
        sampleValue: "74.207.243.85",
      }),
      field("ipaddress.internal", "boolean", "Internal", {
        defaultValue: "false",
      }),
    ],
  }),
  builtinSchema({
    id: "maltego.Netblock",
    displayName: "Netblock",
    displayNamePlural: "Netblocks",
    description: "A range of IP version 4 addresses",
    category: "Infrastructure",
    largeIconResource: "ClusterGolden",
    allowedRoot: true,
    conversionOrder: 70,
    baseEntities: [],
    primaryProperty: "ipv4-range",
    converter: {
      regex:
        "(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?).){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?) *- *(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?).){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)",
    },
    fields: [
      field("ipv4-range", "string", "IP Range", {
        sampleValue: "74.207.243.0-74.207.243.255",
      }),
    ],
  }),
  builtinSchema({
    id: "maltego.AS",
    displayName: "AS",
    displayNamePlural: "ASs",
    description: "An internet Autonomous System (AS)",
    category: "Infrastructure",
    largeIconResource: "AS",
    allowedRoot: true,
    conversionOrder: 2147483647,
    baseEntities: [],
    primaryProperty: "as.number",
    fields: [
      field("as.number", "string", "AS Number", { sampleValue: "188" }),
    ],
  }),
  builtinSchema({
    id: "maltego.MXRecord",
    displayName: "MX Record",
    displayNamePlural: "MX Records",
    description: "A DNS mail exchange record",
    category: "Infrastructure",
    largeIconResource: "MX Record",
    allowedRoot: true,
    conversionOrder: 2147483647,
    baseEntities: ["maltego.DNSName"],
    primaryProperty: "fqdn",
    fields: [
      field("fqdn", "string", "MX Record", { sampleValue: "mail.paterva.com" }),
      field("mxrecord.priority", "int", "Priority"),
    ],
  }),
  builtinSchema({
    id: "maltego.NSRecord",
    displayName: "NS Record",
    displayNamePlural: "NS Records",
    description: "A DNS name server record",
    category: "Infrastructure",
    largeIconResource: "NS Record",
    allowedRoot: true,
    conversionOrder: 2147483647,
    baseEntities: ["maltego.DNSName"],
    primaryProperty: "fqdn",
    fields: [
      field("fqdn", "string", "NS Record", { sampleValue: "ns1.linode.com" }),
    ],
  }),
  builtinSchema({
    id: "maltego.URL",
    displayName: "URL",
    displayNamePlural: "URLs",
    description: "An internet Uniform Resource Locator (URL)",
    category: "Infrastructure",
    largeIconResource: "URL",
    allowedRoot: true,
    conversionOrder: 90,
    baseEntities: [],
    primaryProperty: "url",
    displayValueProperty: "short-title",
    converter: {
      regex: "(http[s]*://([-\\w\\.\\:]*)[-\\w\\.\\:/]*/[^\\s\\?]*(\\?[^\\s]*)?)",
      regexGroups: ["url", "short-title"],
    },
    fields: [
      field("short-title", "string", "Short title", {
        sampleValue: "URL Title",
      }),
      field("url", "url", "URL"),
      field("title", "string", "Title", { sampleValue: "URL Title" }),
    ],
  }),
  builtinSchema({
    id: "maltego.Person",
    displayName: "Person",
    displayNamePlural: "People",
    description: "Entity representing a human",
    category: "Personal",
    largeIconResource: "Person",
    allowedRoot: true,
    conversionOrder: 50,
    baseEntities: [],
    primaryProperty: "person.fullname",
    converter: {
      regex:
        "(\\p{Lu}{1,15}\\p{Ll}{0,15}) (\\p{Lu}{0,15}\\p{Ll}{0,15} *\\p{Lu}{0,15}\\p{Ll}{0,15} *\\p{Lu}{0,15}\\p{Ll}{0,15})",
      regexGroups: ["person.firstnames", "person.lastname"],
    },
    fields: [
      field("person.fullname", "string", "Full Name", {
        evaluator: "maltego.replace",
        defaultValue:
          "$trim($property(person.firstnames) $property(person.lastname))",
        sampleValue: "John Doe",
      }),
      field("person.firstnames", "string", "First Names", {
        sampleValue: "John",
      }),
      field("person.lastname", "string", "Surname", { sampleValue: "Doe" }),
    ],
  }),
  builtinSchema({
    id: "maltego.EmailAddress",
    displayName: "Email Address",
    displayNamePlural: "Email Addresses",
    description: "An email mailbox to which email messages may be delivered",
    category: "Personal",
    largeIconResource: "Email Address",
    allowedRoot: true,
    conversionOrder: 80,
    baseEntities: [],
    primaryProperty: "email",
    fields: [
      field("email", "string", "Email Address", {
        sampleValue: "info@paterva.com",
      }),
    ],
  }),
  builtinSchema({
    id: "maltego.PhoneNumber",
    displayName: "Phone Number",
    displayNamePlural: "Phone Numbers",
    description: "A telephone number",
    category: "Personal",
    largeIconResource: "Phone",
    allowedRoot: true,
    conversionOrder: 110,
    baseEntities: [],
    primaryProperty: "phonenumber",
    converter: {
      regex:
        "(\\+\\d{1,3})??[\\-\\ ]??([\\(]?\\d{1,3}[\\)]?)??[\\-\\ ]?(\\d{3,4})[\\-\\ ]?(\\d{3,4})$",
      regexGroups: [
        "phonenumber.countrycode",
        "phonenumber.citycode",
        "phonenumber.areacode",
        "phonenumber.lastnumbers",
      ],
    },
    fields: [
      field("phonenumber", "string", "Phone Number", {
        evaluator: "maltego.replace",
        defaultValue:
          "$trim($property(phonenumber.countrycode) $property(phonenumber.citycode) $property(phonenumber.areacode) $property(phonenumber.lastnumbers))",
        sampleValue: "+27 12 667 0000",
      }),
      field("phonenumber.countrycode", "string", "Country Code", {
        sampleValue: "27",
      }),
      field("phonenumber.citycode", "string", "City Code", {
        sampleValue: "12",
      }),
      field("phonenumber.areacode", "string", "Area Code", {
        sampleValue: "667",
      }),
      field("phonenumber.lastnumbers", "string", "Last Digits", {
        sampleValue: "0000",
      }),
    ],
  }),
  builtinSchema({
    id: "maltego.Company",
    displayName: "Company",
    displayNamePlural: "Companies",
    description: "A business organization",
    category: "Groups",
    largeIconResource: "Company",
    allowedRoot: true,
    conversionOrder: 2147483647,
    baseEntities: ["maltego.Organization"],
    primaryProperty: "title",
    fields: [
      field("title", "string", "Name", {
        description: "Name of the company",
        sampleValue: "Paterva",
      }),
    ],
  }),
  builtinSchema({
    id: "maltego.Organization",
    displayName: "Organization",
    displayNamePlural: "Organizations",
    description: "A social group which distributes tasks for a collective goal",
    category: "Groups",
    largeIconResource: "Organization",
    allowedRoot: true,
    conversionOrder: 2147483647,
    baseEntities: [],
    primaryProperty: "title",
    fields: [
      field("title", "string", "Name", {
        description: "Name of the organization",
        sampleValue: "United Nations",
      }),
    ],
  }),
  builtinSchema({
    id: "maltego.Location",
    displayName: "Location",
    displayNamePlural: "Locations",
    description: "A location on Mother Earth",
    category: "Locations",
    largeIconResource: "Location",
    allowedRoot: true,
    conversionOrder: 2147483647,
    baseEntities: [],
    primaryProperty: "location.name",
    fields: [
      field("location.name", "string", "Name", {
        evaluator: "maltego.replace",
        defaultValue: "$trim($property(city), $property(country))",
        sampleValue: "Pretoria, South Africa",
      }),
      field("country", "string", "Country", { sampleValue: "South Africa" }),
      field("city", "string", "City", { sampleValue: "Pretoria" }),
      field("streetaddress", "string", "Street Address"),
      field("location.area", "string", "Area"),
      field("location.areacode", "string", "Area Code"),
      field("countrycode", "string", "Country Code", { sampleValue: "ZA" }),
      field("longitude", "float", "Longitude"),
      field("latitude", "float", "Latitude"),
    ],
    overlays: [
      { propertyName: "countrycode", position: "SW", type: "image" },
    ],
  }),
  builtinSchema({
    id: "maltego.Phrase",
    displayName: "Phrase",
    displayNamePlural: "Phrases",
    description: "Any text or part thereof",
    category: "Personal",
    largeIconResource: "Phrase",
    allowedRoot: true,
    conversionOrder: 10000,
    baseEntities: [],
    primaryProperty: "text",
    converter: { regex: ".*" },
    fields: [
      field("text", "string", "Text", { sampleValue: "Some phrase" }),
    ],
  }),
  builtinSchema({
    id: "maltego.Alias",
    displayName: "Alias",
    displayNamePlural: "Aliases",
    description: "An alias for a person",
    category: "Personal",
    largeIconResource: "Alias",
    allowedRoot: true,
    conversionOrder: 2147483647,
    baseEntities: [],
    primaryProperty: "alias",
    fields: [
      field("alias", "string", "Alias", {
        description: "An Alias for a person",
        sampleValue: "Mr. T",
      }),
    ],
  }),
  builtinSchema({
    id: "maltego.Hash",
    displayName: "Hash",
    displayNamePlural: "Hashes",
    description: "A cryptographic hash value (MD5, SHA-1, SHA-256, etc.)",
    category: "Malware",
    largeIconResource: "Hash",
    allowedRoot: true,
    conversionOrder: 2147483647,
    baseEntities: [],
    primaryProperty: "hash",
    fields: [
      field("hash", "string", "Hash", {
        sampleValue: "d41d8cd98f00b204e9800998ecf8427e",
      }),
      field("hash.type", "string", "Hash Type", { sampleValue: "MD5" }),
    ],
  }),
  builtinSchema({
    id: "maltego.Port",
    displayName: "Port",
    displayNamePlural: "Ports",
    description: "A TCP/UDP network port",
    category: "Penetration Testing",
    largeIconResource: "Port",
    allowedRoot: true,
    conversionOrder: 2147483647,
    baseEntities: [],
    primaryProperty: "port.number",
    fields: [
      field("port.number", "int", "Port number", { defaultValue: "80" }),
    ],
  }),
  builtinSchema({
    id: "maltego.Service",
    displayName: "Service",
    displayNamePlural: "Services",
    description: "Network service (port and banner combination)",
    category: "Penetration Testing",
    largeIconResource: "Service",
    allowedRoot: true,
    conversionOrder: 2147483647,
    baseEntities: [],
    primaryProperty: "service.name",
    fields: [
      field("service.name", "string", "Description", {
        defaultValue: "80/Apache 9",
      }),
      field("port.number", "int", "Port", { defaultValue: "80" }),
      field("banner.text", "string", "Service banner", {
        defaultValue: "Apache 9",
      }),
    ],
  }),
  builtinSchema({
    id: "maltego.Document",
    displayName: "Document",
    displayNamePlural: "Documents",
    description: "A document on the Internet",
    category: "Personal",
    largeIconResource: "Document",
    allowedRoot: true,
    conversionOrder: 2147483647,
    baseEntities: [],
    primaryProperty: "url",
    displayValueProperty: "title",
    fields: [
      field("title", "string", "Title", { sampleValue: "Some Document" }),
      field("document.meta-data", "string", "Meta-Data"),
      field("url", "url", "URL", { sampleValue: "https://example.com/doc.pdf" }),
    ],
  }),
  builtinSchema({
    id: "maltego.File",
    displayName: "File",
    displayNamePlural: "Files",
    description: "A file stored internally in the graph",
    category: "Personal",
    largeIconResource: "File",
    allowedRoot: false,
    conversionOrder: 2147483647,
    baseEntities: [],
    primaryProperty: "description",
    fields: [
      field("source", "url", "Source"),
      field("description", "string", "Description", { sampleValue: "File" }),
    ],
  }),
  builtinSchema({
    id: "maltego.Affiliation",
    displayName: "Affiliation",
    displayNamePlural: "Affiliations",
    description: "Membership of a social network",
    category: "Social Network",
    largeIconResource: "Facebook",
    allowedRoot: false,
    conversionOrder: 2147483647,
    baseEntities: [],
    primaryProperty: "person.name",
    fields: [
      field("person.name", "string", "Name", {
        sampleValue: "Mark Zuckerberg",
      }),
      field("affiliation.network", "string", "Network", { readonly: true }),
      field("affiliation.uid", "string", "UID"),
      field("affiliation.profile-url", "string", "Profile URL"),
    ],
  }),
];

const BUILTIN_MAP = new Map<string, MaltegoEntitySchema>(
  BUILTIN_ENTITY_SCHEMAS.map((s) => [s.id, s])
);

// ── Catalog & Safe Custom `.entity` XML Scanning ──────────────────────────────

const MAX_ENTITY_SCAN_FILES = 2000;
const MAX_ENTITY_SCAN_DEPTH = 6;
const MAX_ENTITY_FILE_BYTES = 1024 * 1024;
const FIELD_TYPE_SET = new Set<string>(MALTEGO_FIELD_TYPES);
const CONTROL_EXCEPT_WS_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/;

export function isValidFieldType(value: string): value is MaltegoFieldType {
  return FIELD_TYPE_SET.has(value);
}

function normalizeFieldType(rawType: string | undefined): MaltegoFieldType {
  if (!rawType) return "string";
  const lower = rawType.trim().toLowerCase();
  if (isValidFieldType(lower)) return lower;
  return "string";
}

function parseBooleanAttr(
  raw: string | undefined,
  defaultValue: boolean
): boolean {
  if (raw === undefined) return defaultValue;
  const lower = raw.trim().toLowerCase();
  if (lower === "true") return true;
  if (lower === "false") return false;
  return defaultValue;
}

function isPlainXmlTextBuffer(buf: Buffer): { ok: true; text: string } | { ok: false; reason: string } {
  if (buf.length === 0) {
    return { ok: false, reason: "Empty file" };
  }
  if (buf.length > MAX_ENTITY_FILE_BYTES) {
    return {
      ok: false,
      reason: `File exceeds ${MAX_ENTITY_FILE_BYTES} byte limit`,
    };
  }
  if (buf.includes(0)) {
    return { ok: false, reason: "Binary / non-XML content (contains NUL byte)" };
  }
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(buf);
  } catch {
    return { ok: false, reason: "Binary / non-UTF-8 encoded file" };
  }
  const stripped = text.startsWith("\uFEFF") ? text.slice(1) : text;
  if (CONTROL_EXCEPT_WS_RE.test(stripped)) {
    return {
      ok: false,
      reason: "Binary / non-XML content (control characters detected)",
    };
  }
  if (!stripped.trimStart().startsWith("<")) {
    return { ok: false, reason: "Does not start with an XML tag" };
  }
  return { ok: true, text };
}

/** Parse a Maltego `.entity` XML definition into a MaltegoEntitySchema. */
export function parseEntityDefinitionXml(
  xml: string,
  options: { category?: string; filePath?: string } = {}
): MaltegoEntitySchema {
  const doc = parseXml(xml);
  const root = doc.root;
  if (root.name !== "MaltegoEntity") {
    throw new Error(
      `Expected <MaltegoEntity> root element in .entity definition, got <${root.name}>`
    );
  }

  const id = assertSafeId(root.attributes["id"], "MaltegoEntity id");
  const displayName =
    root.attributes["displayName"]?.trim() || id;
  const displayNamePlural =
    root.attributes["displayNamePlural"]?.trim() || `${displayName}s`;
  const description = root.attributes["description"] ?? "";
  const largeIconResource =
    root.attributes["largeIconResource"]?.trim() || "Generic";
  const allowedRoot = parseBooleanAttr(root.attributes["allowedRoot"], true);
  const rawOrder = root.attributes["conversionOrder"];
  const parsedOrder = rawOrder ? Number.parseInt(rawOrder, 10) : 2147483647;
  const conversionOrder = Number.isFinite(parsedOrder)
    ? parsedOrder
    : 2147483647;

  const baseEntities: string[] = [];
  const baseEntitiesEl = findChildElement(root, "BaseEntities");
  if (baseEntitiesEl) {
    for (const baseEl of findChildElements(baseEntitiesEl, "BaseEntity")) {
      const baseId = getElementText(baseEl).trim();
      if (baseId) {
        baseEntities.push(assertSafeId(baseId, "BaseEntity"));
      }
    }
  }

  let converter: MaltegoEntityConverterSchema | undefined;
  const converterEl = findChildElement(root, "Converter");
  if (converterEl) {
    const valEl = findChildElement(converterEl, "Value");
    const regex = valEl ? getElementText(valEl) : "";
    const regexGroupsEl = findChildElement(converterEl, "RegexGroups");
    const regexGroups: string[] = [];
    if (regexGroupsEl) {
      for (const grp of findChildElements(regexGroupsEl, "RegexGroup")) {
        const prop = grp.attributes["property"]?.trim();
        if (prop) regexGroups.push(prop);
      }
    }
    if (regex || regexGroups.length > 0) {
      converter =
        regexGroups.length > 0 ? { regex, regexGroups } : { regex };
    }
  }

  const propsEl = findChildElement(root, "Properties");
  const fields: MaltegoEntityFieldSchema[] = [];
  if (propsEl) {
    const fieldsEl = findChildElement(propsEl, "Fields");
    if (fieldsEl) {
      for (const fEl of findChildElements(fieldsEl, "Field")) {
        const name = assertSafeId(fEl.attributes["name"], "Field name");
        const fieldType = normalizeFieldType(fEl.attributes["type"]);
        const fDisplayName = fEl.attributes["displayName"]?.trim() || name;
        const fDesc = fEl.attributes["description"];
        const nullable = parseBooleanAttr(fEl.attributes["nullable"], true);
        const hidden = parseBooleanAttr(fEl.attributes["hidden"], false);
        const readonly = parseBooleanAttr(fEl.attributes["readonly"], false);
        const evaluator = fEl.attributes["evaluator"];
        const sampleEl = findChildElement(fEl, "SampleValue");
        const defaultEl = findChildElement(fEl, "DefaultValue");

        const entry: MaltegoEntityFieldSchema = {
          name,
          type: fieldType,
          displayName: fDisplayName,
          nullable,
          hidden,
          readonly,
        };
        if (fDesc !== undefined) entry.description = fDesc;
        if (evaluator !== undefined) entry.evaluator = evaluator;
        if (sampleEl) entry.sampleValue = getElementText(sampleEl);
        if (defaultEl) entry.defaultValue = getElementText(defaultEl);
        fields.push(entry);
      }
    }
  }

  const primaryProperty =
    propsEl?.attributes["value"]?.trim() || fields[0]?.name || "value";
  const displayValueProperty = propsEl?.attributes["displayValue"]?.trim();

  const overlaysEl = findChildElement(root, "Overlays");
  const overlays: MaltegoEntityOverlaySchema[] = [];
  if (overlaysEl) {
    for (const ov of findChildElements(overlaysEl, "Overlay")) {
      const propertyName = ov.attributes["propertyName"]?.trim();
      if (propertyName) {
        overlays.push({
          propertyName,
          position: ov.attributes["position"]?.trim() || "SW",
          type: ov.attributes["type"]?.trim() || "image",
        });
      }
    }
  }

  const schema: MaltegoEntitySchema = {
    id,
    displayName,
    displayNamePlural,
    description,
    category: options.category?.trim() || root.attributes["category"]?.trim() || "Custom",
    largeIconResource,
    allowedRoot,
    conversionOrder,
    baseEntities,
    primaryProperty,
    fields,
    source: "custom",
  };
  if (displayValueProperty) schema.displayValueProperty = displayValueProperty;
  if (converter) schema.converter = converter;
  if (overlays.length > 0) schema.overlays = overlays;
  if (options.filePath) schema.filePath = options.filePath;
  return schema;
}

/**
 * Recursively scan a directory for plain-XML `.entity` files.
 * Binary/encrypted `.entity` files (such as Maltego Hub cache files) and
 * malformed XML files are skipped gracefully with structured warnings.
 */
export async function scanCustomEntitiesDir(
  dirPath: string
): Promise<CustomEntityScanResult> {
  const safeDir = assertSafePath(dirPath, { fieldName: "customDir" });
  const resolvedRoot = path.resolve(safeDir);
  const stat = await fsp.stat(resolvedRoot).catch(() => null);
  if (!stat || !stat.isDirectory()) {
    throw new Error(`Entity directory does not exist or is not a directory: ${resolvedRoot}`);
  }

  const schemas: MaltegoEntitySchema[] = [];
  const warnings: EntityScanWarning[] = [];
  let visitedFiles = 0;

  const walk = async (currentDir: string, depth: number): Promise<void> => {
    if (depth > MAX_ENTITY_SCAN_DEPTH || visitedFiles >= MAX_ENTITY_SCAN_FILES) {
      return;
    }
    const entries = await fsp.readdir(currentDir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (visitedFiles >= MAX_ENTITY_SCAN_FILES) {
        warnings.push({
          file: currentDir,
          reason: `Reached maximum scan limit (${MAX_ENTITY_SCAN_FILES} files)`,
        });
        break;
      }

      const fullPath = path.join(currentDir, entry.name);
      if (entry.isSymbolicLink()) {
        warnings.push({
          file: fullPath,
          reason: "Skipped symbolic link",
        });
        continue;
      }

      if (entry.isDirectory()) {
        await walk(fullPath, depth + 1);
        continue;
      }

      if (!entry.isFile() || !entry.name.toLowerCase().endsWith(".entity")) {
        continue;
      }

      visitedFiles += 1;
      try {
        const buf = await fsp.readFile(fullPath);
        const textCheck = isPlainXmlTextBuffer(buf);
        if (!textCheck.ok) {
          warnings.push({ file: fullPath, reason: textCheck.reason });
          continue;
        }
        const relDir = path.relative(resolvedRoot, path.dirname(fullPath));
        const category =
          relDir && relDir !== "."
            ? relDir.split(path.sep)[0] || "Custom"
            : "Custom";
        const schema = parseEntityDefinitionXml(textCheck.text, {
          category,
          filePath: fullPath,
        });
        schemas.push(schema);
      } catch (err) {
        warnings.push({
          file: fullPath,
          reason: err instanceof Error ? err.message : String(err),
        });
      }
    }
  };

  await walk(resolvedRoot, 0);
  return { directory: resolvedRoot, schemas, warnings };
}

async function loadCatalog(options: {
  customDir?: string;
  includeLocalEntities?: boolean;
  maltegoHome?: string;
}): Promise<{
  map: Map<string, MaltegoEntitySchema>;
  warnings: EntityScanWarning[];
}> {
  const map = new Map<string, MaltegoEntitySchema>(BUILTIN_MAP);
  const warnings: EntityScanWarning[] = [];

  if (options.includeLocalEntities && options.maltegoHome) {
    const localEntitiesDir = path.join(
      options.maltegoHome,
      "config",
      "Maltego",
      "Entities"
    );
    if (fs.existsSync(localEntitiesDir)) {
      try {
        const scan = await scanCustomEntitiesDir(localEntitiesDir);
        warnings.push(...scan.warnings);
        for (const s of scan.schemas) {
          if (!map.has(s.id)) {
            map.set(s.id, s);
          }
        }
      } catch (err) {
        warnings.push({
          file: localEntitiesDir,
          reason: err instanceof Error ? err.message : String(err),
        });
      }
    }
  }

  if (options.customDir) {
    const scan = await scanCustomEntitiesDir(options.customDir);
    warnings.push(...scan.warnings);
    for (const s of scan.schemas) {
      map.set(s.id, s);
    }
  }

  return { map, warnings };
}

export async function getEntitySchema(
  typeId: string,
  options: {
    customDir?: string;
    includeLocalEntities?: boolean;
    maltegoHome?: string;
  } = {}
): Promise<{ schema: MaltegoEntitySchema; warnings: EntityScanWarning[] }> {
  const safeId = assertSafeId(typeId, "type");
  const { map, warnings } = await loadCatalog(options);
  const schema = map.get(safeId);
  if (!schema) {
    throw new Error(
      `Unknown Maltego entity type "${safeId}". Use entity_list_types to inspect available types.`
    );
  }
  return { schema, warnings };
}

export function resolveEntityInheritance(
  schema: MaltegoEntitySchema,
  catalog: ReadonlyMap<string, MaltegoEntitySchema>
): {
  inheritanceChain: string[];
  resolvedFields: MaltegoEntityResolvedField[];
} {
  const inheritanceChain: string[] = [];
  const visited = new Set<string>([schema.id]);
  const queue = [...schema.baseEntities];

  while (queue.length > 0) {
    const baseId = queue.shift()!;
    if (visited.has(baseId)) continue;
    visited.add(baseId);
    inheritanceChain.push(baseId);
    const baseSchema = catalog.get(baseId);
    if (baseSchema) {
      for (const parent of baseSchema.baseEntities) {
        if (!visited.has(parent)) {
          queue.push(parent);
        }
      }
    }
  }

  const fieldMap = new Map<string, MaltegoEntityResolvedField>();
  // Apply ancestors farthest-first (reverse BFS order) so closer/own fields win.
  for (let i = inheritanceChain.length - 1; i >= 0; i--) {
    const baseId = inheritanceChain[i]!;
    const baseSchema = catalog.get(baseId);
    if (!baseSchema) continue;
    for (const f of baseSchema.fields) {
      fieldMap.set(f.name, { ...f, inheritedFrom: baseId });
    }
  }
  for (const f of schema.fields) {
    fieldMap.set(f.name, { ...f });
  }

  return {
    inheritanceChain,
    resolvedFields: [...fieldMap.values()],
  };
}

// ── Field & Primary Value Validation ──────────────────────────────────────────

function ipv4ToInt(ip: string): number {
  const parts = ip.split(".").map((p) => Number(p));
  return (
    (((parts[0] ?? 0) << 24) >>> 0) +
    ((parts[1] ?? 0) << 16) +
    ((parts[2] ?? 0) << 8) +
    (parts[3] ?? 0)
  ) >>> 0;
}

function isValidIsoCalendarDate(dateStr: string): boolean {
  const match = /^([0-9]{4})-([0-9]{2})-([0-9]{2})$/.exec(dateStr);
  if (!match) return false;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  const dt = new Date(Date.UTC(year, month - 1, day));
  return (
    dt.getUTCFullYear() === year &&
    dt.getUTCMonth() === month - 1 &&
    dt.getUTCDate() === day
  );
}

/** Validate and normalize a Maltego typed field value into its canonical string form. */
export function validateEntityFieldValue(
  fieldName: string,
  fieldType: MaltegoFieldType,
  rawValue: unknown
): string {
  if (rawValue === null || rawValue === undefined) {
    throw new Error(`Invalid field "${fieldName}": value must not be null or undefined.`);
  }

  switch (fieldType) {
    case "string": {
      const str =
        typeof rawValue === "string"
          ? rawValue
          : typeof rawValue === "number" || typeof rawValue === "boolean"
            ? String(rawValue)
            : null;
      if (str === null) {
        throw new Error(`Invalid string field "${fieldName}": expected a string.`);
      }
      if (CONTROL_EXCEPT_WS_RE.test(str)) {
        throw new Error(
          `Invalid string field "${fieldName}": contains disallowed control characters.`
        );
      }
      return str;
    }

    case "boolean": {
      if (typeof rawValue === "boolean") return String(rawValue);
      if (typeof rawValue === "string") {
        const lower = rawValue.trim().toLowerCase();
        if (lower === "true" || lower === "false") return lower;
      }
      throw new Error(
        `Invalid boolean field "${fieldName}" (${String(rawValue)}): expected true or false.`
      );
    }

    case "int": {
      let num: number;
      if (typeof rawValue === "number") {
        num = rawValue;
      } else if (typeof rawValue === "string" && /^-?[0-9]+$/.test(rawValue.trim())) {
        num = Number(rawValue.trim());
      } else {
        throw new Error(
          `Invalid int field "${fieldName}" (${String(rawValue)}): expected an integer.`
        );
      }
      if (!Number.isSafeInteger(num)) {
        throw new Error(
          `Invalid int field "${fieldName}" (${String(rawValue)}): out of safe integer range.`
        );
      }
      return String(num);
    }

    case "int[]": {
      let items: number[];
      if (Array.isArray(rawValue)) {
        items = rawValue.map((item, idx) => {
          const parsed = validateEntityFieldValue(`${fieldName}[${idx}]`, "int", item);
          return Number(parsed);
        });
      } else if (typeof rawValue === "string") {
        const trimmed = rawValue.trim();
        if (!trimmed) {
          throw new Error(`Invalid int[] field "${fieldName}": must not be empty.`);
        }
        items = trimmed.split(",").map((part, idx) => {
          const parsed = validateEntityFieldValue(
            `${fieldName}[${idx}]`,
            "int",
            part.trim()
          );
          return Number(parsed);
        });
      } else {
        throw new Error(
          `Invalid int[] field "${fieldName}": expected an array of integers or comma-separated integers.`
        );
      }
      if (items.length === 0) {
        throw new Error(`Invalid int[] field "${fieldName}": must contain at least one integer.`);
      }
      return items.join(",");
    }

    case "float": {
      let num: number;
      if (typeof rawValue === "number") {
        num = rawValue;
      } else if (typeof rawValue === "string" && rawValue.trim() !== "") {
        num = Number(rawValue.trim());
      } else {
        throw new Error(
          `Invalid float field "${fieldName}" (${String(rawValue)}): expected a finite number.`
        );
      }
      if (!Number.isFinite(num)) {
        throw new Error(
          `Invalid float field "${fieldName}" (${String(rawValue)}): expected a finite number.`
        );
      }
      return String(num);
    }

    case "date": {
      const str = assertNonEmptyString(rawValue, fieldName, 64);
      if (!isValidIsoCalendarDate(str)) {
        throw new Error(
          `Invalid date field "${fieldName}" ("${str}"): expected valid YYYY-MM-DD date.`
        );
      }
      return str;
    }

    case "datetime": {
      const str = assertNonEmptyString(rawValue, fieldName, 64);
      if (
        !/^[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]+)?)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?$/.test(
          str
        ) ||
        !Number.isFinite(Date.parse(str.replace(" ", "T")))
      ) {
        throw new Error(
          `Invalid datetime field "${fieldName}" ("${str}"): expected valid ISO-8601 datetime.`
        );
      }
      return str;
    }

    case "timespan": {
      if (typeof rawValue === "number") {
        if (!Number.isFinite(rawValue) || rawValue < 0) {
          throw new Error(
            `Invalid timespan field "${fieldName}" (${String(rawValue)}): must be >= 0.`
          );
        }
        return String(rawValue);
      }
      const str = assertNonEmptyString(rawValue, fieldName, 64);
      const validPattern =
        /^[0-9]+(?:\.[0-9]+)?$/.test(str) ||
        /^[0-9]+:[0-5][0-9]:[0-5][0-9](?:\.[0-9]+)?$/.test(str) ||
        /^P(?:[0-9]+Y)?(?:[0-9]+M)?(?:[0-9]+D)?(?:T(?:[0-9]+H)?(?:[0-9]+M)?(?:[0-9]+(?:\.[0-9]+)?S)?)?$/.test(
          str
        );
      if (!validPattern || str === "P" || str === "PT") {
        throw new Error(
          `Invalid timespan field "${fieldName}" ("${str}"): expected milliseconds, HH:MM:SS, or ISO-8601 duration.`
        );
      }
      return str;
    }

    case "url": {
      return assertValidHttpUrl(rawValue, fieldName);
    }
  }
}

/** Validate and normalize the primary value of a Maltego entity according to its type. */
export function validatePrimaryEntityValue(
  typeId: string,
  rawValue: unknown,
  schema?: MaltegoEntitySchema
): string {
  const stringVal =
    typeof rawValue === "number" || typeof rawValue === "boolean"
      ? String(rawValue)
      : assertNonEmptyString(rawValue, "value", 16384);

  switch (typeId) {
    case "maltego.Domain":
    case "maltego.DNSName":
    case "maltego.MXRecord":
    case "maltego.NSRecord":
      return assertValidDomain(stringVal, "value");

    case "maltego.Website": {
      const colonIdx = stringVal.indexOf(":");
      if (colonIdx !== -1 && !stringVal.includes("/")) {
        const host = stringVal.slice(0, colonIdx);
        const portRaw = stringVal.slice(colonIdx + 1);
        const validHost = assertValidDomain(host, "value host");
        const portNum = Number.parseInt(portRaw, 10);
        if (!/^[0-9]+$/.test(portRaw)) {
          throw new Error(`Invalid website port ("${portRaw}") in "${stringVal}".`);
        }
        assertValidPort(portNum, "value port");
        return `${validHost}:${portNum}`;
      }
      return assertValidDomain(stringVal, "value");
    }

    case "maltego.IPv4Address":
      return assertValidIpv4(stringVal, "value");

    case "maltego.Netblock": {
      if (stringVal.includes("-")) {
        const parts = stringVal.split("-");
        if (parts.length !== 2) {
          throw new Error(
            `Invalid netblock range ("${stringVal}"): expected "<start>-<end>".`
          );
        }
        const startIp = assertValidIpv4(parts[0], "netblock start");
        const endIp = assertValidIpv4(parts[1], "netblock end");
        if (ipv4ToInt(startIp) > ipv4ToInt(endIp)) {
          throw new Error(
            `Invalid netblock range ("${stringVal}"): start IP must be <= end IP.`
          );
        }
        return `${startIp}-${endIp}`;
      }
      if (stringVal.includes("/")) {
        const parts = stringVal.split("/");
        if (parts.length !== 2 || !/^[0-9]{1,2}$/.test(parts[1] ?? "")) {
          throw new Error(
            `Invalid netblock CIDR ("${stringVal}"): expected "<ipv4>/<0-32>".`
          );
        }
        const ip = assertValidIpv4(parts[0], "netblock ip");
        const prefix = Number(parts[1]);
        if (prefix < 0 || prefix > 32) {
          throw new Error(
            `Invalid netblock prefix ("/${prefix}"): must be between 0 and 32.`
          );
        }
        return `${ip}/${prefix}`;
      }
      throw new Error(
        `Invalid netblock ("${stringVal}"): expected "<start>-<end>" or "<ipv4>/<prefix>".`
      );
    }

    case "maltego.AS": {
      const stripped = stringVal.toUpperCase().startsWith("AS")
        ? stringVal.slice(2).trim()
        : stringVal;
      if (!/^[0-9]+$/.test(stripped)) {
        throw new Error(
          `Invalid AS number ("${stringVal}"): expected digits (or "AS<digits>").`
        );
      }
      const asn = Number(stripped);
      if (!Number.isSafeInteger(asn) || asn < 1 || asn > 4294967295) {
        throw new Error(
          `Invalid AS number ("${stringVal}"): must be between 1 and 4294967295.`
        );
      }
      return String(asn);
    }

    case "maltego.EmailAddress":
      return assertValidEmail(stringVal, "value");

    case "maltego.URL":
    case "maltego.Document":
      return assertValidHttpUrl(stringVal, "value");

    case "maltego.Port": {
      if (!/^[0-9]+$/.test(stringVal)) {
        throw new Error(`Invalid port ("${stringVal}"): expected integer 1-65535.`);
      }
      const port = assertValidPort(Number(stringVal), "value");
      return String(port);
    }

    case "maltego.Hash": {
      if (/\s/.test(stringVal)) {
        throw new Error(`Invalid hash ("${stringVal}"): must not contain whitespace.`);
      }
      return stringVal;
    }

    default: {
      if (schema) {
        const primaryField = schema.fields.find(
          (f) => f.name === schema.primaryProperty
        );
        if (primaryField) {
          return validateEntityFieldValue("value", primaryField.type, stringVal);
        }
      }
      return stringVal;
    }
  }
}

// ── Entity Builder & XML Serializers ──────────────────────────────────────────

function normalizePropertiesInput(
  rawProps: Record<string, unknown> | MaltegoPropertyInput[] | undefined,
  fieldSchemaMap: ReadonlyMap<string, MaltegoEntityResolvedField>,
  strictFields: boolean
): MaltegoProperty[] {
  if (rawProps === undefined) return [];

  const entries: MaltegoPropertyInput[] = Array.isArray(rawProps)
    ? rawProps
    : Object.entries(rawProps).map(([name, value]) => ({ name, value }));

  const seen = new Set<string>();
  const result: MaltegoProperty[] = [];

  for (const item of entries) {
    const propName = assertSafeId(item.name, "property name");
    if (seen.has(propName)) {
      throw new Error(`Duplicate property "${propName}" in entity properties.`);
    }
    seen.add(propName);

    const schemaField = fieldSchemaMap.get(propName);
    if (!schemaField && strictFields) {
      throw new Error(
        `Unknown property "${propName}" for entity schema (strictFields=true).`
      );
    }

    const declaredType = item.type
      ? normalizeFieldType(item.type)
      : schemaField?.type ?? "string";

    if (item.type && !isValidFieldType(item.type.trim().toLowerCase())) {
      throw new Error(
        `Invalid property type "${item.type}" for "${propName}". Allowed: ${MALTEGO_FIELD_TYPES.join(", ")}.`
      );
    }

    const validatedValue = validateEntityFieldValue(
      propName,
      declaredType,
      item.value
    );

    let matchingRule: MaltegoMatchingRule | undefined;
    if (item.matchingRule !== undefined) {
      if (item.matchingRule !== "strict" && item.matchingRule !== "loose") {
        throw new Error(
          `Invalid matchingRule "${String(item.matchingRule)}" for "${propName}": expected "strict" or "loose".`
        );
      }
      matchingRule = item.matchingRule;
    }

    const prop: MaltegoProperty = {
      name: propName,
      type: declaredType,
      value: validatedValue,
    };
    const displayName = item.displayName?.trim() || schemaField?.displayName;
    if (displayName) prop.displayName = displayName;
    if (matchingRule) prop.matchingRule = matchingRule;
    result.push(prop);
  }

  return result;
}

/** Validate inputs and construct a canonical MaltegoEntity object. */
export function buildEntityInstance(
  input: BuildEntityInput,
  catalog: ReadonlyMap<string, MaltegoEntitySchema> = BUILTIN_MAP
): { entity: MaltegoEntity; schema?: MaltegoEntitySchema } {
  const typeId = assertSafeId(input.type, "type");
  const schema = catalog.get(typeId);
  if (!schema && !input.allowUnknownType) {
    throw new Error(
      `Unknown Maltego entity type "${typeId}". Pass customDir or allowUnknownType=true for unregistered types.`
    );
  }

  const normalizedValue = validatePrimaryEntityValue(typeId, input.value, schema);

  const fieldSchemaMap = new Map<string, MaltegoEntityResolvedField>();
  if (schema) {
    const { resolvedFields } = resolveEntityInheritance(schema, catalog);
    for (const f of resolvedFields) {
      fieldSchemaMap.set(f.name, f);
    }
  }

  const properties = normalizePropertiesInput(
    input.properties,
    fieldSchemaMap,
    input.strictFields ?? false
  );

  const entity: MaltegoEntity = {
    type: typeId,
    value: normalizedValue,
    properties,
  };

  if (input.id !== undefined) {
    entity.id = assertSafeId(input.id, "id");
  }
  if (input.weight !== undefined) {
    entity.weight = assertNonNegativeInt(input.weight, "weight");
  }
  if (input.iconUrl !== undefined) {
    entity.iconUrl = assertValidHttpUrl(input.iconUrl, "iconUrl");
  }
  if (input.bookmark !== undefined) {
    if (
      typeof input.bookmark !== "number" ||
      !Number.isInteger(input.bookmark) ||
      input.bookmark < -1 ||
      input.bookmark > 10
    ) {
      throw new Error(
        `Invalid bookmark (${String(input.bookmark)}): must be an integer between -1 and 10.`
      );
    }
    entity.bookmark = input.bookmark;
  }
  if (input.notes !== undefined) {
    if (typeof input.notes !== "string" || CONTROL_EXCEPT_WS_RE.test(input.notes)) {
      throw new Error("Invalid notes: expected a string without control characters.");
    }
    entity.notes = input.notes;
  }
  if (input.position !== undefined) {
    const pos = input.position;
    if (
      typeof pos !== "object" ||
      pos === null ||
      typeof pos.x !== "number" ||
      typeof pos.y !== "number" ||
      !Number.isFinite(pos.x) ||
      !Number.isFinite(pos.y)
    ) {
      throw new Error("Invalid position: expected { x: number, y: number } with finite numbers.");
    }
    const cleanPos: MaltegoPosition = { x: pos.x, y: pos.y };
    entity.position = cleanPos;
  }
  if (input.displayInformation !== undefined) {
    if (!Array.isArray(input.displayInformation)) {
      throw new Error("Invalid displayInformation: expected an array.");
    }
    const entries: MaltegoDisplayInfoEntry[] = input.displayInformation.map(
      (entry, idx) => {
        if (typeof entry !== "object" || entry === null) {
          throw new Error(`Invalid displayInformation[${idx}]: expected an object.`);
        }
        const name = assertNonEmptyString(
          entry.name,
          `displayInformation[${idx}].name`
        );
        if (typeof entry.content !== "string") {
          throw new Error(
            `Invalid displayInformation[${idx}].content: expected a string.`
          );
        }
        return { name, content: entry.content };
      }
    );
    entity.displayInformation = entries;
  }

  return schema ? { entity, schema } : { entity };
}

/** Serialize a MaltegoEntity into Maltego Transform `<Entity>` XML. */
export function serializeTransformEntityXml(
  entity: MaltegoEntity,
  schema?: MaltegoEntitySchema,
  options: { indent?: number | string } = {}
): string {
  const children: XmlElement[] = [xmlElement("Value", {}, [entity.value])];

  if (entity.weight !== undefined) {
    children.push(xmlElement("Weight", {}, [String(entity.weight)]));
  }

  if (entity.displayInformation && entity.displayInformation.length > 0) {
    children.push(
      xmlElement(
        "DisplayInformation",
        {},
        entity.displayInformation.map((info) =>
          xmlElement("Label", { Name: info.name, Type: "text/plain" }, [
            info.content,
          ])
        )
      )
    );
  }

  const additionalFields = entity.properties.filter(
    (p) => !(schema && p.name === schema.primaryProperty && p.value === entity.value)
  );

  if (additionalFields.length > 0) {
    children.push(
      xmlElement(
        "AdditionalFields",
        {},
        additionalFields.map((prop) => {
          const attrs: Record<string, string> = { Name: prop.name };
          if (prop.displayName) attrs["DisplayName"] = prop.displayName;
          if (prop.matchingRule) attrs["MatchingRule"] = prop.matchingRule;
          return xmlElement("Field", attrs, [prop.value]);
        })
      )
    );
  }

  if (entity.iconUrl !== undefined) {
    children.push(xmlElement("IconURL", {}, [entity.iconUrl]));
  }

  const root = xmlElement("Entity", { Type: entity.type }, children);
  return buildXml(root, { indent: options.indent ?? 2 });
}

function generateBase36EntityId(): string {
  const num = randomBytes(6).readUIntBE(0, 6);
  return `ent${num.toString(36)}`;
}

/** Serialize a MaltegoEntity into GraphML `<mtg:MaltegoEntity>` XML. */
export function serializeGraphmlEntityXml(
  entity: MaltegoEntity,
  schema?: MaltegoEntitySchema,
  options: { indent?: number | string } = {}
): string {
  const entityId = entity.id ?? generateBase36EntityId();
  const primaryPropName = schema?.primaryProperty ?? "value";
  const schemaFieldMap = new Map<string, MaltegoEntityFieldSchema>(
    (schema?.fields ?? []).map((f) => [f.name, f])
  );

  const propsList: MaltegoProperty[] = [];
  const hasPrimary = entity.properties.some((p) => p.name === primaryPropName);
  if (!hasPrimary) {
    const primaryField = schemaFieldMap.get(primaryPropName);
    propsList.push({
      name: primaryPropName,
      type: primaryField?.type ?? "string",
      value: entity.value,
      ...(primaryField?.displayName
        ? { displayName: primaryField.displayName }
        : {}),
    });
  }
  propsList.push(...entity.properties);

  const propElements = propsList.map((prop) => {
    const sf = schemaFieldMap.get(prop.name);
    const attrs: Record<string, string> = {
      name: prop.name,
      type: prop.type || sf?.type || "string",
      displayName: prop.displayName ?? sf?.displayName ?? prop.name,
      hidden: String(sf?.hidden ?? false),
      nullable: String(sf?.nullable ?? true),
      readonly: String(sf?.readonly ?? false),
    };
    return xmlElement("mtg:Property", attrs, [
      xmlElement("mtg:Value", {}, [prop.value]),
    ]);
  });

  const children: XmlElement[] = [xmlElement("mtg:Properties", {}, propElements)];

  if (entity.notes !== undefined) {
    children.push(
      xmlElement("mtg:Notes", { show: "false" }, [entity.notes])
    );
  }
  if (entity.bookmark !== undefined) {
    children.push(
      xmlElement("mtg:Bookmarks", {}, [String(entity.bookmark)])
    );
  }

  const root = xmlElement(
    "mtg:MaltegoEntity",
    { id: entityId, type: entity.type },
    children
  );
  return buildXml(root, { indent: options.indent ?? 2 });
}

// ── XML Parsing (Transform <Entity>, GraphML <mtg:MaltegoEntity>, .entity) ────

function parseTransformEntityElement(entityEl: XmlElement): MaltegoEntity {
  const typeAttr =
    entityEl.attributes["Type"] ?? entityEl.attributes["type"];
  const type = assertSafeId(typeAttr, "Entity Type");

  const valueEl = findChildElement(entityEl, "Value");
  const value = valueEl ? getElementText(valueEl) : "";

  const entity: MaltegoEntity = {
    type,
    value,
    properties: [],
  };

  const weightEl = findChildElement(entityEl, "Weight");
  if (weightEl) {
    const rawWeight = getElementText(weightEl).trim();
    const w = Number.parseInt(rawWeight, 10);
    if (!Number.isFinite(w) || w < 0) {
      throw new Error(`Invalid <Weight> value "${rawWeight}" in Transform XML.`);
    }
    entity.weight = w;
  }

  const iconEl = findChildElement(entityEl, "IconURL");
  if (iconEl) {
    const iconUrl = getElementText(iconEl).trim();
    if (iconUrl) entity.iconUrl = iconUrl;
  }

  const dispEl = findChildElement(entityEl, "DisplayInformation");
  if (dispEl) {
    const labels = findChildElements(dispEl, "Label");
    if (labels.length > 0) {
      entity.displayInformation = labels.map((lbl) => ({
        name: lbl.attributes["Name"] ?? lbl.attributes["name"] ?? "",
        content: getElementText(lbl),
      }));
    }
  }

  const addFieldsEl = findChildElement(entityEl, "AdditionalFields");
  if (addFieldsEl) {
    for (const fEl of findChildElements(addFieldsEl, "Field")) {
      const name = assertSafeId(
        fEl.attributes["Name"] ?? fEl.attributes["name"],
        "Field Name"
      );
      const prop: MaltegoProperty = {
        name,
        type: fEl.attributes["Type"] ?? fEl.attributes["type"] ?? "string",
        value: getElementText(fEl),
      };
      const displayName =
        fEl.attributes["DisplayName"] ?? fEl.attributes["displayName"];
      if (displayName) prop.displayName = displayName;
      const rule =
        fEl.attributes["MatchingRule"] ?? fEl.attributes["matchingRule"];
      if (rule === "strict" || rule === "loose") prop.matchingRule = rule;
      entity.properties.push(prop);
    }
  }

  return entity;
}

function parseGraphmlEntityElement(
  entityEl: XmlElement,
  catalog: ReadonlyMap<string, MaltegoEntitySchema> = BUILTIN_MAP
): MaltegoEntity {
  const type = assertSafeId(entityEl.attributes["type"], "MaltegoEntity type");
  const idAttr = entityEl.attributes["id"];
  const propsEl =
    findChildElement(entityEl, "mtg:Properties") ??
    findChildElement(entityEl, "Properties");

  const properties: MaltegoProperty[] = [];
  if (propsEl) {
    const propElements = [
      ...findChildElements(propsEl, "mtg:Property"),
      ...findChildElements(propsEl, "Property"),
    ];
    for (const pEl of propElements) {
      const name = assertSafeId(pEl.attributes["name"], "Property name");
      const valEl =
        findChildElement(pEl, "mtg:Value") ?? findChildElement(pEl, "Value");
      const value = valEl ? getElementText(valEl) : getElementText(pEl);
      const prop: MaltegoProperty = {
        name,
        type: pEl.attributes["type"] ?? "string",
        value,
      };
      if (pEl.attributes["displayName"]) {
        prop.displayName = pEl.attributes["displayName"];
      }
      properties.push(prop);
    }
  }

  const schema = catalog.get(type);
  const primaryProp = schema
    ? properties.find((p) => p.name === schema.primaryProperty)
    : properties[0];

  const entity: MaltegoEntity = {
    type,
    value: primaryProp?.value ?? "",
    properties,
  };
  if (idAttr) entity.id = assertSafeId(idAttr, "MaltegoEntity id");

  const notesEl =
    findChildElement(entityEl, "mtg:Notes") ??
    findChildElement(entityEl, "Notes");
  if (notesEl) {
    const notes = getElementText(notesEl);
    if (notes) entity.notes = notes;
  }

  const bookmarksEl =
    findChildElement(entityEl, "mtg:Bookmarks") ??
    findChildElement(entityEl, "Bookmarks");
  if (bookmarksEl) {
    const rawBookmarkText = getElementText(bookmarksEl).trim();
    if (rawBookmarkText && /^-?[0-9]+$/.test(rawBookmarkText)) {
      const colorNum = Number.parseInt(rawBookmarkText, 10);
      if (Number.isInteger(colorNum)) entity.bookmark = colorNum;
    } else {
      const bm =
        findChildElement(bookmarksEl, "mtg:Bookmark") ??
        findChildElement(bookmarksEl, "Bookmark");
      const colorAttr = bm?.attributes["color"]?.trim();
      if (colorAttr && /^-?[0-9]+$/.test(colorAttr)) {
        const colorNum = Number.parseInt(colorAttr, 10);
        if (Number.isInteger(colorNum)) entity.bookmark = colorNum;
      }
    }
  }

  return entity;
}

/**
 * Parse Transform `<Entity>`, GraphML `<mtg:MaltegoEntity>`, or `.entity`
 * definition XML into normalized JSON.
 */
export function parseEntityXml(
  xml: string,
  kind: "auto" | ParsedEntityXmlKind = "auto",
  catalog: ReadonlyMap<string, MaltegoEntitySchema> = BUILTIN_MAP
): ParsedEntityXmlResult {
  const doc = parseXml(xml);
  const root = doc.root;

  const detectedKind: ParsedEntityXmlKind =
    kind !== "auto" ? kind : detectEntityXmlKind(root);

  switch (detectedKind) {
    case "entity_definition": {
      return {
        kind: "entity_definition",
        schema: parseEntityDefinitionXml(xml),
      };
    }

    case "transform_entity": {
      if (root.name === "Entity") {
        const entity = parseTransformEntityElement(root);
        return { kind: "transform_entity", entity, entities: [entity] };
      }
      if (root.name === "MaltegoMessage") {
        const msgChild =
          findChildElement(root, "MaltegoTransformResponseMessage") ??
          findChildElement(root, "MaltegoTransformRequestMessage");
        const entitiesEl = msgChild ? findChildElement(msgChild, "Entities") : undefined;
        if (!entitiesEl) {
          throw new Error(
            "Invalid <MaltegoMessage>: missing <Entities> container."
          );
        }
        const entities = findChildElements(entitiesEl, "Entity").map(
          parseTransformEntityElement
        );
        const result: ParsedEntityXmlResult = {
          kind: "transform_entity",
          entities,
        };
        if (entities[0]) result.entity = entities[0];
        return result;
      }
      if (root.name === "Entities") {
        const entities = findChildElements(root, "Entity").map(
          parseTransformEntityElement
        );
        const result: ParsedEntityXmlResult = {
          kind: "transform_entity",
          entities,
        };
        if (entities[0]) result.entity = entities[0];
        return result;
      }
      throw new Error(
        `Expected <Entity>, <Entities>, or <MaltegoMessage> for transform_entity, got <${root.name}>.`
      );
    }

    case "graphml_entity": {
      if (root.name === "mtg:MaltegoEntity" || root.name === "MaltegoEntity") {
        const entity = parseGraphmlEntityElement(root, catalog);
        return { kind: "graphml_entity", entity, entities: [entity] };
      }
      if (root.name === "node") {
        for (const dataEl of findChildElements(root, "data")) {
          const mtgEnt =
            findChildElement(dataEl, "mtg:MaltegoEntity") ??
            findChildElement(dataEl, "MaltegoEntity");
          if (mtgEnt) {
            const entity = parseGraphmlEntityElement(mtgEnt, catalog);
            return { kind: "graphml_entity", entity, entities: [entity] };
          }
        }
        throw new Error("GraphML <node> contains no <mtg:MaltegoEntity>.");
      }
      if (root.name === "graphml") {
        const graphEl = findChildElement(root, "graph");
        if (!graphEl) {
          throw new Error("Invalid <graphml>: missing <graph> container.");
        }
        const entities: MaltegoEntity[] = [];
        for (const nodeEl of findChildElements(graphEl, "node")) {
          for (const dataEl of findChildElements(nodeEl, "data")) {
            const mtgEnt =
              findChildElement(dataEl, "mtg:MaltegoEntity") ??
              findChildElement(dataEl, "MaltegoEntity");
            if (mtgEnt) {
              entities.push(parseGraphmlEntityElement(mtgEnt, catalog));
              break;
            }
          }
        }
        const result: ParsedEntityXmlResult = {
          kind: "graphml_entity",
          entities,
        };
        if (entities[0]) result.entity = entities[0];
        return result;
      }
      throw new Error(
        `Expected <mtg:MaltegoEntity>, GraphML <node>, or <graphml> for graphml_entity, got <${root.name}>.`
      );
    }
  }
}

function detectEntityXmlKind(root: XmlElement): ParsedEntityXmlKind {
  if (
    root.name === "Entity" ||
    root.name === "Entities" ||
    root.name === "MaltegoMessage"
  ) {
    return "transform_entity";
  }
  if (
    root.name === "mtg:MaltegoEntity" ||
    root.name === "node" ||
    root.name === "graphml"
  ) {
    return "graphml_entity";
  }
  if (root.name === "MaltegoEntity") {
    if (
      root.attributes["type"] !== undefined ||
      findChildElement(root, "mtg:Properties") !== undefined
    ) {
      return "graphml_entity";
    }
    return "entity_definition";
  }
  throw new Error(
    `Unrecognized entity XML root element <${root.name}>. Expected <Entity>, <mtg:MaltegoEntity>, <graphml>, or <MaltegoEntity>.`
  );
}

// ── Custom `.entity` Definition XML Builder ───────────────────────────────────

/** Build a custom `.entity` definition schema & Maltego XML document. */
export function buildEntityDefinitionXml(
  input: CreateEntityDefinitionInput
): { schema: MaltegoEntitySchema; xml: string } {
  const id = assertSafeId(input.id, "id");
  const displayName = assertNonEmptyString(input.displayName, "displayName");
  const displayNamePlural = input.displayNamePlural
    ? assertNonEmptyString(input.displayNamePlural, "displayNamePlural")
    : `${displayName}s`;
  const description = input.description ?? "";
  const category = input.category
    ? assertNonEmptyString(input.category, "category")
    : "Custom";
  const largeIconResource = input.largeIconResource
    ? assertNonEmptyString(input.largeIconResource, "largeIconResource")
    : "Generic";
  const allowedRoot = input.allowedRoot ?? true;
  const conversionOrder =
    input.conversionOrder !== undefined
      ? assertNonNegativeInt(input.conversionOrder, "conversionOrder")
      : 2147483647;
  const primaryProperty = assertSafeId(
    input.primaryProperty,
    "primaryProperty"
  );
  const displayValueProperty = input.displayValueProperty
    ? assertSafeId(input.displayValueProperty, "displayValueProperty")
    : undefined;

  const baseEntities = (input.baseEntities ?? []).map((b, i) =>
    assertSafeId(b, `baseEntities[${i}]`)
  );

  const fields: MaltegoEntityFieldSchema[] = [];
  const seenFields = new Set<string>();
  for (const f of input.fields ?? []) {
    const fName = assertSafeId(f.name, "field.name");
    if (seenFields.has(fName)) {
      throw new Error(`Duplicate field name "${fName}" in entity definition.`);
    }
    seenFields.add(fName);

    const rawType = f.type ?? "string";
    if (!isValidFieldType(rawType)) {
      throw new Error(
        `Invalid field type "${String(rawType)}" for "${fName}". Allowed: ${MALTEGO_FIELD_TYPES.join(", ")}.`
      );
    }
    const fDisplayName = f.displayName
      ? assertNonEmptyString(f.displayName, `field[${fName}].displayName`)
      : fName;
    const entry: MaltegoEntityFieldSchema = {
      name: fName,
      type: rawType,
      displayName: fDisplayName,
      nullable: f.nullable ?? true,
      hidden: f.hidden ?? false,
      readonly: f.readonly ?? false,
    };
    if (f.description !== undefined) entry.description = f.description;
    if (f.sampleValue !== undefined) entry.sampleValue = f.sampleValue;
    if (f.defaultValue !== undefined) entry.defaultValue = f.defaultValue;
    if (f.evaluator !== undefined) entry.evaluator = f.evaluator;
    fields.push(entry);
  }

  if (!seenFields.has(primaryProperty)) {
    fields.unshift({
      name: primaryProperty,
      type: "string",
      displayName,
      nullable: true,
      hidden: false,
      readonly: false,
    });
  }

  const rootChildren: XmlElement[] = [];
  if (baseEntities.length > 0) {
    rootChildren.push(
      xmlElement(
        "BaseEntities",
        {},
        baseEntities.map((b) => xmlElement("BaseEntity", {}, [b]))
      )
    );
  }

  let converter: MaltegoEntityConverterSchema | undefined;
  if (input.converterRegex !== undefined) {
    const regex = assertNonEmptyString(input.converterRegex, "converterRegex");
    const convChildren: XmlElement[] = [
      xmlElement("Value", {}, [xmlCdata(regex)]),
    ];
    const groups = (input.converterRegexGroups ?? []).map((g, idx) =>
      assertSafeId(g, `converterRegexGroups[${idx}]`)
    );
    if (groups.length > 0) {
      convChildren.push(
        xmlElement(
          "RegexGroups",
          {},
          groups.map((g) => xmlElement("RegexGroup", { property: g }))
        )
      );
      converter = { regex, regexGroups: groups };
    } else {
      converter = { regex };
    }
    rootChildren.push(xmlElement("Converter", {}, convChildren));
  }

  const fieldElements = fields.map((f) => {
    const fAttrs: Record<string, string> = {
      name: f.name,
      type: f.type,
      nullable: String(f.nullable),
      hidden: String(f.hidden),
      readonly: String(f.readonly),
      displayName: f.displayName,
    };
    if (f.description !== undefined) fAttrs["description"] = f.description;
    if (f.evaluator !== undefined) fAttrs["evaluator"] = f.evaluator;

    const fChildren: XmlElement[] = [];
    if (f.sampleValue !== undefined) {
      fChildren.push(xmlElement("SampleValue", {}, [f.sampleValue]));
    }
    if (f.defaultValue !== undefined) {
      fChildren.push(xmlElement("DefaultValue", {}, [f.defaultValue]));
    }
    return xmlElement("Field", fAttrs, fChildren);
  });

  const propsAttrs: Record<string, string> = { value: primaryProperty };
  if (displayValueProperty) {
    propsAttrs["displayValue"] = displayValueProperty;
  }
  rootChildren.push(
    xmlElement("Properties", propsAttrs, [
      xmlElement("Fields", {}, fieldElements),
    ])
  );

  const rootEl = xmlElement(
    "MaltegoEntity",
    {
      id,
      displayName,
      displayNamePlural,
      description,
      largeIconResource,
      allowedRoot: String(allowedRoot),
      conversionOrder: String(conversionOrder),
    },
    rootChildren
  );

  const xml = buildXml(rootEl, { indent: 3 });

  const schema: MaltegoEntitySchema = {
    id,
    displayName,
    displayNamePlural,
    description,
    category,
    largeIconResource,
    allowedRoot,
    conversionOrder,
    baseEntities,
    primaryProperty,
    fields,
    source: "custom",
  };
  if (displayValueProperty) schema.displayValueProperty = displayValueProperty;
  if (converter) schema.converter = converter;

  return { schema, xml };
}

// ── MCP Tools ─────────────────────────────────────────────────────────────────

function generateEntityExamples(
  schema: MaltegoEntitySchema,
  catalog: ReadonlyMap<string, MaltegoEntitySchema>
): {
  sampleValue: string;
  json: MaltegoEntity;
  transformXml: string;
  graphmlXml: string;
} {
  const primaryField = schema.fields.find(
    (f) => f.name === schema.primaryProperty
  );
  const sampleValue =
    primaryField?.sampleValue ??
    primaryField?.defaultValue ??
    fallbackSampleForType(schema.id);

  const extraProps: Record<string, string> = {};
  for (const f of schema.fields) {
    if (f.name === schema.primaryProperty) continue;
    if (f.sampleValue !== undefined) {
      extraProps[f.name] = f.sampleValue;
    } else if (f.defaultValue !== undefined && !f.defaultValue.startsWith("$")) {
      extraProps[f.name] = f.defaultValue;
    }
  }

  const { entity } = buildEntityInstance(
    {
      type: schema.id,
      value: sampleValue,
      id: "ent1",
      weight: 100,
      properties: extraProps,
    },
    catalog
  );

  return {
    sampleValue,
    json: entity,
    transformXml: serializeTransformEntityXml(entity, schema),
    graphmlXml: serializeGraphmlEntityXml(entity, schema),
  };
}

function fallbackSampleForType(typeId: string): string {
  switch (typeId) {
    case "maltego.URL":
    case "maltego.Document":
      return "https://www.paterva.com/index.html";
    case "maltego.Person":
      return "John Doe";
    case "maltego.PhoneNumber":
      return "+27 12 667 0000";
    case "maltego.Location":
      return "Pretoria, South Africa";
    default:
      return "example";
  }
}

export const ENTITY_TOOLS: McpTool<MaltegoServerContext>[] = [
  {
    name: "entity_list_types",
    description:
      "List built-in Maltego v4.13.0 entity types and optionally scan a custom directory or local Maltego Entities directory for plain-XML .entity files (skipping binary/encoded files with warnings). Supports filtering by category/search and pagination.",
    inputSchema: {
      type: "object",
      properties: {
        category: {
          type: "string",
          description:
            "Filter by category (e.g. Infrastructure, Personal, Groups, Locations, Malware, Penetration Testing, Social Network, Custom).",
        },
        search: {
          type: "string",
          description:
            "Case-insensitive substring search across entity ID, displayName, description, primaryProperty, and field names.",
        },
        customDir: {
          type: "string",
          description:
            "Optional directory path to scan recursively for custom plain-XML .entity definition files.",
        },
        includeLocalEntities: {
          type: "boolean",
          description:
            "If true, also scan <maltegoHome>/config/Maltego/Entities for plain-XML .entity files (default: false).",
        },
        limit: {
          type: "integer",
          description: "Maximum items to return (default: 50, max: 500).",
        },
        offset: {
          type: "integer",
          description: "Pagination offset (default: 0).",
        },
      },
      additionalProperties: false,
    },
    handler: async (args, context) => {
      const category =
        typeof args.category === "string" && args.category.trim()
          ? args.category.trim().toLowerCase()
          : undefined;
      const search =
        typeof args.search === "string" && args.search.trim()
          ? args.search.trim().toLowerCase()
          : undefined;
      const customDir =
        typeof args.customDir === "string" && args.customDir.trim()
          ? args.customDir.trim()
          : undefined;
      const includeLocalEntities = args.includeLocalEntities === true;
      const limit = Math.min(assertPositiveInt(args.limit, "limit", 50), 500);
      const offset = assertNonNegativeInt(args.offset, "offset", 0);

      const { map, warnings } = await loadCatalog({
        ...(customDir !== undefined ? { customDir } : {}),
        includeLocalEntities,
        maltegoHome: context.config.maltegoHome,
      });

      const allSchemas = [...map.values()].sort((a, b) =>
        a.id.localeCompare(b.id)
      );
      const categories = [
        ...new Set(allSchemas.map((s) => s.category)),
      ].sort((a, b) => a.localeCompare(b));

      const filtered = allSchemas.filter((s) => {
        if (category && s.category.toLowerCase() !== category) {
          return false;
        }
        if (search) {
          const haystack = [
            s.id,
            s.displayName,
            s.displayNamePlural,
            s.description,
            s.category,
            s.primaryProperty,
            ...s.fields.map((f) => f.name),
          ]
            .join(" ")
            .toLowerCase();
          if (!haystack.includes(search)) return false;
        }
        return true;
      });

      const page = filtered.slice(offset, offset + limit);

      return {
        total: filtered.length,
        limit,
        offset,
        returned: page.length,
        categories,
        entities: page.map((s) => ({
          id: s.id,
          displayName: s.displayName,
          displayNamePlural: s.displayNamePlural,
          description: s.description,
          category: s.category,
          primaryProperty: s.primaryProperty,
          ...(s.displayValueProperty !== undefined
            ? { displayValueProperty: s.displayValueProperty }
            : {}),
          allowedRoot: s.allowedRoot,
          baseEntities: s.baseEntities,
          fieldCount: s.fields.length,
          source: s.source,
          ...(s.filePath !== undefined ? { filePath: s.filePath } : {}),
        })),
        warnings,
      };
    },
  },
  {
    name: "entity_get_schema",
    description:
      "Return the full property schema, inheritance chain, primary value key, and canonical JSON/XML examples for a Maltego entity type.",
    inputSchema: {
      type: "object",
      properties: {
        type: {
          type: "string",
          description: "Maltego entity type ID (e.g. maltego.Domain, maltego.Website).",
        },
        customDir: {
          type: "string",
          description:
            "Optional directory to scan for custom .entity XML files when resolving type or baseEntities.",
        },
        includeInherited: {
          type: "boolean",
          description:
            "Include fields inherited from baseEntities in the returned schema (default: true).",
        },
      },
      required: ["type"],
      additionalProperties: false,
    },
    handler: async (args, context) => {
      const typeId = assertSafeId(args.type, "type");
      const customDir =
        typeof args.customDir === "string" && args.customDir.trim()
          ? args.customDir.trim()
          : undefined;
      const includeInherited = args.includeInherited !== false;

      const { map, warnings } = await loadCatalog({
        ...(customDir !== undefined ? { customDir } : {}),
        maltegoHome: context.config.maltegoHome,
      });
      const schema = map.get(typeId);
      if (!schema) {
        throw new Error(
          `Unknown Maltego entity type "${typeId}". Use entity_list_types to inspect available types.`
        );
      }

      const { inheritanceChain, resolvedFields } = resolveEntityInheritance(
        schema,
        map
      );
      const examples = generateEntityExamples(schema, map);

      return {
        ...schema,
        inheritanceChain,
        fields: includeInherited ? resolvedFields : schema.fields,
        examples,
        warnings,
      };
    },
  },
  {
    name: "entity_build",
    description:
      "Validate an entity's type, primary value, and typed fields against Maltego v4.13.0 rules and emit canonical JSON plus optional Transform <Entity> XML and GraphML <mtg:MaltegoEntity> XML.",
    inputSchema: {
      type: "object",
      properties: {
        type: {
          type: "string",
          description: "Entity type ID (e.g. maltego.Domain, maltego.IPv4Address).",
        },
        value: {
          type: ["string", "number", "boolean"],
          description: "Primary value for the entity.",
        },
        id: {
          type: "string",
          description: "Optional entity node ID.",
        },
        weight: {
          type: "integer",
          description: "Optional entity weight (>= 0, e.g. 100).",
        },
        iconUrl: {
          type: "string",
          description: "Optional HTTP(S) icon URL.",
        },
        bookmark: {
          type: "integer",
          description: "Optional bookmark color index (-1 to 10).",
        },
        notes: {
          type: "string",
          description: "Optional entity notes.",
        },
        position: {
          type: "object",
          properties: {
            x: { type: "number" },
            y: { type: "number" },
          },
          required: ["x", "y"],
          additionalProperties: false,
        },
        properties: {
          type: ["object", "array"],
          description:
            "Additional typed fields as key-value object or array of { name, value, type?, displayName?, matchingRule? }.",
        },
        displayInformation: {
          type: "array",
          items: {
            type: "object",
            properties: {
              name: { type: "string" },
              content: { type: "string" },
            },
            required: ["name", "content"],
            additionalProperties: false,
          },
        },
        format: {
          type: "string",
          enum: ["json", "transform_xml", "graphml_xml", "all"],
          description:
            "Output formats to include alongside canonical JSON (default: json; use all/transform_xml/graphml_xml to emit XML).",
        },
        includeTransformXml: {
          type: "boolean",
          description: "Include Transform <Entity> XML in response.",
        },
        includeGraphmlXml: {
          type: "boolean",
          description: "Include GraphML <mtg:MaltegoEntity> XML in response.",
        },
        strictFields: {
          type: "boolean",
          description:
            "Reject property names not defined in the entity schema (default: false).",
        },
        allowUnknownType: {
          type: "boolean",
          description:
            "Allow building entities whose type is not in the catalog (default: false).",
        },
        customDir: {
          type: "string",
          description: "Optional directory to load custom .entity schemas from.",
        },
      },
      required: ["type", "value"],
      additionalProperties: false,
    },
    handler: async (args, context) => {
      const customDir =
        typeof args.customDir === "string" && args.customDir.trim()
          ? args.customDir.trim()
          : undefined;
      const { map } = await loadCatalog({
        ...(customDir !== undefined ? { customDir } : {}),
        maltegoHome: context.config.maltegoHome,
      });

      const formatRaw =
        typeof args.format === "string" ? args.format : "json";
      if (
        formatRaw !== "json" &&
        formatRaw !== "transform_xml" &&
        formatRaw !== "graphml_xml" &&
        formatRaw !== "all"
      ) {
        throw new Error(
          `Invalid format "${formatRaw}": expected json, transform_xml, graphml_xml, or all.`
        );
      }

      const buildInput: BuildEntityInput = {
        type: args.type as string,
        value: args.value as string | number | boolean,
        strictFields: args.strictFields === true,
        allowUnknownType: args.allowUnknownType === true,
      };
      if (args.id !== undefined) buildInput.id = args.id as string;
      if (args.weight !== undefined) buildInput.weight = args.weight as number;
      if (args.iconUrl !== undefined) buildInput.iconUrl = args.iconUrl as string;
      if (args.bookmark !== undefined) buildInput.bookmark = args.bookmark as number;
      if (args.notes !== undefined) buildInput.notes = args.notes as string;
      if (args.position !== undefined) {
        buildInput.position = args.position as { x: number; y: number };
      }
      if (args.properties !== undefined) {
        buildInput.properties = args.properties as
          | Record<string, unknown>
          | MaltegoPropertyInput[];
      }
      if (args.displayInformation !== undefined) {
        buildInput.displayInformation = args.displayInformation as Array<{
          name: string;
          content: string;
        }>;
      }

      const { entity, schema } = buildEntityInstance(buildInput, map);

      const emitTransform =
        args.includeTransformXml === true ||
        formatRaw === "transform_xml" ||
        formatRaw === "all";
      const emitGraphml =
        args.includeGraphmlXml === true ||
        formatRaw === "graphml_xml" ||
        formatRaw === "all";

      const result: Record<string, unknown> = {
        entity,
        ...(schema ? { primaryProperty: schema.primaryProperty } : {}),
      };
      if (emitTransform) {
        result.transformXml = serializeTransformEntityXml(entity, schema);
      }
      if (emitGraphml) {
        result.graphmlXml = serializeGraphmlEntityXml(entity, schema);
      }
      return result;
    },
  },
  {
    name: "entity_parse_xml",
    description:
      "Parse Transform <Entity> (or <MaltegoMessage>), GraphML <mtg:MaltegoEntity> (or <node>), or .entity <MaltegoEntity> definition XML into normalized JSON.",
    inputSchema: {
      type: "object",
      properties: {
        xml: {
          type: "string",
          description: "XML string to parse.",
        },
        kind: {
          type: "string",
          enum: ["auto", "transform_entity", "graphml_entity", "entity_definition"],
          description: "Expected XML schema kind (default: auto).",
        },
        customDir: {
          type: "string",
          description: "Optional custom .entity directory to resolve primaryProperty.",
        },
      },
      required: ["xml"],
      additionalProperties: false,
    },
    handler: async (args, context) => {
      if (typeof args.xml !== "string" || !args.xml.trim()) {
        throw new Error("Invalid xml: must be a non-empty XML string.");
      }
      if (CONTROL_EXCEPT_WS_RE.test(args.xml)) {
        throw new Error("Invalid xml: contains disallowed control characters.");
      }
      const xml = args.xml;
      const kindRaw = typeof args.kind === "string" ? args.kind : "auto";
      if (
        kindRaw !== "auto" &&
        kindRaw !== "transform_entity" &&
        kindRaw !== "graphml_entity" &&
        kindRaw !== "entity_definition"
      ) {
        throw new Error(
          `Invalid kind "${kindRaw}": expected auto, transform_entity, graphml_entity, or entity_definition.`
        );
      }
      const customDir =
        typeof args.customDir === "string" && args.customDir.trim()
          ? args.customDir.trim()
          : undefined;
      const { map } = await loadCatalog({
        ...(customDir !== undefined ? { customDir } : {}),
        maltegoHome: context.config.maltegoHome,
      });

      return parseEntityXml(xml, kindRaw, map);
    },
  },
  {
    name: "entity_create_definition",
    description:
      "Build a custom Maltego .entity XML definition and optionally write it safely within the configured workspace directory.",
    inputSchema: {
      type: "object",
      properties: {
        id: {
          type: "string",
          description: "Entity type ID (e.g. custom.ApiKey).",
        },
        displayName: {
          type: "string",
          description: "Singular display name.",
        },
        displayNamePlural: {
          type: "string",
          description: "Plural display name (defaults to <displayName>s).",
        },
        description: {
          type: "string",
          description: "Entity description.",
        },
        category: {
          type: "string",
          description: "Entity category (default: Custom).",
        },
        largeIconResource: {
          type: "string",
          description: "Icon resource name (default: Generic).",
        },
        allowedRoot: {
          type: "boolean",
          description: "Whether entity can be a graph root (default: true).",
        },
        conversionOrder: {
          type: "integer",
          description: "Conversion order integer >= 0 (default: 2147483647).",
        },
        baseEntities: {
          type: "array",
          items: { type: "string" },
          description: "Optional list of parent entity IDs.",
        },
        primaryProperty: {
          type: "string",
          description: "Primary value property name (e.g. apikey.value).",
        },
        displayValueProperty: {
          type: "string",
          description: "Optional separate display value property name.",
        },
        converterRegex: {
          type: "string",
          description: "Optional regex for <Converter><Value> CDATA.",
        },
        converterRegexGroups: {
          type: "array",
          items: { type: "string" },
          description: "Optional regex capture group property names.",
        },
        fields: {
          type: "array",
          items: {
            type: "object",
            properties: {
              name: { type: "string" },
              type: {
                type: "string",
                enum: [...MALTEGO_FIELD_TYPES],
              },
              displayName: { type: "string" },
              description: { type: "string" },
              nullable: { type: "boolean" },
              hidden: { type: "boolean" },
              readonly: { type: "boolean" },
              sampleValue: { type: "string" },
              defaultValue: { type: "string" },
              evaluator: { type: "string" },
            },
            required: ["name"],
            additionalProperties: false,
          },
          description: "Field schema definitions.",
        },
        outputPath: {
          type: "string",
          description:
            "Optional path (relative to workspaceDir or within workspaceDir) ending in .entity to write the XML file.",
        },
        overwrite: {
          type: "boolean",
          description: "Overwrite outputPath if it already exists (default: false).",
        },
      },
      required: ["id", "displayName", "primaryProperty"],
      additionalProperties: false,
    },
    handler: async (args, context) => {
      const defInput: CreateEntityDefinitionInput = {
        id: args.id as string,
        displayName: args.displayName as string,
        primaryProperty: args.primaryProperty as string,
      };
      if (args.displayNamePlural !== undefined) {
        defInput.displayNamePlural = args.displayNamePlural as string;
      }
      if (args.description !== undefined) {
        defInput.description = args.description as string;
      }
      if (args.category !== undefined) {
        defInput.category = args.category as string;
      }
      if (args.largeIconResource !== undefined) {
        defInput.largeIconResource = args.largeIconResource as string;
      }
      if (args.allowedRoot !== undefined) {
        if (typeof args.allowedRoot !== "boolean") {
          throw new Error("Invalid allowedRoot: expected boolean.");
        }
        defInput.allowedRoot = args.allowedRoot;
      }
      if (args.conversionOrder !== undefined) {
        defInput.conversionOrder = args.conversionOrder as number;
      }
      if (args.baseEntities !== undefined) {
        if (!Array.isArray(args.baseEntities)) {
          throw new Error("Invalid baseEntities: expected array of strings.");
        }
        defInput.baseEntities = args.baseEntities as string[];
      }
      if (args.displayValueProperty !== undefined) {
        defInput.displayValueProperty = args.displayValueProperty as string;
      }
      if (args.converterRegex !== undefined) {
        defInput.converterRegex = args.converterRegex as string;
      }
      if (args.converterRegexGroups !== undefined) {
        if (!Array.isArray(args.converterRegexGroups)) {
          throw new Error(
            "Invalid converterRegexGroups: expected array of strings."
          );
        }
        defInput.converterRegexGroups = args.converterRegexGroups as string[];
      }
      if (args.fields !== undefined) {
        if (!Array.isArray(args.fields)) {
          throw new Error("Invalid fields: expected array of field objects.");
        }
        defInput.fields = args.fields as CreateEntityDefinitionInput["fields"];
      }

      const { schema, xml } = buildEntityDefinitionXml(defInput);

      let writtenPath: string | undefined;
      if (args.outputPath !== undefined) {
        const safePath = assertSafePath(args.outputPath, {
          baseDir: context.config.workspaceDir,
          allowedExtensions: [".entity"],
          fieldName: "outputPath",
        });
        const overwrite = args.overwrite === true;
        if (!overwrite && fs.existsSync(safePath)) {
          throw new Error(
            `Refusing to overwrite existing .entity file at "${safePath}" without overwrite=true.`
          );
        }
        await fsp.mkdir(path.dirname(safePath), { recursive: true });
        await fsp.writeFile(safePath, xml, "utf8");
        writtenPath = safePath;
        schema.filePath = safePath;
      }

      return {
        schema,
        xml,
        ...(writtenPath !== undefined ? { writtenPath } : {}),
      };
    },
  },
];
