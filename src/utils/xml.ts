/**
 * Maltego MCP – Strict XML Parser & Builder
 *
 * Dependency-free XML 1.0 parser and serializer with:
 * - XXE / DOCTYPE / entity-expansion (billion-laughs) rejection
 * - Strict tag matching, attribute uniqueness, and entity decoding
 * - Lossless CDATA / text / attribute round-trip escaping
 */

export type XmlAttributes = Record<string, string>;

export interface XmlTextNode {
  kind: "text";
  text: string;
}

export interface XmlCdataNode {
  kind: "cdata";
  text: string;
}

export interface XmlElement {
  kind: "element";
  name: string;
  attributes: XmlAttributes;
  children: XmlChildNode[];
}

export type XmlChildNode = XmlElement | XmlTextNode | XmlCdataNode;

export interface XmlDeclaration {
  version: string;
  encoding?: string;
  standalone?: string;
}

export interface XmlDocument {
  declaration?: XmlDeclaration;
  root: XmlElement;
}

export interface XmlParseOptions {
  /** Maximum XML input size in bytes (default: 16 MiB). */
  maxInputBytes?: number;
  /** Maximum element nesting depth (default: 256). */
  maxDepth?: number;
  /** Maximum total element + text + cdata nodes (default: 200,000). */
  maxNodes?: number;
}

export interface XmlBuildOptions {
  /** Indentation string or spaces count; omit for compact lossless serialization. */
  indent?: string | number;
  /** Emit <?xml version="1.0" encoding="UTF-8"?> or document declaration. */
  includeDeclaration?: boolean;
  /** Override declaration encoding when includeDeclaration is true. */
  encoding?: string;
}

export class XmlParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "XmlParseError";
  }
}

export class XmlSecurityError extends XmlParseError {
  constructor(message: string) {
    super(message);
    this.name = "XmlSecurityError";
  }
}

const DEFAULT_MAX_INPUT_BYTES = 16 * 1024 * 1024;
const DEFAULT_MAX_DEPTH = 256;
const DEFAULT_MAX_NODES = 200_000;

const PREDEFINED_ENTITIES: Record<string, string> = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
};

const XML_NAME_RE = /^[A-Za-z_:][A-Za-z0-9._:-]*$/;
// eslint-disable-next-line no-control-regex
const ILLEGAL_XML_CONTROL_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F]/;

function assertNoIllegalXmlChars(text: string, contextLabel: string): void {
  if (ILLEGAL_XML_CONTROL_RE.test(text)) {
    throw new XmlParseError(
      `Illegal XML 1.0 control character in ${contextLabel}`
    );
  }
}

function isWhitespaceChar(ch: string): boolean {
  return ch === " " || ch === "\t" || ch === "\n" || ch === "\r";
}

function isValidXmlCodePoint(cp: number): boolean {
  return (
    cp === 0x09 ||
    cp === 0x0a ||
    cp === 0x0d ||
    (cp >= 0x20 && cp <= 0xd7ff) ||
    (cp >= 0xe000 && cp <= 0xfffd) ||
    (cp >= 0x10000 && cp <= 0x10ffff)
  );
}

/** Decode standard XML predefined entities and numeric char refs in a single pass. */
export function decodeXmlEntities(input: string, contextLabel = "text"): string {
  if (!input.includes("&")) return input;
  return input.replace(/&([^;\s&<]+);|&/g, (full, body: string | undefined) => {
    if (body === undefined) {
      throw new XmlParseError(`Unescaped '&' in XML ${contextLabel}`);
    }
    if (body.startsWith("#x") || body.startsWith("#X")) {
      const hex = body.slice(2);
      if (!/^[0-9a-fA-F]+$/.test(hex)) {
        throw new XmlParseError(
          `Invalid hex character reference '&${body};' in XML ${contextLabel}`
        );
      }
      const cp = Number.parseInt(hex, 16);
      if (!Number.isSafeInteger(cp) || !isValidXmlCodePoint(cp)) {
        throw new XmlParseError(
          `Disallowed XML code point in '&${body};' (${contextLabel})`
        );
      }
      return String.fromCodePoint(cp);
    }
    if (body.startsWith("#")) {
      const dec = body.slice(1);
      if (!/^[0-9]+$/.test(dec)) {
        throw new XmlParseError(
          `Invalid decimal character reference '&${body};' in XML ${contextLabel}`
        );
      }
      const cp = Number.parseInt(dec, 10);
      if (!Number.isSafeInteger(cp) || !isValidXmlCodePoint(cp)) {
        throw new XmlParseError(
          `Disallowed XML code point in '&${body};' (${contextLabel})`
        );
      }
      return String.fromCodePoint(cp);
    }
    const mapped = PREDEFINED_ENTITIES[body];
    if (mapped === undefined) {
      throw new XmlSecurityError(
        `Undefined or disallowed XML entity '&${body};' in ${contextLabel}`
      );
    }
    return mapped;
  });
}

/** Escape text content for safe XML emission. */
export function escapeXmlText(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

/** Escape an XML attribute value (preserving whitespace characters cleanly). */
export function escapeXmlAttr(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;")
    .replace(/\t/g, "&#x9;")
    .replace(/\n/g, "&#xA;")
    .replace(/\r/g, "&#xD;");
}

/** Wrap text in a CDATA section, safely splitting any embedded ']]>'. */
export function wrapCdata(text: string): string {
  return `<![CDATA[${text.replace(/\]\]>/g, "]]]]><![CDATA[>")}]]>`;
}

/** Parse strict XML input into an XmlDocument tree, rejecting XXE/DTD/entity bombs. */
export function parseXml(xml: string, options: XmlParseOptions = {}): XmlDocument {
  if (typeof xml !== "string") {
    throw new XmlParseError("XML input must be a string");
  }

  const maxInputBytes = options.maxInputBytes ?? DEFAULT_MAX_INPUT_BYTES;
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;
  const maxNodes = options.maxNodes ?? DEFAULT_MAX_NODES;

  const byteLen = Buffer.byteLength(xml, "utf8");
  if (byteLen > maxInputBytes) {
    throw new XmlSecurityError(
      `XML input (${byteLen} bytes) exceeds maximum allowed size (${maxInputBytes} bytes)`
    );
  }

  let src = xml.startsWith("\uFEFF") ? xml.slice(1) : xml;
  // Normalize CRLF and lone CR per XML 1.0 Section 2.11 before parsing
  src = src.replace(/\r\n?/g, "\n");

  const len = src.length;
  let pos = 0;
  let nodeCount = 0;

  const countNode = () => {
    nodeCount += 1;
    if (nodeCount > maxNodes) {
      throw new XmlSecurityError(
        `XML document exceeds maximum allowed node count (${maxNodes})`
      );
    }
  };

  const skipWs = () => {
    while (pos < len && isWhitespaceChar(src[pos] ?? "")) {
      pos += 1;
    }
  };

  const readName = (): string => {
    const start = pos;
    while (pos < len) {
      const ch = src[pos] ?? "";
      if (
        isWhitespaceChar(ch) ||
        ch === "=" ||
        ch === ">" ||
        ch === "/" ||
        ch === "<" ||
        ch === "?" ||
        ch === '"' ||
        ch === "'"
      ) {
        break;
      }
      pos += 1;
    }
    const name = src.slice(start, pos);
    if (!XML_NAME_RE.test(name)) {
      throw new XmlParseError(
        `Invalid XML name "${name}" near offset ${start}`
      );
    }
    return name;
  };

  const readAttributes = (
    stopOnQuestionMark: boolean
  ): { attributes: XmlAttributes; selfClosing: boolean } => {
    const attributes: XmlAttributes = Object.create(null) as XmlAttributes;

    while (pos < len) {
      skipWs();
      if (pos >= len) {
        throw new XmlParseError("Unexpected end of XML inside tag");
      }

      const ch = src[pos] ?? "";
      if (stopOnQuestionMark && src.startsWith("?>", pos)) {
        pos += 2;
        return { attributes, selfClosing: true };
      }
      if (!stopOnQuestionMark && src.startsWith("/>", pos)) {
        pos += 2;
        return { attributes, selfClosing: true };
      }
      if (!stopOnQuestionMark && ch === ">") {
        pos += 1;
        return { attributes, selfClosing: false };
      }

      const attrName = readName();
      if (attrName === "__proto__" || attrName === "constructor" || attrName === "prototype") {
        throw new XmlSecurityError(`Disallowed attribute name "${attrName}"`);
      }
      if (Object.prototype.hasOwnProperty.call(attributes, attrName)) {
        throw new XmlParseError(`Duplicate XML attribute "${attrName}"`);
      }

      skipWs();
      if (src[pos] !== "=") {
        throw new XmlParseError(
          `Expected '=' after attribute "${attrName}" near offset ${pos}`
        );
      }
      pos += 1;
      skipWs();

      const quote = src[pos];
      if (quote !== '"' && quote !== "'") {
        throw new XmlParseError(
          `Expected quoted attribute value for "${attrName}" near offset ${pos}`
        );
      }
      pos += 1;

      const valStart = pos;
      const closeIdx = src.indexOf(quote, pos);
      if (closeIdx === -1) {
        throw new XmlParseError(
          `Unterminated attribute value for "${attrName}"`
        );
      }
      const rawValue = src.slice(valStart, closeIdx);
      if (rawValue.includes("<")) {
        throw new XmlParseError(
          `Unescaped '<' in attribute "${attrName}" value`
        );
      }
      pos = closeIdx + 1;
      attributes[attrName] = decodeXmlEntities(
        rawValue,
        `attribute "${attrName}"`
      );

      // XML 1.0 requires whitespace before the next attribute unless tag closes immediately
      const next = src[pos] ?? "";
      if (
        !isWhitespaceChar(next) &&
        next !== ">" &&
        !(stopOnQuestionMark ? src.startsWith("?>", pos) : src.startsWith("/>", pos))
      ) {
        throw new XmlParseError(
          `Missing whitespace after attribute "${attrName}" near offset ${pos}`
        );
      }
    }

    throw new XmlParseError("Unexpected end of XML inside attributes");
  };

  const skipComment = () => {
    pos += 4; // skip <!--
    const endIdx = src.indexOf("-->", pos);
    if (endIdx === -1) {
      throw new XmlParseError("Unterminated XML comment");
    }
    const body = src.slice(pos, endIdx);
    if (body.includes("--")) {
      throw new XmlParseError("XML comment must not contain '--'");
    }
    pos = endIdx + 3;
  };

  const readDeclaration = (): XmlDeclaration => {
    pos += 5; // skip <?xml
    const first = src[pos] ?? "";
    if (!isWhitespaceChar(first)) {
      throw new XmlParseError("Invalid XML declaration");
    }
    const { attributes } = readAttributes(true);
    const version = attributes["version"];
    if (!version || !/^1\.[0-9]+$/.test(version)) {
      throw new XmlParseError(
        `Invalid or missing XML declaration version: "${version ?? ""}"`
      );
    }
    for (const key of Object.keys(attributes)) {
      if (key !== "version" && key !== "encoding" && key !== "standalone") {
        throw new XmlParseError(
          `Unexpected attribute "${key}" in XML declaration`
        );
      }
    }
    if (
      attributes["standalone"] !== undefined &&
      attributes["standalone"] !== "yes" &&
      attributes["standalone"] !== "no"
    ) {
      throw new XmlParseError(
        `Invalid standalone attribute "${attributes["standalone"]}" in XML declaration`
      );
    }
    const decl: XmlDeclaration = { version };
    if (attributes["encoding"] !== undefined) {
      decl.encoding = attributes["encoding"];
    }
    if (attributes["standalone"] !== undefined) {
      decl.standalone = attributes["standalone"];
    }
    return decl;
  };

  const skipProcessingInstruction = () => {
    pos += 2; // skip <?
    const target = readName();
    if (target.toLowerCase() === "xml") {
      throw new XmlParseError("Misplaced or duplicate XML declaration");
    }
    const endIdx = src.indexOf("?>", pos);
    if (endIdx === -1) {
      throw new XmlParseError(`Unterminated processing instruction <?${target}`);
    }
    pos = endIdx + 2;
  };

  const rejectDoctypeOrDecl = () => {
    const snippet = src.slice(pos, pos + 32).replace(/\s+/g, " ");
    throw new XmlSecurityError(
      `DTD / <!DOCTYPE / <!ENTITY declarations are forbidden for XXE and entity-expansion safety: "${snippet}"`
    );
  };

  let declaration: XmlDeclaration | undefined;
  let root: XmlElement | undefined;
  const stack: XmlElement[] = [];

  // Parse prolog before root element
  skipWs();
  if (src.startsWith("<?xml", pos) && isWhitespaceChar(src[pos + 5] ?? "")) {
    declaration = readDeclaration();
  }

  while (pos < len) {
    if (stack.length === 0) {
      skipWs();
      if (pos >= len) break;
    }

    if (src[pos] === "<") {
      if (src.startsWith("<!--", pos)) {
        skipComment();
        continue;
      }
      if (src.startsWith("<![CDATA[", pos)) {
        const parent = stack[stack.length - 1];
        if (!parent) {
          throw new XmlParseError("CDATA section is not allowed outside root element");
        }
        pos += 9;
        const endIdx = src.indexOf("]]>", pos);
        if (endIdx === -1) {
          throw new XmlParseError("Unterminated CDATA section");
        }
        const cdataText = src.slice(pos, endIdx);
        assertNoIllegalXmlChars(cdataText, "CDATA section");
        countNode();
        parent.children.push({
          kind: "cdata",
          text: cdataText,
        });
        pos = endIdx + 3;
        continue;
      }
      if (src.startsWith("<!", pos)) {
        rejectDoctypeOrDecl();
      }
      if (src.startsWith("<?", pos)) {
        skipProcessingInstruction();
        continue;
      }
      if (src.startsWith("</", pos)) {
        pos += 2;
        const closeName = readName();
        skipWs();
        if (src[pos] !== ">") {
          throw new XmlParseError(
            `Expected '>' in closing tag </${closeName}> near offset ${pos}`
          );
        }
        pos += 1;
        const top = stack.pop();
        if (!top) {
          throw new XmlParseError(`Unexpected closing tag </${closeName}>`);
        }
        if (top.name !== closeName) {
          throw new XmlParseError(
            `Mismatched closing tag </${closeName}>; expected </${top.name}>`
          );
        }
        continue;
      }

      // Opening tag
      if (stack.length === 0 && root !== undefined) {
        throw new XmlParseError("Multiple root elements in XML document");
      }
      if (stack.length >= maxDepth) {
        throw new XmlSecurityError(
          `XML element depth exceeds maximum allowed (${maxDepth})`
        );
      }

      pos += 1; // skip '<'
      const tagName = readName();
      const { attributes, selfClosing } = readAttributes(false);
      countNode();
      const element: XmlElement = {
        kind: "element",
        name: tagName,
        attributes,
        children: [],
      };

      const parent = stack[stack.length - 1];
      if (parent) {
        parent.children.push(element);
      } else {
        root = element;
      }

      if (!selfClosing) {
        stack.push(element);
      }
      continue;
    }

    // Text node
    const nextTag = src.indexOf("<", pos);
    const rawText = nextTag === -1 ? src.slice(pos) : src.slice(pos, nextTag);
    pos = nextTag === -1 ? len : nextTag;

    if (stack.length === 0) {
      if (rawText.trim().length > 0) {
        throw new XmlParseError(
          "Character data is not allowed outside root element"
        );
      }
      continue;
    }

    if (rawText.includes("]]>")) {
      throw new XmlParseError("Illegal ']]>' sequence in XML text content");
    }
    assertNoIllegalXmlChars(rawText, "text node");

    const decoded = decodeXmlEntities(rawText, "content");
    if (decoded.length > 0) {
      const parent = stack[stack.length - 1]!;
      const prev = parent.children[parent.children.length - 1];
      if (prev && prev.kind === "text") {
        prev.text += decoded;
      } else {
        countNode();
        parent.children.push({ kind: "text", text: decoded });
      }
    }
  }

  if (stack.length > 0) {
    const unclosed = stack.map((e) => e.name).join(" -> ");
    throw new XmlParseError(`Unclosed XML element(s): ${unclosed}`);
  }
  if (!root) {
    throw new XmlParseError("XML document has no root element");
  }

  return declaration ? { declaration, root } : { root };
}

/** Convenience wrapper that returns the parsed root XmlElement directly. */
export function parseXmlElement(
  xml: string,
  options?: XmlParseOptions
): XmlElement {
  return parseXml(xml, options).root;
}

function serializeNode(
  node: XmlChildNode,
  indentUnit: string,
  depth: number
): string {
  if (node.kind === "text") {
    return escapeXmlText(node.text);
  }
  if (node.kind === "cdata") {
    return wrapCdata(node.text);
  }

  if (!XML_NAME_RE.test(node.name)) {
    throw new XmlParseError(`Invalid XML element name "${node.name}"`);
  }

  const pad = indentUnit ? indentUnit.repeat(depth) : "";
  const attrParts: string[] = [];
  for (const [k, v] of Object.entries(node.attributes)) {
    if (!XML_NAME_RE.test(k)) {
      throw new XmlParseError(`Invalid XML attribute name "${k}"`);
    }
    attrParts.push(`${k}="${escapeXmlAttr(v)}"`);
  }
  const attrs = attrParts.length > 0 ? ` ${attrParts.join(" ")}` : "";

  if (node.children.length === 0) {
    return `${pad}<${node.name}${attrs}/>`;
  }

  const hasTextOrCdata = node.children.some(
    (c) => c.kind === "text" || c.kind === "cdata"
  );

  if (!indentUnit || hasTextOrCdata) {
    const inner = node.children
      .map((child) => serializeNode(child, "", depth + 1))
      .join("");
    return `${pad}<${node.name}${attrs}>${inner}</${node.name}>`;
  }

  const innerLines = node.children
    .map((child) => serializeNode(child, indentUnit, depth + 1))
    .join("\n");
  return `${pad}<${node.name}${attrs}>\n${innerLines}\n${pad}</${node.name}>`;
}

/** Serialize an XmlDocument or XmlElement back into valid XML. */
export function buildXml(
  docOrRoot: XmlDocument | XmlElement,
  options: XmlBuildOptions = {}
): string {
  const isDoc = "root" in docOrRoot;
  const root = isDoc ? docOrRoot.root : docOrRoot;
  const decl = isDoc ? docOrRoot.declaration : undefined;

  const indentUnit =
    typeof options.indent === "number"
      ? options.indent > 0
        ? " ".repeat(options.indent)
        : ""
      : (options.indent ?? "");

  const parts: string[] = [];
  if (options.includeDeclaration || decl) {
    const version = decl?.version ?? "1.0";
    const encoding = options.encoding ?? decl?.encoding ?? "UTF-8";
    const standalone = decl?.standalone
      ? ` standalone="${escapeXmlAttr(decl.standalone)}"`
      : "";
    parts.push(
      `<?xml version="${escapeXmlAttr(version)}" encoding="${escapeXmlAttr(encoding)}"${standalone}?>`
    );
  }

  parts.push(serializeNode(root, indentUnit, 0));
  return indentUnit && parts.length > 1 ? parts.join("\n") : parts.join("");
}

/** Create an XmlElement concisely. String children become text nodes. */
export function xmlElement(
  name: string,
  attributes: XmlAttributes = {},
  children: ReadonlyArray<XmlChildNode | string> = []
): XmlElement {
  return {
    kind: "element",
    name,
    attributes: { ...attributes },
    children: children.map((child) =>
      typeof child === "string" ? { kind: "text", text: child } : child
    ),
  };
}

/** Create a CDATA node. */
export function xmlCdata(text: string): XmlCdataNode {
  return { kind: "cdata", text };
}

/** Find the first direct child element with the given tag name. */
export function findChildElement(
  parent: XmlElement,
  name: string
): XmlElement | undefined {
  for (const child of parent.children) {
    if (child.kind === "element" && child.name === name) {
      return child;
    }
  }
  return undefined;
}

/** Find all direct child elements with the given tag name. */
export function findChildElements(
  parent: XmlElement,
  name: string
): XmlElement[] {
  const result: XmlElement[] = [];
  for (const child of parent.children) {
    if (child.kind === "element" && child.name === name) {
      result.push(child);
    }
  }
  return result;
}

/** Extract concatenated text + CDATA content from an element. */
export function getElementText(element: XmlElement, recursive = false): string {
  let out = "";
  for (const child of element.children) {
    if (child.kind === "text" || child.kind === "cdata") {
      out += child.text;
    } else if (recursive) {
      out += getElementText(child, true);
    }
  }
  return out;
}
