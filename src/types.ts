/**
 * Maltego MCP – Core Type Definitions
 *
 * Shared interfaces for MCP tool registration, server configuration,
 * and Maltego entity / link / graph / transform domain structures.
 */

export type JsonSchemaType =
  | "string"
  | "number"
  | "integer"
  | "boolean"
  | "object"
  | "array"
  | "null";

export interface JsonSchemaObject {
  type: "object";
  properties?: Record<string, Record<string, unknown>>;
  required?: string[];
  additionalProperties?: boolean;
  [key: string]: unknown;
}

export interface McpTextContent {
  type: "text";
  text: string;
}

export interface McpToolRawResponse {
  content: McpTextContent[];
  isError?: boolean;
}

export interface MaltegoServerConfig {
  maltegoBin: string;
  maltegoHome: string;
  workspaceDir: string;
  pythonBin: string;
  transformTimeoutMs: number;
  maxGraphBytes: number;
  allowExternalTransforms: boolean;
}

export interface MaltegoServerContext {
  config: MaltegoServerConfig;
  startedAt: string;
}

export type McpToolHandler<TContext = MaltegoServerContext> = (
  args: Record<string, unknown>,
  context: TContext
) => Promise<unknown>;

export interface McpTool<TContext = MaltegoServerContext> {
  name: string;
  description: string;
  inputSchema: JsonSchemaObject;
  handler: McpToolHandler<TContext>;
}

// ── Maltego Domain Interfaces ─────────────────────────────────────────────────

export type MaltegoMatchingRule = "strict" | "loose";

export interface MaltegoDisplayInfoEntry {
  name: string;
  content: string;
}

export interface MaltegoProperty {
  name: string;
  type: string;
  value: string;
  displayName?: string;
  matchingRule?: MaltegoMatchingRule;
}

export interface MaltegoPosition {
  x: number;
  y: number;
}

export interface MaltegoEntity {
  id?: string;
  type: string;
  value: string;
  weight?: number;
  iconUrl?: string;
  bookmark?: number;
  notes?: string;
  position?: MaltegoPosition;
  properties: MaltegoProperty[];
  displayInformation?: MaltegoDisplayInfoEntry[];
}

export interface MaltegoLink {
  id?: string;
  sourceId: string;
  targetId: string;
  label?: string;
  style?: number;
  color?: string;
  thickness?: number;
  reversed?: boolean;
  properties?: MaltegoProperty[];
}

export interface MaltegoGraphMetadata {
  id?: string;
  name?: string;
  view?: string;
  layout?: string;
  createdAt?: string;
  modifiedAt?: string;
}

export interface MaltegoGraph {
  metadata: MaltegoGraphMetadata;
  entities: MaltegoEntity[];
  links: MaltegoLink[];
}

export type MaltegoUiMessageType =
  | "FatalError"
  | "PartialError"
  | "Inform"
  | "Debug";

export interface MaltegoUiMessage {
  type: MaltegoUiMessageType;
  text: string;
}

export interface MaltegoTransformLimits {
  softLimit?: number;
  hardLimit?: number;
}

export interface MaltegoTransformRequest {
  entity: MaltegoEntity;
  parameters?: Record<string, string>;
  limits?: MaltegoTransformLimits;
}

export interface MaltegoTransformResponse {
  entities: MaltegoEntity[];
  uiMessages: MaltegoUiMessage[];
  exceptions?: string[];
}

export interface MaltegoTransformDefinition {
  name: string;
  displayName: string;
  description?: string;
  inputEntityType: string;
  outputEntityTypes?: string[];
  command?: string;
  workingDir?: string;
  parameters?: Record<string, string>;
}
