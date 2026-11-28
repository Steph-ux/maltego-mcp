/**
 * Maltego MCP – Dependency-Free Deterministic ZIP Reader & Writer
 *
 * Implements standard PKZIP (Stored=0 and Deflate=8 via node:zlib) with:
 * - Deterministic central/local headers (sorted entries, fixed DOS timestamp, UTF-8 flag)
 * - IEEE 802.3 CRC32 verification on read and write
 * - Strict zip-slip path traversal rejection (null bytes, '..', backslashes, drive prefixes, leading '/')
 * - Zip-bomb defenses: entry count limit, per-entry and total uncompressed byte caps,
 *   and bounded zlib inflateRawSync (maxOutputLength)
 */

import { deflateRawSync, inflateRawSync } from "node:zlib";

export const DEFAULT_MAX_ZIP_ENTRIES = 10_000;
export const DEFAULT_MAX_ZIP_ENTRY_BYTES = 32 * 1024 * 1024;
export const DEFAULT_MAX_ZIP_TOTAL_BYTES = 64 * 1024 * 1024;

const LOCAL_FILE_HEADER_SIG = 0x04034b50;
const DATA_DESCRIPTOR_SIG = 0x08074b50;
const CENTRAL_DIR_HEADER_SIG = 0x02014b50;
const EOCD_SIG = 0x06054b50;

const METHOD_STORED = 0;
const METHOD_DEFLATED = 8;

const FLAG_DATA_DESCRIPTOR = 0x0008;
const FLAG_UTF8 = 0x0800;

// Fixed deterministic DOS timestamp: 1980-01-01 00:00:00
const DETERMINISTIC_DOS_TIME = 0x0000;
const DETERMINISTIC_DOS_DATE = 0x0021;
const ZIP_VERSION_MADE_BY = 0x0314; // Unix (3) + 2.0 (20)
const ZIP_VERSION_NEEDED = 20;

// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

export class ZipError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ZipError";
  }
}

export class ZipSecurityError extends ZipError {
  constructor(message: string) {
    super(message);
    this.name = "ZipSecurityError";
  }
}

export interface ZipEntryInput {
  name: string;
  data: Buffer | string;
  /** True forces deflate, false forces stored, undefined auto-selects smallest. */
  compress?: boolean;
}

export interface ZipWriteOptions {
  /** Sort entries lexicographically by name for deterministic output (default: true). */
  sortEntries?: boolean;
}

export interface ZipReadOptions {
  /** Maximum number of entries allowed in the archive (default: 10,000). */
  maxEntries?: number;
  /** Maximum uncompressed bytes allowed for a single entry (default: 32 MiB). */
  maxEntryBytes?: number;
  /** Maximum cumulative uncompressed bytes across all entries (default: 64 MiB). */
  maxTotalBytes?: number;
}

export interface ZipEntryInfo {
  name: string;
  method: number;
  compressedSize: number;
  uncompressedSize: number;
  crc32: number;
  flags: number;
  isDirectory: boolean;
  localHeaderOffset: number;
}

export interface ZipArchive {
  entries: Map<string, Buffer>;
  info: ZipEntryInfo[];
}

// ── CRC32 (IEEE 802.3) ────────────────────────────────────────────────────────

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

/** Compute standard unsigned 32-bit CRC32 checksum for a Buffer. */
export function crc32(data: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < data.length; i++) {
    const byte = data[i] ?? 0;
    const lookup = CRC32_TABLE[(crc ^ byte) & 0xff] ?? 0;
    crc = lookup ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

// ── Path Validation (Zip-Slip Defense) ────────────────────────────────────────

/**
 * Validate a ZIP archive entry path against zip-slip and malformed names.
 * Allows directory entries ending with '/' when `allowDirectory` is true.
 */
export function assertSafeZipEntryPath(
  rawName: string,
  allowDirectory = false
): string {
  if (typeof rawName !== "string" || rawName.length === 0) {
    throw new ZipSecurityError("ZIP entry name must be a non-empty string");
  }
  if (rawName.includes("\0") || CONTROL_CHAR_RE.test(rawName)) {
    throw new ZipSecurityError(
      `ZIP entry "${rawName}" contains null byte or control characters`
    );
  }
  if (rawName.includes("\\")) {
    throw new ZipSecurityError(
      `ZIP entry "${rawName}" contains disallowed backslash path separator`
    );
  }
  if (rawName.startsWith("/") || /^[A-Za-z]:/.test(rawName)) {
    throw new ZipSecurityError(
      `ZIP entry "${rawName}" must be a relative path (no leading '/' or drive prefix)`
    );
  }

  const isDir = rawName.endsWith("/");
  if (isDir && !allowDirectory) {
    throw new ZipSecurityError(
      `ZIP entry "${rawName}" cannot end with '/' for a file entry`
    );
  }

  const trimmed = isDir ? rawName.slice(0, -1) : rawName;
  if (trimmed.length === 0) {
    throw new ZipSecurityError(`Invalid ZIP entry path "${rawName}"`);
  }

  const segments = trimmed.split("/");
  for (const seg of segments) {
    if (seg.length === 0 || seg === "." || seg === "..") {
      throw new ZipSecurityError(
        `Unsafe ZIP entry path "${rawName}" (zip-slip or empty segment rejected)`
      );
    }
  }

  return rawName;
}

// ── ZIP Writer ────────────────────────────────────────────────────────────────

/** Create a deterministic PKZIP archive Buffer from the supplied entries. */
export function writeZip(
  entries: ReadonlyArray<ZipEntryInput>,
  options: ZipWriteOptions = {}
): Buffer {
  const sortEntries = options.sortEntries ?? true;
  const seen = new Set<string>();
  const normalized: Array<{ name: string; raw: Buffer; compress?: boolean }> = [];

  for (const entry of entries) {
    const safeName = assertSafeZipEntryPath(entry.name, false);
    if (seen.has(safeName)) {
      throw new ZipError(`Duplicate ZIP entry name: "${safeName}"`);
    }
    seen.add(safeName);
    const raw =
      typeof entry.data === "string"
        ? Buffer.from(entry.data, "utf8")
        : entry.data;
    normalized.push({
      name: safeName,
      raw,
      ...(entry.compress !== undefined ? { compress: entry.compress } : {}),
    });
  }

  if (sortEntries) {
    normalized.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  }

  if (normalized.length > 0xffff) {
    throw new ZipError(
      `ZIP entry count (${normalized.length}) exceeds standard 65535 limit`
    );
  }

  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;

  for (const item of normalized) {
    const nameBuf = Buffer.from(item.name, "utf8");
    const uncompressedSize = item.raw.length;
    const checksum = crc32(item.raw);

    let method = METHOD_STORED;
    let payload = item.raw;

    if (item.compress === true) {
      method = METHOD_DEFLATED;
      payload = deflateRawSync(item.raw);
    } else if (item.compress === undefined && uncompressedSize > 0) {
      const deflated = deflateRawSync(item.raw);
      if (deflated.length < uncompressedSize) {
        method = METHOD_DEFLATED;
        payload = deflated;
      }
    }

    const compressedSize = payload.length;
    if (uncompressedSize > 0xffffffff || compressedSize > 0xffffffff) {
      throw new ZipError(
        `ZIP entry "${item.name}" exceeds 4 GiB standard ZIP limit`
      );
    }

    // Local File Header (30 bytes + filename)
    const lfh = Buffer.allocUnsafe(30);
    lfh.writeUInt32LE(LOCAL_FILE_HEADER_SIG, 0);
    lfh.writeUInt16LE(ZIP_VERSION_NEEDED, 4);
    lfh.writeUInt16LE(FLAG_UTF8, 6);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt16LE(DETERMINISTIC_DOS_TIME, 10);
    lfh.writeUInt16LE(DETERMINISTIC_DOS_DATE, 12);
    lfh.writeUInt32LE(checksum, 14);
    lfh.writeUInt32LE(compressedSize, 18);
    lfh.writeUInt32LE(uncompressedSize, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28); // extra field length

    localParts.push(lfh, nameBuf, payload);

    // Central Directory File Header (46 bytes + filename)
    const cdh = Buffer.allocUnsafe(46);
    cdh.writeUInt32LE(CENTRAL_DIR_HEADER_SIG, 0);
    cdh.writeUInt16LE(ZIP_VERSION_MADE_BY, 4);
    cdh.writeUInt16LE(ZIP_VERSION_NEEDED, 6);
    cdh.writeUInt16LE(FLAG_UTF8, 8);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt16LE(DETERMINISTIC_DOS_TIME, 12);
    cdh.writeUInt16LE(DETERMINISTIC_DOS_DATE, 14);
    cdh.writeUInt32LE(checksum, 16);
    cdh.writeUInt32LE(compressedSize, 20);
    cdh.writeUInt32LE(uncompressedSize, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30); // extra length
    cdh.writeUInt16LE(0, 32); // comment length
    cdh.writeUInt16LE(0, 34); // disk number start
    cdh.writeUInt16LE(0, 36); // internal file attrs
    cdh.writeUInt32LE((0o100644 << 16) >>> 0, 38); // external file attrs (-rw-r--r--)
    cdh.writeUInt32LE(offset, 42);

    centralParts.push(cdh, nameBuf);
    offset += 30 + nameBuf.length + compressedSize;
  }

  const centralDirBuf = Buffer.concat(centralParts);
  const eocd = Buffer.allocUnsafe(22);
  eocd.writeUInt32LE(EOCD_SIG, 0);
  eocd.writeUInt16LE(0, 4); // disk number
  eocd.writeUInt16LE(0, 6); // start disk
  eocd.writeUInt16LE(normalized.length, 8);
  eocd.writeUInt16LE(normalized.length, 10);
  eocd.writeUInt32LE(centralDirBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20); // comment length

  return Buffer.concat([...localParts, centralDirBuf, eocd]);
}

// ── ZIP Reader ────────────────────────────────────────────────────────────────

function findEocdOffset(buf: Buffer): number {
  if (buf.length < 22) {
    throw new ZipError("Invalid ZIP archive: file is smaller than 22 bytes");
  }
  const minOffset = Math.max(0, buf.length - (22 + 0xffff));
  for (let pos = buf.length - 22; pos >= minOffset; pos--) {
    if (buf.readUInt32LE(pos) === EOCD_SIG) {
      const commentLen = buf.readUInt16LE(pos + 20);
      if (pos + 22 + commentLen === buf.length) {
        return pos;
      }
    }
  }
  throw new ZipError("Invalid ZIP archive: End of Central Directory not found");
}

function resolveReadLimits(options: ZipReadOptions): {
  maxEntries: number;
  maxEntryBytes: number;
  maxTotalBytes: number;
} {
  const maxEntries = options.maxEntries ?? DEFAULT_MAX_ZIP_ENTRIES;
  const maxEntryBytes = options.maxEntryBytes ?? DEFAULT_MAX_ZIP_ENTRY_BYTES;
  const maxTotalBytes = options.maxTotalBytes ?? DEFAULT_MAX_ZIP_TOTAL_BYTES;
  if (!Number.isInteger(maxEntries) || maxEntries < 1) {
    throw new ZipError("Invalid maxEntries option");
  }
  if (!Number.isInteger(maxEntryBytes) || maxEntryBytes < 1) {
    throw new ZipError("Invalid maxEntryBytes option");
  }
  if (!Number.isInteger(maxTotalBytes) || maxTotalBytes < 1) {
    throw new ZipError("Invalid maxTotalBytes option");
  }
  return { maxEntries, maxEntryBytes, maxTotalBytes };
}

/** Parse and validate the ZIP Central Directory without decompressing entry payloads. */
export function listZipEntries(
  buf: Buffer,
  options: ZipReadOptions = {}
): ZipEntryInfo[] {
  if (!Buffer.isBuffer(buf)) {
    throw new ZipError("ZIP input must be a Buffer");
  }
  const limits = resolveReadLimits(options);
  const eocdOffset = findEocdOffset(buf);

  const diskNum = buf.readUInt16LE(eocdOffset + 4);
  const cdDisk = buf.readUInt16LE(eocdOffset + 6);
  const entriesOnDisk = buf.readUInt16LE(eocdOffset + 8);
  const totalEntries = buf.readUInt16LE(eocdOffset + 10);
  const cdSize = buf.readUInt32LE(eocdOffset + 12);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);

  if (diskNum !== 0 || cdDisk !== 0 || entriesOnDisk !== totalEntries) {
    throw new ZipError("Multi-disk ZIP archives are not supported");
  }
  if (
    totalEntries === 0xffff ||
    cdSize === 0xffffffff ||
    cdOffset === 0xffffffff
  ) {
    throw new ZipError("ZIP64 archives are not supported");
  }
  if (totalEntries > limits.maxEntries) {
    throw new ZipSecurityError(
      `ZIP archive entry count (${totalEntries}) exceeds limit (${limits.maxEntries})`
    );
  }
  if (cdOffset + cdSize > eocdOffset) {
    throw new ZipError(
      "Corrupt ZIP archive: Central Directory extends past EOCD"
    );
  }

  const infos: ZipEntryInfo[] = [];
  let cursor = cdOffset;
  let declaredTotalBytes = 0;

  for (let i = 0; i < totalEntries; i++) {
    if (cursor + 46 > cdOffset + cdSize) {
      throw new ZipError("Truncated ZIP Central Directory entry");
    }
    const sig = buf.readUInt32LE(cursor);
    if (sig !== CENTRAL_DIR_HEADER_SIG) {
      throw new ZipError(
        `Invalid Central Directory signature at offset ${cursor}`
      );
    }

    const flags = buf.readUInt16LE(cursor + 8);
    const method = buf.readUInt16LE(cursor + 10);
    const entryCrc = buf.readUInt32LE(cursor + 16);
    const compressedSize = buf.readUInt32LE(cursor + 20);
    const uncompressedSize = buf.readUInt32LE(cursor + 24);
    const nameLen = buf.readUInt16LE(cursor + 28);
    const extraLen = buf.readUInt16LE(cursor + 30);
    const commentLen = buf.readUInt16LE(cursor + 32);
    const localHeaderOffset = buf.readUInt32LE(cursor + 42);

    const recordEnd = cursor + 46 + nameLen + extraLen + commentLen;
    if (recordEnd > cdOffset + cdSize) {
      throw new ZipError("ZIP Central Directory entry extends beyond directory");
    }

    const rawName = buf.subarray(cursor + 46, cursor + 46 + nameLen).toString("utf8");
    const safeName = assertSafeZipEntryPath(rawName, true);
    const isDirectory = safeName.endsWith("/");

    if (
      compressedSize === 0xffffffff ||
      uncompressedSize === 0xffffffff ||
      localHeaderOffset === 0xffffffff
    ) {
      throw new ZipError(`ZIP64 entry "${safeName}" is not supported`);
    }

    if (uncompressedSize > limits.maxEntryBytes) {
      throw new ZipSecurityError(
        `ZIP entry "${safeName}" declared size (${uncompressedSize} bytes) exceeds per-entry limit (${limits.maxEntryBytes} bytes)`
      );
    }

    declaredTotalBytes += uncompressedSize;
    if (declaredTotalBytes > limits.maxTotalBytes) {
      throw new ZipSecurityError(
        `ZIP archive declared uncompressed size (${declaredTotalBytes} bytes) exceeds limit (${limits.maxTotalBytes} bytes)`
      );
    }

    infos.push({
      name: safeName,
      method,
      compressedSize,
      uncompressedSize,
      crc32: entryCrc,
      flags,
      isDirectory,
      localHeaderOffset,
    });

    cursor = recordEnd;
  }

  return infos;
}

function extractEntryFromBuffer(
  buf: Buffer,
  info: ZipEntryInfo,
  maxAllowedBytes: number
): Buffer {
  if ((info.flags & 0x0001) !== 0) {
    throw new ZipError(`Encrypted ZIP entry "${info.name}" is not supported`);
  }

  const lfhOffset = info.localHeaderOffset;
  if (lfhOffset + 30 > buf.length) {
    throw new ZipError(
      `Local file header for "${info.name}" is out of bounds`
    );
  }
  if (buf.readUInt32LE(lfhOffset) !== LOCAL_FILE_HEADER_SIG) {
    throw new ZipError(
      `Invalid local file header signature for "${info.name}"`
    );
  }

  const nameLen = buf.readUInt16LE(lfhOffset + 26);
  const extraLen = buf.readUInt16LE(lfhOffset + 28);
  const dataStart = lfhOffset + 30 + nameLen + extraLen;
  const dataEnd = dataStart + info.compressedSize;

  if (dataEnd > buf.length) {
    throw new ZipError(
      `Compressed payload for "${info.name}" extends beyond archive EOF`
    );
  }

  // If bit 3 (data descriptor) is set, verify optional signature bounds cleanly
  if ((info.flags & FLAG_DATA_DESCRIPTOR) !== 0 && dataEnd + 12 > buf.length) {
    throw new ZipError(
      `Truncated data descriptor for ZIP entry "${info.name}"`
    );
  }
  if (
    (info.flags & FLAG_DATA_DESCRIPTOR) !== 0 &&
    dataEnd + 4 <= buf.length &&
    buf.readUInt32LE(dataEnd) === DATA_DESCRIPTOR_SIG &&
    dataEnd + 16 > buf.length
  ) {
    throw new ZipError(
      `Truncated data descriptor for ZIP entry "${info.name}"`
    );
  }

  const compressed = buf.subarray(dataStart, dataEnd);
  let output: Buffer;

  if (info.method === METHOD_STORED) {
    if (compressed.length > maxAllowedBytes) {
      throw new ZipSecurityError(
        `ZIP entry "${info.name}" exceeds uncompressed byte limit (${maxAllowedBytes} bytes)`
      );
    }
    output = Buffer.from(compressed);
  } else if (info.method === METHOD_DEFLATED) {
    try {
      output = inflateRawSync(compressed, {
        maxOutputLength: maxAllowedBytes,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (
        msg.includes("maxOutputLength") ||
        msg.includes("exceeded") ||
        (err as { code?: string }).code === "ERR_BUFFER_TOO_LARGE"
      ) {
        throw new ZipSecurityError(
          `ZIP bomb detected: entry "${info.name}" exceeded uncompressed limit (${maxAllowedBytes} bytes)`
        );
      }
      throw new ZipError(
        `Failed to inflate ZIP entry "${info.name}": ${msg}`
      );
    }
  } else {
    throw new ZipError(
      `Unsupported ZIP compression method (${info.method}) for "${info.name}"`
    );
  }

  if (output.length !== info.uncompressedSize) {
    throw new ZipSecurityError(
      `ZIP entry "${info.name}" uncompressed size mismatch (header=${info.uncompressedSize}, actual=${output.length})`
    );
  }

  const actualCrc = crc32(output);
  if (actualCrc !== info.crc32) {
    throw new ZipError(
      `CRC32 mismatch for ZIP entry "${info.name}" (expected=0x${info.crc32.toString(16)}, actual=0x${actualCrc.toString(16)})`
    );
  }

  return output;
}

/** Read and verify all file entries from a ZIP archive Buffer. */
export function readZip(
  buf: Buffer,
  options: ZipReadOptions = {}
): ZipArchive {
  const limits = resolveReadLimits(options);
  const infos = listZipEntries(buf, limits);
  const entries = new Map<string, Buffer>();
  let totalInflated = 0;

  for (const info of infos) {
    if (info.isDirectory) {
      continue;
    }
    const remainingBudget = limits.maxTotalBytes - totalInflated;
    const entryBudget = Math.min(limits.maxEntryBytes, remainingBudget);
    if (entryBudget < 0) {
      throw new ZipSecurityError(
        `ZIP total uncompressed size exceeds limit (${limits.maxTotalBytes} bytes)`
      );
    }
    const data = extractEntryFromBuffer(buf, info, entryBudget);
    totalInflated += data.length;
    if (totalInflated > limits.maxTotalBytes) {
      throw new ZipSecurityError(
        `ZIP total uncompressed size (${totalInflated} bytes) exceeds limit (${limits.maxTotalBytes} bytes)`
      );
    }
    entries.set(info.name, data);
  }

  return { entries, info: infos };
}

/** Read a single named entry from a ZIP archive without inflating other entries. */
export function readZipEntry(
  buf: Buffer,
  entryName: string,
  options: ZipReadOptions = {}
): Buffer | undefined {
  const safeTarget = assertSafeZipEntryPath(entryName, false);
  const limits = resolveReadLimits(options);
  const infos = listZipEntries(buf, limits);
  const match = infos.find((entry) => !entry.isDirectory && entry.name === safeTarget);
  if (!match) {
    return undefined;
  }
  return extractEntryFromBuffer(
    buf,
    match,
    Math.min(limits.maxEntryBytes, limits.maxTotalBytes)
  );
}
