import { PROGRAM_MANIFEST_ERROR_CODES, ProgramManifestError } from "./errors.js";

export type CborValue =
  | { kind: "uint"; value: bigint }
  | { kind: "negative"; value: bigint }
  | { kind: "bytes"; value: Uint8Array }
  | { kind: "text"; value: string }
  | { kind: "array"; value: CborValue[]; indefinite: boolean; declared: bigint }
  | { kind: "map"; value: CborMap; indefinite: boolean; declared: bigint }
  | { kind: "other" };

export interface CborMapEntry {
  key: string;
  keyBytes: Uint8Array;
  value: CborValue;
}

export interface CborMap {
  entries: CborMapEntry[];
  index: Map<string, number>;
}

interface PathNode {
  parent: PathNode | undefined;
  segment: string;
}

function childPath(parent: PathNode | undefined, segment: string): PathNode {
  return { parent, segment };
}

function renderPath(node: PathNode | undefined): string {
  const segments: string[] = [];
  for (let current = node; current !== undefined; current = current.parent) segments.push(current.segment);
  return segments.reverse().map((segment) => `/${segment.replaceAll("~", "~0").replaceAll("/", "~1")}`).join("");
}

export function pointerChild(path: string, segment: string): string {
  return `${path}/${segment.replaceAll("~", "~0").replaceAll("/", "~1")}`;
}

interface Frame {
  value: Extract<CborValue, { kind: "array" | "map" }>;
  path: PathNode | undefined;
  state: number;
  indefinite: boolean;
  remaining: bigint;
  pendingKey: string;
  pendingKeyBytes: Uint8Array;
  previousKeyBytes: Uint8Array | undefined;
  index: number;
}

function newFrame(value: Frame["value"], path: PathNode | undefined): Frame {
  return {
    value, path, state: 0, indefinite: value.indefinite, remaining: value.declared,
    pendingKey: "", pendingKeyBytes: new Uint8Array(), previousKeyBytes: undefined, index: 0
  };
}

class CborParser {
  offset = 0;
  nonCanonical = false;

  constructor(private readonly data: Uint8Array) {}

  parseDocument(): { root: CborValue; nonCanonical: boolean } {
    if (this.data.length === 0) this.fail("", "empty CBOR document");
    const root = this.readValue(undefined);
    const stack: Frame[] = [];
    if (root.kind === "array" || root.kind === "map") stack.push(newFrame(root, undefined));
    while (stack.length > 0) {
      const top = stack[stack.length - 1]!;
      if (top.value.kind === "array") {
        if (top.indefinite) {
          if (this.takeBreak()) {
            stack.pop();
            continue;
          }
        } else if (top.remaining === 0n) {
          stack.pop();
          continue;
        }
        const path = childPath(top.path, String(top.index));
        const child = this.readValue(path);
        top.value.value.push(child);
        top.index += 1;
        if (!top.indefinite) top.remaining -= 1n;
        if (child.kind === "array" || child.kind === "map") stack.push(newFrame(child, path));
        continue;
      }

      if (top.state === 0) {
        if (top.indefinite) {
          if (this.takeBreak()) {
            stack.pop();
            continue;
          }
        } else if (top.remaining === 0n) {
          stack.pop();
          continue;
        }
        const keyValue = this.readValue(top.path);
        if (keyValue.kind !== "text") this.fail(renderPath(top.path), "CBOR map keys must be text strings");
        const keyBytes = canonicalCBOR(keyValue);
        const keyPath = childPath(top.path, keyValue.value);
        if (top.value.value.index.has(keyValue.value)) this.fail(renderPath(keyPath), "duplicate CBOR map key");
        if (top.previousKeyBytes !== undefined && bytesCompare(top.previousKeyBytes, keyBytes) > 0) this.nonCanonical = true;
        top.pendingKey = keyValue.value;
        top.pendingKeyBytes = keyBytes;
        top.previousKeyBytes = keyBytes;
        top.state = 1;
        continue;
      }

      const path = childPath(top.path, top.pendingKey);
      const child = this.readValue(path);
      top.value.value.index.set(top.pendingKey, top.value.value.entries.length);
      top.value.value.entries.push({ key: top.pendingKey, keyBytes: top.pendingKeyBytes, value: child });
      top.pendingKey = "";
      top.pendingKeyBytes = new Uint8Array();
      top.state = 0;
      if (!top.indefinite) top.remaining -= 1n;
      if (child.kind === "array" || child.kind === "map") stack.push(newFrame(child, path));
    }
    if (this.offset !== this.data.length) this.fail("", "trailing bytes after root CBOR value");
    return { root, nonCanonical: this.nonCanonical };
  }

  private readValue(path: PathNode | undefined): CborValue {
    const { major, argument, indefinite } = this.readHead(path);
    switch (major) {
      case 0: return { kind: "uint", value: argument };
      case 1: return { kind: "negative", value: argument };
      case 2:
        if (indefinite) {
          this.nonCanonical = true;
          return { kind: "bytes", value: this.readIndefiniteString(path, false) };
        }
        return { kind: "bytes", value: this.readStringBytes(argument, path) };
      case 3:
        if (indefinite) {
          this.nonCanonical = true;
          return { kind: "text", value: this.decodeText(this.readIndefiniteString(path, true), path) };
        }
        return { kind: "text", value: this.decodeText(this.readStringBytes(argument, path), path) };
      case 4:
        if (indefinite) this.nonCanonical = true;
        return { kind: "array", value: [], indefinite, declared: argument };
      case 5:
        if (indefinite) this.nonCanonical = true;
        return { kind: "map", value: { entries: [], index: new Map() }, indefinite, declared: argument };
      case 6: this.fail(renderPath(path), "CBOR tags are not allowed");
      case 7:
        if (indefinite) this.fail(renderPath(path), "unexpected CBOR break");
        return { kind: "other" };
      default: this.fail(renderPath(path), "unsupported CBOR major type");
    }
  }

  private readHead(path: PathNode | undefined): { major: number; argument: bigint; indefinite: boolean } {
    const first = this.data[this.offset++];
    if (first === undefined) this.fail(renderPath(path), "unexpected end of input");
    const major = first >> 5;
    const additional = first & 0x1f;
    if (additional < 24) return { major, argument: BigInt(additional), indefinite: false };
    if (additional === 31) {
      if (major < 2 || major > 5) this.fail(renderPath(path), "indefinite-length header is only valid for byte strings, text strings, arrays and maps");
      return { major, argument: 0n, indefinite: true };
    }
    if (additional !== 24 && additional !== 25 && additional !== 26 && additional !== 27) {
      this.fail(renderPath(path), "reserved CBOR additional information");
    }
    const count = 1 << (additional - 24);
    if (this.offset + count > this.data.length) this.fail(renderPath(path), "truncated CBOR argument");
    let argument = 0n;
    for (let index = 0; index < count; index += 1) argument = (argument << 8n) | BigInt(this.data[this.offset++]!);
    const shortest = additional === 24 ? 24n : additional === 25 ? 0x100n : additional === 26 ? 0x1_0000n : 0x1_0000_0000n;
    if ((major !== 7 && argument < shortest) || (major === 7 && additional === 24 && argument < 24n)) this.nonCanonical = true;
    return { major, argument, indefinite: false };
  }

  private readStringBytes(length: bigint, path: PathNode | undefined): Uint8Array {
    if (length > BigInt(this.data.length - this.offset)) this.fail(renderPath(path), "truncated CBOR byte or text string");
    const size = Number(length);
    const output = this.data.slice(this.offset, this.offset + size);
    this.offset += size;
    return output;
  }

  private readIndefiniteString(path: PathNode | undefined, text: boolean): Uint8Array {
    const chunks: Uint8Array[] = [];
    while (true) {
      if (this.offset >= this.data.length) this.fail(renderPath(path), "unterminated indefinite CBOR string");
      if (this.takeBreak()) break;
      const { major, argument, indefinite } = this.readHead(path);
      const expected = text ? 3 : 2;
      if (major !== expected || indefinite) this.fail(renderPath(path), "invalid indefinite CBOR string chunk");
      const chunk = this.readStringBytes(argument, path);
      if (text) this.decodeText(chunk, path);
      chunks.push(chunk);
    }
    const output = new Uint8Array(chunks.reduce((total, chunk) => total + chunk.length, 0));
    let offset = 0;
    for (const chunk of chunks) {
      output.set(chunk, offset);
      offset += chunk.length;
    }
    return output;
  }

  private decodeText(bytes: Uint8Array, path: PathNode | undefined): string {
    try {
      return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    } catch (cause) {
      throw new ProgramManifestError(PROGRAM_MANIFEST_ERROR_CODES.INVALID_CBOR, renderPath(path), "CBOR text string is not valid UTF-8", { cause });
    }
  }

  private takeBreak(): boolean {
    if (this.data[this.offset] !== 0xff) return false;
    this.offset += 1;
    return true;
  }

  private fail(path: string, message: string): never {
    throw new ProgramManifestError(PROGRAM_MANIFEST_ERROR_CODES.INVALID_CBOR, path, message);
  }
}

export function parseCBORDocument(bytes: Uint8Array): { root: CborValue; nonCanonical: boolean } {
  return new CborParser(bytes).parseDocument();
}

export function canonicalCBOR(value: CborValue): Uint8Array {
  const output: number[] = [];
  appendCanonicalCBOR(value, output);
  return Uint8Array.from(output);
}

function appendCanonicalCBOR(value: CborValue, output: number[]): void {
  switch (value.kind) {
    case "uint": appendHead(output, 0, value.value); return;
    case "bytes":
      appendHead(output, 2, BigInt(value.value.length));
      for (const byte of value.value) output.push(byte);
      return;
    case "text": {
      const encoded = new TextEncoder().encode(value.value);
      appendHead(output, 3, BigInt(encoded.length));
      for (const byte of encoded) output.push(byte);
      return;
    }
    case "array":
      appendHead(output, 4, BigInt(value.value.length));
      for (const child of value.value) appendCanonicalCBOR(child, output);
      return;
    case "map": {
      const entries = [...value.value.entries].sort((left, right) => bytesCompare(left.keyBytes, right.keyBytes));
      appendHead(output, 5, BigInt(entries.length));
      for (const entry of entries) {
        for (const byte of entry.keyBytes) output.push(byte);
        appendCanonicalCBOR(entry.value, output);
      }
      return;
    }
    case "negative":
    case "other": return;
  }
}

function appendHead(output: number[], major: number, value: bigint): void {
  if (value < 24n) output.push((major << 5) | Number(value));
  else if (value <= 0xffn) output.push((major << 5) | 24, Number(value));
  else if (value <= 0xffffn) output.push((major << 5) | 25, Number(value >> 8n), Number(value & 0xffn));
  else if (value <= 0xffff_ffffn) {
    output.push((major << 5) | 26);
    for (let shift = 24n; shift >= 0n; shift -= 8n) output.push(Number((value >> shift) & 0xffn));
  } else {
    output.push((major << 5) | 27);
    for (let shift = 56n; shift >= 0n; shift -= 8n) output.push(Number((value >> shift) & 0xffn));
  }
}

function bytesCompare(left: Uint8Array, right: Uint8Array): number {
  const length = Math.min(left.length, right.length);
  for (let index = 0; index < length; index += 1) {
    if (left[index] !== right[index]) return left[index]! < right[index]! ? -1 : 1;
  }
  return left.length - right.length;
}

export function cborMapValue(object: Map<string, CborValue>): Extract<CborValue, { kind: "map" }> {
  const value: Extract<CborValue, { kind: "map" }> = {
    kind: "map", value: { entries: [], index: new Map() }, indefinite: false, declared: 0n
  };
  for (const [key, child] of object) {
    const keyBytes = canonicalCBOR(cborTextValue(key));
    value.value.index.set(key, value.value.entries.length);
    value.value.entries.push({ key, keyBytes, value: child });
  }
  return value;
}

export function cborTextValue(value: string): Extract<CborValue, { kind: "text" }> {
  return { kind: "text", value };
}

export function cborUintValue(value: bigint): Extract<CborValue, { kind: "uint" }> {
  return { kind: "uint", value };
}

export function cborModelInteger(value: number): CborValue {
  if (!Number.isSafeInteger(value)) return { kind: "other" };
  if (value < 0) return { kind: "negative", value: BigInt(-(value + 1)) + 1n };
  return cborUintValue(BigInt(value));
}

export function cborBytesValue(value: Uint8Array): Extract<CborValue, { kind: "bytes" }> {
  return { kind: "bytes", value: value.slice() };
}
