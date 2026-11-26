import {
  KIND_DATA_NODE,
  KIND_END_NODE,
  KIND_PROGRAM_INFO,
  MAX_NODE_OBJECT_SIZE,
  WIRE_VERSION
} from "../protocol/constants.js";
import { ERROR_CODES, streamSeedError } from "../protocol/errors.js";
import { copyBytes } from "../protocol/ids.js";
import { CBORDecoder } from "../internal/cbor-codec.js";
import { decodeNode } from "../node/codec.js";
import { decodeProgramObject } from "../program/codec.js";
import type { WireKind } from "../protocol/constants.js";
import { createArtifact, type Artifact } from "./artifact.js";

/** 读取 version/kind 并路由到唯一 typed decoder。 */
export async function parseArtifact(data: Uint8Array): Promise<Artifact> {
  if (data.length > MAX_NODE_OBJECT_SIZE) throw streamSeedError(ERROR_CODES.FIELD_TOO_LARGE, "wire object exceeds V1 limit");
  const snapshot = copyBytes(data);
  const { version, kind } = readVersionKind(snapshot);
  if (version !== WIRE_VERSION) throw streamSeedError(ERROR_CODES.UNSUPPORTED_VERSION, "unsupported wire version");
  let value: Artifact["value"];
  if (kind === KIND_PROGRAM_INFO) value = decodeProgramObject(snapshot);
  else if (kind === KIND_DATA_NODE || kind === KIND_END_NODE) value = await decodeNode(snapshot);
  else throw streamSeedError(ERROR_CODES.UNSUPPORTED_KIND, "unsupported wire kind");
  return createArtifact(version, kind as WireKind, snapshot, value);
}

/** 顶层解析并额外要求 expectedKind。 */
export async function parseArtifactAs(data: Uint8Array, expectedKind: WireKind): Promise<Artifact> {
  const artifact = await parseArtifact(data);
  if (artifact.kind !== expectedKind) throw streamSeedError(ERROR_CODES.UNSUPPORTED_KIND, "artifact kind does not match expected kind");
  return artifact;
}

/** 只读取顶层前缀，不宣称对象已经完整解析或认证。 */
export function readVersionKind(data: Uint8Array): { version: number; kind: WireKind | number } {
  const input = new CBORDecoder(data, BigInt(MAX_NODE_OBJECT_SIZE));
  const length = input.array();
  if (length < 2) throw streamSeedError(ERROR_CODES.INVALID_LENGTH, "top-level array must contain version and kind");
  const version = Number(input.uint());
  const kind = Number(input.uint());
  return { version, kind: kind as WireKind | number };
}
