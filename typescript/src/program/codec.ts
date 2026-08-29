import {
  KIND_PROGRAM_INFO,
  MAX_DESCRIPTION_BYTES,
  MAX_NAME_BYTES,
  MAX_PROGRAM_OBJECT_SIZE,
  PROGRAM_INFO_ARRAY_LENGTH,
  WIRE_VERSION
} from "../protocol/constants.js";
import { ERROR_CODES, streamSeedError } from "../protocol/errors.js";
import { bytesEqual, newDigest, newPublicKey, newReleaseSalt, newStreamID, copyBytes } from "../protocol/ids.js";
import { sha256 } from "../protocol/hash.js";
import { CBORDecoder, CBOREncoder } from "../internal/cbor-codec.js";
import { isValidPublicKey } from "../internal/ed25519.js";
import {
  createDecodedProgram,
  createProgramObject,
  createVerifiedProgram,
  type DecodedProgram,
  type ProgramInfo,
  type ProgramObject,
  type VerifiedProgram
} from "./types.js";

const encoder = new TextEncoder();

/** 规范化并编码 ProgramInfo，同时计算 stream ID。 */
export function buildProgramObject(info: ProgramInfo): ProgramObject {
  const normalized = normalizeForBuild(info);
  const bytes = encodeNormalizedProgramInfo(normalized);
  return createProgramObject(cloneInfo(normalized), newStreamID(sha256(bytes)), bytes);
}

/** 编码 ProgramInfo 的唯一 V1 deterministic-CBOR。 */
export function encodeProgramInfo(info: ProgramInfo): Uint8Array {
  return encodeNormalizedProgramInfo(normalizeForBuild(info));
}

/** 只做严格结构解析，不建立 stream ID 或发布者信任。 */
export function decodeProgramObject(data: Uint8Array): DecodedProgram {
  if (data.length > MAX_PROGRAM_OBJECT_SIZE) {
    throw streamSeedError(ERROR_CODES.FIELD_TOO_LARGE, `program object exceeds ${MAX_PROGRAM_OBJECT_SIZE} bytes`);
  }
  const info = decodeProgramInfo(data);
  return createDecodedProgram(cloneInfo(info), data);
}

/** 先验证完整对象 SHA-256，再严格解析并返回 VerifiedProgram。 */
export function verifyProgramObject(expectedStreamId: Uint8Array, data: Uint8Array): VerifiedProgram {
  if (data.length > MAX_PROGRAM_OBJECT_SIZE) {
    throw streamSeedError(ERROR_CODES.FIELD_TOO_LARGE, `program object exceeds ${MAX_PROGRAM_OBJECT_SIZE} bytes`);
  }
  const expected = newStreamID(expectedStreamId);
  if (!bytesEqual(sha256(data), expected)) {
    throw streamSeedError(ERROR_CODES.STREAM_ID_MISMATCH, "program object hash does not match expected stream ID");
  }
  const decoded = decodeProgramObject(data);
  return createVerifiedProgram(decoded.info, expected, data);
}

function encodeNormalizedProgramInfo(info: ProgramInfo): Uint8Array {
  const output = new CBOREncoder();
  output.array(PROGRAM_INFO_ARRAY_LENGTH);
  output.uint(BigInt(WIRE_VERSION));
  output.uint(BigInt(KIND_PROGRAM_INFO));
  output.text(info.name);
  output.uint(info.publishedAtMs);
  output.bytes(info.publisherPublicKey);
  output.text(info.description);
  output.bytes(info.coverSeedHash);
  output.bytes(info.releaseSalt);
  return output.finish();
}

function decodeProgramInfo(data: Uint8Array): ProgramInfo {
  const input = new CBORDecoder(data, BigInt(MAX_PROGRAM_OBJECT_SIZE));
  if (input.array() !== PROGRAM_INFO_ARRAY_LENGTH) {
    throw streamSeedError(ERROR_CODES.INVALID_LENGTH, "ProgramInfo array must contain exactly 8 items");
  }
  if (input.uint() !== BigInt(WIRE_VERSION)) {
    throw streamSeedError(ERROR_CODES.UNSUPPORTED_VERSION, "unsupported ProgramInfo wire version");
  }
  if (input.uint() !== BigInt(KIND_PROGRAM_INFO)) {
    throw streamSeedError(ERROR_CODES.UNSUPPORTED_KIND, "unsupported ProgramInfo kind");
  }
  const name = input.text(MAX_NAME_BYTES);
  const publishedAtMs = input.uint();
  const publicKeyBytes = input.bytes(32);
  if (publicKeyBytes.length !== 32 || !isValidPublicKey(publicKeyBytes)) {
    throw streamSeedError(ERROR_CODES.INVALID_PUBLIC_KEY, "ProgramInfo public key is not a strict Ed25519 key");
  }
  const description = input.text(MAX_DESCRIPTION_BYTES);
  const coverBytes = input.bytes(32);
  if (coverBytes.length !== 32) throw streamSeedError(ERROR_CODES.INVALID_LENGTH, "cover seed hash must be 32 bytes");
  const saltBytes = input.bytes(32);
  if (saltBytes.length !== 32 || saltBytes.every((byte) => byte === 0)) {
    throw streamSeedError(ERROR_CODES.INVALID_LENGTH, "release salt must be 32 non-zero bytes");
  }
  input.requireEOF();
  const info: ProgramInfo = {
    name,
    publishedAtMs,
    publisherPublicKey: newPublicKey(publicKeyBytes),
    description,
    coverSeedHash: newDigest(coverBytes),
    releaseSalt: newReleaseSalt(saltBytes)
  };
  validateCanonicalText(info.name, MAX_NAME_BYTES, false);
  validateCanonicalText(info.description, MAX_DESCRIPTION_BYTES, true);
  if (!bytesEqual(encodeNormalizedProgramInfo(info), data)) {
    throw streamSeedError(ERROR_CODES.NON_CANONICAL_CBOR, "ProgramInfo does not re-encode byte-for-byte");
  }
  return info;
}

function normalizeForBuild(info: ProgramInfo): ProgramInfo {
  const name = normalizeText(info.name, MAX_NAME_BYTES, false);
  const description = normalizeText(info.description, MAX_DESCRIPTION_BYTES, true);
  if (!isValidPublicKey(info.publisherPublicKey)) {
    throw streamSeedError(ERROR_CODES.INVALID_PUBLIC_KEY, "ProgramInfo public key is not a strict Ed25519 key");
  }
  const coverSeedHash = newDigest(info.coverSeedHash);
  const releaseSalt = newReleaseSalt(info.releaseSalt);
  if (typeof info.publishedAtMs !== "bigint" || info.publishedAtMs < 0n || info.publishedAtMs > 0xffff_ffff_ffff_ffffn) {
    throw streamSeedError(ERROR_CODES.INVALID_LENGTH, "publishedAtMs must be bigint in uint64 range");
  }
  return {
    name,
    publishedAtMs: info.publishedAtMs,
    publisherPublicKey: newPublicKey(info.publisherPublicKey),
    description,
    coverSeedHash,
    releaseSalt
  };
}

function normalizeText(value: string, limit: number, allowEmpty: boolean): string {
  if (typeof value !== "string" || hasUnpairedSurrogate(value)) {
    throw streamSeedError(ERROR_CODES.INVALID_UTF8, "text is not valid UTF-8");
  }
  const normalized = value.normalize("NFC");
  validateCanonicalText(normalized, limit, allowEmpty);
  return normalized;
}

function validateCanonicalText(value: string, limit: number, allowEmpty: boolean): void {
  if (hasUnpairedSurrogate(value)) throw streamSeedError(ERROR_CODES.INVALID_UTF8, "text is not valid UTF-8");
  if (value.normalize("NFC") !== value) throw streamSeedError(ERROR_CODES.NON_CANONICAL_TEXT, "text is not Unicode NFC");
  const length = encoder.encode(value).length;
  if ((!allowEmpty && length === 0) || length > limit) {
    throw streamSeedError(ERROR_CODES.INVALID_LENGTH, `text UTF-8 length ${length} is outside allowed range`);
  }
}

function hasUnpairedSurrogate(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (next < 0xdc00 || next > 0xdfff) return true;
      index += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

function cloneInfo(info: ProgramInfo): ProgramInfo {
  return {
    name: info.name,
    publishedAtMs: info.publishedAtMs,
    publisherPublicKey: copyBytes(info.publisherPublicKey),
    description: info.description,
    coverSeedHash: copyBytes(info.coverSeedHash),
    releaseSalt: copyBytes(info.releaseSalt)
  };
}
