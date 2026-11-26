import { CHANNEL_PUBLIC_KEY_SIZE, DIGEST_SIZE, MAX_UINT64, PUBLIC_KEY_SIZE, SIGNATURE_SIZE } from "./constants.js";
import { ERROR_CODES, streamSeedError } from "./errors.js";
import { isValidCompressedPublicKey } from "../internal/secp256k1.js";

declare const digestBrand: unique symbol;
declare const streamIdBrand: unique symbol;
declare const publicKeyBrand: unique symbol;
declare const channelPublicKeyBrand: unique symbol;
declare const signatureBrand: unique symbol;
declare const releaseSaltBrand: unique symbol;

/** 固定 32 字节 SHA-256 摘要；brand 防止与其他 32 字节值混传。 */
export type Digest = Uint8Array & { readonly [digestBrand]: "Digest" };
/** ProgramInfo exact CBOR 的 MasterSeed Seed Hash；brand 防止误当普通 Digest。 */
export type StreamID = Uint8Array & { readonly [streamIdBrand]: "StreamID" };
/** 严格 Ed25519 32 字节公钥。 */
export type PublicKey = Uint8Array & { readonly [publicKeyBrand]: "PublicKey" };
/** 严格压缩 secp256k1 33 字节公钥。 */
export type ChannelPublicKey = Uint8Array & { readonly [channelPublicKeyBrand]: "ChannelPublicKey" };
/** 严格 Ed25519 64 字节签名。 */
export type Signature = Uint8Array & { readonly [signatureBrand]: "Signature" };
/** 非全零 32 字节发行盐。 */
export type ReleaseSalt = Uint8Array & { readonly [releaseSaltBrand]: "ReleaseSalt" };
/** V1 node ID；禁止使用 number。 */
export type NodeID = bigint;

/** 复制字节，同时保留已经通过构造器建立的 brand。 */
export function copyBytes<T extends Uint8Array>(value: T): T {
  return new Uint8Array(value) as unknown as T;
}

function brand<T extends Uint8Array>(value: Uint8Array): T {
  return value as unknown as T;
}

export function assertLength(value: Uint8Array, expected: number, code = ERROR_CODES.INVALID_LENGTH): void {
  if (value.length !== expected) {
    throw streamSeedError(code, `byte length ${value.length}, expected ${expected}`);
  }
}

export function newDigest(value: Uint8Array): Digest {
  assertLength(value, DIGEST_SIZE);
  return brand<Digest>(copyBytes(value));
}

export function newStreamID(value: Uint8Array): StreamID {
  assertLength(value, DIGEST_SIZE);
  return brand<StreamID>(copyBytes(value));
}

export function newPublicKey(value: Uint8Array): PublicKey {
  assertLength(value, PUBLIC_KEY_SIZE);
  return brand<PublicKey>(copyBytes(value));
}

export function newChannelPublicKey(value: Uint8Array): ChannelPublicKey {
  assertLength(value, CHANNEL_PUBLIC_KEY_SIZE);
  if (!isValidCompressedPublicKey(value)) {
    throw streamSeedError(ERROR_CODES.INVALID_PUBLIC_KEY, "channel public key is not a canonical compressed secp256k1 point");
  }
  return brand<ChannelPublicKey>(copyBytes(value));
}

export function newSignature(value: Uint8Array): Signature {
  assertLength(value, SIGNATURE_SIZE);
  return brand<Signature>(copyBytes(value));
}

export function newReleaseSalt(value: Uint8Array): ReleaseSalt {
  assertLength(value, DIGEST_SIZE);
  if (value.every((byte) => byte === 0)) {
    throw streamSeedError(ERROR_CODES.INVALID_LENGTH, "release salt must not be all zero");
  }
  return brand<ReleaseSalt>(copyBytes(value));
}

/** 使用 Web Crypto getRandomValues 生成非全零发行盐。 */
export function generateReleaseSalt(): ReleaseSalt {
  const output = new Uint8Array(DIGEST_SIZE);
  try {
    if (!globalThis.crypto?.getRandomValues) throw new Error("Web Crypto getRandomValues is unavailable");
    globalThis.crypto.getRandomValues(output);
  } catch (error) {
    throw streamSeedError(ERROR_CODES.RANDOM_SOURCE_FAILURE, "unable to generate release salt", error);
  }
  if (output.every((byte) => byte === 0)) throw streamSeedError(ERROR_CODES.RANDOM_SOURCE_FAILURE, "random source returned all-zero release salt");
  return newReleaseSalt(output);
}

const EMPTY_PAYLOAD_HASH = new Uint8Array([
  0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
  0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
  0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
  0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55
]);

/** 返回 END Node 使用的 SHA-256(empty) 副本；不会暴露可变全局数组。 */
export function emptyPayloadHash(): Digest {
  return newDigest(EMPTY_PAYLOAD_HASH);
}

export function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= (left[index] ?? 0) ^ (right[index] ?? 0);
  }
  return difference === 0;
}

export function bytesToHex(value: Uint8Array): string {
  let output = "";
  for (const byte of value) output += byte.toString(16).padStart(2, "0");
  return output;
}

export function hexToBytes(value: string): Uint8Array {
  if (value.length !== DIGEST_SIZE * 2 || !/^[0-9a-fA-F]+$/.test(value)) {
    throw streamSeedError(ERROR_CODES.INVALID_HASH_ENCODING, "expected exactly 64 hexadecimal characters");
  }
  const output = new Uint8Array(DIGEST_SIZE);
  for (let index = 0; index < output.length; index += 1) {
    output[index] = Number.parseInt(value.slice(index * 2, index * 2 + 2), 16);
  }
  return output;
}

export function parseDigestHex(value: string): Digest {
  return newDigest(hexToBytes(value));
}

export function parseStreamIDHex(value: string): StreamID {
  return newStreamID(hexToBytes(value));
}

/** 接受恰好 32 字节 raw 或 64 字符 hex。 */
export function parseStreamID(value: Uint8Array | string): StreamID {
  if (typeof value === "string") return parseStreamIDHex(value);
  if (value.length === DIGEST_SIZE) return newStreamID(value);
  throw streamSeedError(ERROR_CODES.INVALID_HASH_ENCODING, "stream ID must be 32 raw bytes or 64 hex characters");
}

export function nodeIDFromDecimal(value: string): NodeID {
  if (!/^(0|[1-9][0-9]*)$/.test(value) || value.length > 20) {
    throw streamSeedError(ERROR_CODES.INVALID_LENGTH, "node ID must be an unsigned decimal string in uint64 range");
  }
  const nodeID = BigInt(value);
  assertNodeID(nodeID);
  return nodeID;
}

export function nodeIDToDecimal(value: NodeID): string {
  assertNodeID(value);
  return value.toString(10);
}

export function assertNodeID(value: NodeID): void {
  if (typeof value !== "bigint" || value < 0n || value > MAX_UINT64) {
    throw streamSeedError(ERROR_CODES.INVALID_LENGTH, "node ID must be bigint in uint64 range");
  }
}

export function nextNodeID(current: NodeID): NodeID {
  assertNodeID(current);
  if (current === MAX_UINT64) {
    throw streamSeedError(ERROR_CODES.NODE_ID_OVERFLOW, "node ID cannot advance past uint64 maximum");
  }
  return current + 1n;
}

/** 供 JSON/log 使用的小写 hex 形式。 */
export function digestToJSON(value: Digest): string {
  assertLength(value, DIGEST_SIZE);
  return bytesToHex(value);
}
