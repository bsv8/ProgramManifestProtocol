import { sha256 as nobleSha256, sha512 as nobleSha512 } from "@noble/hashes/sha2.js";
import { createSeed } from "masterseed";
import { ERROR_CODES, streamSeedError } from "./errors.js";
import { newDigest } from "./ids.js";

/**
 * SHA-256/SHA-512 适配层。
 *
 * 协议代码不再内置自研 hash 实现，统一使用 @noble/hashes 的成熟实现。
 * 每次调用都返回独立 Uint8Array，调用方修改返回值不会影响 SDK 内部状态。
 */
export function sha256(input: Uint8Array): Uint8Array {
  return new Uint8Array(nobleSha256(input));
}

export function sha512(input: Uint8Array): Uint8Array {
  return new Uint8Array(nobleSha512(input));
}

/** Compute the MasterSeed Seed Hash of exact complete-file bytes. */
export async function masterSeedHash(input: Uint8Array, signal?: AbortSignal): Promise<ReturnType<typeof newDigest>> {
  const snapshot = new Uint8Array(input);
  try {
    const info = await createSeed([snapshot], { write() {} }, signal);
    return newDigest(info.seedHash.toBytes());
  } catch (error) {
    if (signal?.aborted || (typeof error === "object" && error !== null && "code" in error && error.code === "ABORTED")) {
      throw streamSeedError(ERROR_CODES.CANCELLED, "MasterSeed Seed Hash calculation was aborted", error);
    }
    throw streamSeedError(ERROR_CODES.SEED_HASH_FAILURE, "MasterSeed Seed Hash calculation failed", error);
  }
}

/** 拼接字节片段；输入不会被修改。 */
export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const output = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}
