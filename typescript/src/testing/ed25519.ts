import { ed25519 } from "@noble/curves/ed25519.js";

const ED25519_SEED_SIZE = 32;

/** 根据 RFC 8032 seed 计算 Ed25519 公钥；仅供仓库测试 signer 使用。 */
export function publicKeyFromSeed(seed: Uint8Array): Uint8Array {
  if (seed.length !== ED25519_SEED_SIZE) throw new RangeError("Ed25519 seed must be 32 bytes");
  return new Uint8Array(ed25519.getPublicKey(seed));
}

/** 根据 RFC 8032 计算纯 Ed25519 签名；仅供仓库测试 signer 使用。 */
export function signEd25519(seed: Uint8Array, message: Uint8Array): Uint8Array {
  if (seed.length !== ED25519_SEED_SIZE) throw new RangeError("Ed25519 seed must be 32 bytes");
  return new Uint8Array(ed25519.sign(message, seed));
}
