import { KIND_DATA_NODE, KIND_END_NODE } from "../protocol/constants.js";
import { ERROR_CODES, streamSeedError } from "../protocol/errors.js";
import { copyBytes, newPublicKey, newSignature, bytesEqual } from "../protocol/ids.js";
import { buildNodeSignatureInput, encodeNodeDocument } from "./document.js";
import { isValidPublicKey } from "../internal/ed25519.js";
import { publicKeyFromSeed, signEd25519 } from "../testing/ed25519.js";
import type { NodeSigner, NodeSigningFields } from "./types.js";

/**
 * 仅供测试和互操作 fixture 使用的本地 signer。
 *
 * 该实现会在 JavaScript 进程内持有 seed，不能视为生产密钥保护方案；生产环境
 * 应通过 NodeSigner 接入 Web Crypto、Vault、HSM 或远程签名服务。
 */
export class TestOnlyLocalNodeSigner implements NodeSigner {
  private readonly seed: Uint8Array;
  private readonly key: Uint8Array;

  private constructor(seed: Uint8Array) {
    this.seed = copyBytes(seed);
    this.key = publicKeyFromSeed(this.seed);
  }

  /** 从 RFC 8032 seed 创建本地 signer。 */
  static fromSeed(seed: Uint8Array): TestOnlyLocalNodeSigner {
    if (!(seed instanceof Uint8Array) || seed.length !== 32) throw streamSeedError(ERROR_CODES.INVALID_LENGTH, "Ed25519 seed must be 32 bytes");
    return new TestOnlyLocalNodeSigner(seed);
  }

  /** 生成测试用 signer；不要把返回的本地私钥实现用于生产密钥托管。 */
  static generate(): TestOnlyLocalNodeSigner {
    const seed = new Uint8Array(32);
    try {
      if (!globalThis.crypto?.getRandomValues) throw new Error("Web Crypto getRandomValues is unavailable");
      globalThis.crypto.getRandomValues(seed);
    } catch (error) {
      throw streamSeedError(ERROR_CODES.RANDOM_SOURCE_FAILURE, "unable to generate Ed25519 seed", error);
    }
    return new TestOnlyLocalNodeSigner(seed);
  }

  publicKey(): ReturnType<typeof newPublicKey> { return newPublicKey(this.key); }

  async signNode(fields: NodeSigningFields, signal?: AbortSignal): Promise<ReturnType<typeof newSignature>> {
    if (signal?.aborted) throw streamSeedError(ERROR_CODES.CANCELLED, "Node signing was aborted");
    if (fields.kind !== KIND_DATA_NODE && fields.kind !== KIND_END_NODE) throw streamSeedError(ERROR_CODES.UNSUPPORTED_KIND, "invalid signing kind");
    if (!bytesEqual(fields.document.publisherPublicKey, this.key)) throw streamSeedError(ERROR_CODES.PUBLISHER_KEY_MISMATCH, "document key does not match local signer");
    if (!isValidPublicKey(this.key)) throw streamSeedError(ERROR_CODES.INVALID_PUBLIC_KEY, "local signer key is invalid");
    const documentBytes = encodeNodeDocument(fields.document);
    const input = buildNodeSignatureInput(fields.kind, documentBytes);
    const signature = newSignature(signEd25519(this.seed, input));
    if (signal?.aborted) throw streamSeedError(ERROR_CODES.CANCELLED, "Node signing was aborted");
    return signature;
  }
}

/** 生成测试用本地 signer；生产环境应改用外部 signer/HSM。 */
export function generateTestOnlyLocalNodeSigner(): TestOnlyLocalNodeSigner {
  return TestOnlyLocalNodeSigner.generate();
}
