import { cloneMediaBlocks } from "./media.js";
import { copyBytes, type Digest, type NodeID, type PublicKey, type Signature, type StreamID } from "../protocol/ids.js";
import type { WireKind } from "../protocol/constants.js";

/** 指向同一节目中一个已提交节点的完整文件 MasterSeed Seed Hash。 */
export interface NodeRef {
  /** 被引用节点的序号。 */
  nodeId: NodeID;
  /** 被引用完整节点文件的 32 字节 MasterSeed Seed Hash。 */
  seedHash: Digest;
}

/** 构造 Node 时的公共定位字段。 */
export interface NodeFields {
  /** Node 所属的 stream ID。 */
  streamId: StreamID;
  /** Node 在 stream 中的 bigint 编号。 */
  nodeId: NodeID;
  /** 必须与 signer.publicKey() 相同。 */
  publisherPublicKey: PublicKey;
  /** 严格降序的紧邻前序引用；序号 0 必须为空。 */
  refs: readonly NodeRef[];
}

/** DATA/END 共用的六元认证子文档。 */
export interface NodeDocument {
  /** Node 所属的 stream ID。 */
  streamId: StreamID;
  /** 从 0 开始递增的 Node 编号。 */
  nodeId: NodeID;
  /** 签署此 Node 的 Ed25519 公钥。 */
  publisherPublicKey: PublicKey;
  /** exact media-container CBOR 的完整字节数；END 必须为 0。 */
  payloadSize: bigint;
  /** exact media-container CBOR 的 SHA-256；END 必须是 SHA-256(empty)。 */
  payloadHash: Digest;
  /** 最多 64 条严格降序的紧邻前序引用。 */
  refs: NodeRef[];
}

/** typed signer 收到的结构化签名字段。 */
export interface NodeSigningFields {
  /** 2=DATA，3=END，防止跨 Kind 换壳。 */
  kind: Exclude<WireKind, 1>;
  /** 待签名的认证子文档。 */
  document: NodeDocument;
}

const DECODED_NODE_TOKEN: unique symbol = Symbol("streamseed.decoded-node");

/** 严格解析但尚未绑定目标 ProgramInfo 或签名信任的 Node；byte getter 返回副本。 */
export class DecodedNode {
  readonly #storedKind: Exclude<WireKind, 1>;
  readonly #storedDocument: NodeDocument;
  readonly #storedDocumentBytes: Uint8Array;
  readonly #storedSignature: Signature;
  readonly #storedSeedHash: Digest;
  readonly #storedMediaContainer: Uint8Array | undefined;
  readonly #storedMediaBlocks: Uint8Array[] | undefined;
  readonly #storedObjectBytes: Uint8Array;

  /** @internal 只有 node codec 通过模块内 token 创建实例。 */
  constructor(
    kind: Exclude<WireKind, 1>,
    document: NodeDocument,
    documentBytes: Uint8Array,
    signature: Signature,
    seedHash: Digest,
    mediaContainer: Uint8Array | undefined,
    mediaBlocks: Uint8Array[] | undefined,
    objectBytes: Uint8Array,
    token: typeof DECODED_NODE_TOKEN
  ) {
    if (token !== DECODED_NODE_TOKEN) throw new TypeError("DecodedNode must be created by node codec");
    this.#storedKind = kind;
    this.#storedDocument = cloneDocument(document);
    this.#storedDocumentBytes = copyBytes(documentBytes);
    this.#storedSignature = copyBytes(signature);
    this.#storedSeedHash = copyBytes(seedHash);
    this.#storedMediaContainer = mediaContainer === undefined ? undefined : copyBytes(mediaContainer);
    this.#storedMediaBlocks = cloneMediaBlocks(mediaBlocks);
    this.#storedObjectBytes = copyBytes(objectBytes);
    Object.freeze(this);
  }

  get kind(): Exclude<WireKind, 1> { return this.#storedKind; }
  get document(): NodeDocument { return cloneDocument(this.#storedDocument); }
  get documentBytes(): Uint8Array { return copyBytes(this.#storedDocumentBytes); }
  get signature(): Signature { return copyBytes(this.#storedSignature); }
  get seedHash(): Digest { return copyBytes(this.#storedSeedHash); }
  get mediaContainer(): Uint8Array | undefined {
    return this.#storedMediaContainer === undefined ? undefined : copyBytes(this.#storedMediaContainer);
  }
  get mediaBlocks(): Uint8Array[] | undefined { return cloneMediaBlocks(this.#storedMediaBlocks); }
  /** 保留为 mediaContainer 的兼容名称。 */
  get payload(): Uint8Array | undefined { return this.mediaContainer; }
  get objectBytes(): Uint8Array { return copyBytes(this.#storedObjectBytes); }
}

/** 构造成功且已对 signer 返回的签名做本地复验的 Node。 */
export type BuiltNode = DecodedNode;

Object.freeze(DecodedNode.prototype);

/** @internal 供 node codec 使用；不从 SDK 根入口导出。 */
export function createDecodedNode(
  kind: Exclude<WireKind, 1>,
  document: NodeDocument,
  documentBytes: Uint8Array,
  signature: Signature,
  seedHash: Digest,
  mediaContainer: Uint8Array | undefined,
  mediaBlocks: Uint8Array[] | undefined,
  objectBytes: Uint8Array
): DecodedNode {
  return new DecodedNode(kind, document, documentBytes, signature, seedHash, mediaContainer, mediaBlocks, objectBytes, DECODED_NODE_TOKEN);
}

const VERIFIED_NODE_TOKEN: unique symbol = Symbol("streamseed.verified-node");
const verifiedNodeInstances = new WeakSet<VerifiedNode>();

/** 已绑定期望 Seed Hash、序号、ProgramInfo 公钥并通过签名验证的 Node。 */
export class VerifiedNode {
  readonly #storedKind: Exclude<WireKind, 1>;
  readonly #storedDocument: NodeDocument;
  readonly #storedDocumentBytes: Uint8Array;
  readonly #storedSignature: Signature;
  readonly #storedSeedHash: Digest;
  readonly #storedMediaContainer: Uint8Array | undefined;
  readonly #storedMediaBlocks: Uint8Array[] | undefined;
  readonly #storedObjectBytes: Uint8Array;

  /** @internal 只有 verifyNodeObject 通过模块内 token 创建实例。 */
  constructor(
    kind: Exclude<WireKind, 1>,
    document: NodeDocument,
    documentBytes: Uint8Array,
    signature: Signature,
    seedHash: Digest,
    mediaContainer: Uint8Array | undefined,
    mediaBlocks: Uint8Array[] | undefined,
    objectBytes: Uint8Array,
    token: typeof VERIFIED_NODE_TOKEN
  ) {
    if (token !== VERIFIED_NODE_TOKEN) throw new TypeError("VerifiedNode must be created by verifyNodeObject");
    this.#storedKind = kind;
    this.#storedDocument = cloneDocument(document);
    this.#storedDocumentBytes = copyBytes(documentBytes);
    this.#storedSignature = copyBytes(signature);
    this.#storedSeedHash = copyBytes(seedHash);
    this.#storedMediaContainer = mediaContainer === undefined ? undefined : copyBytes(mediaContainer);
    this.#storedMediaBlocks = cloneMediaBlocks(mediaBlocks);
    this.#storedObjectBytes = copyBytes(objectBytes);
    verifiedNodeInstances.add(this);
    Object.freeze(this);
  }

  get kind(): Exclude<WireKind, 1> { return this.#storedKind; }
  get document(): NodeDocument { return cloneDocument(this.#storedDocument); }
  get documentBytes(): Uint8Array { return copyBytes(this.#storedDocumentBytes); }
  get signature(): Signature { return copyBytes(this.#storedSignature); }
  get seedHash(): Digest { return copyBytes(this.#storedSeedHash); }
  get mediaContainer(): Uint8Array | undefined {
    return this.#storedMediaContainer === undefined ? undefined : copyBytes(this.#storedMediaContainer);
  }
  get mediaBlocks(): Uint8Array[] | undefined { return cloneMediaBlocks(this.#storedMediaBlocks); }
  /** 保留为 mediaContainer 的兼容名称。 */
  get payload(): Uint8Array | undefined { return this.mediaContainer; }
  get objectBytes(): Uint8Array { return copyBytes(this.#storedObjectBytes); }
}

Object.freeze(VerifiedNode.prototype);

/** @internal 供 node codec 使用；不从 SDK 根入口导出。 */
export function createVerifiedNode(
  kind: Exclude<WireKind, 1>,
  document: NodeDocument,
  documentBytes: Uint8Array,
  signature: Signature,
  seedHash: Digest,
  mediaContainer: Uint8Array | undefined,
  mediaBlocks: Uint8Array[] | undefined,
  objectBytes: Uint8Array
): VerifiedNode {
  return new VerifiedNode(kind, document, documentBytes, signature, seedHash, mediaContainer, mediaBlocks, objectBytes, VERIFIED_NODE_TOKEN);
}

/** 判断值是否为 SDK verifyNodeObject 生成的实例。 */
export function isVerifiedNode(value: unknown): value is VerifiedNode {
  return typeof value === "object" && value !== null && verifiedNodeInstances.has(value as VerifiedNode);
}

function cloneDocument(document: NodeDocument): NodeDocument {
  return {
    streamId: copyBytes(document.streamId),
    nodeId: document.nodeId,
    publisherPublicKey: copyBytes(document.publisherPublicKey),
    payloadSize: document.payloadSize,
    payloadHash: copyBytes(document.payloadHash),
    refs: document.refs.map((ref) => ({ nodeId: ref.nodeId, seedHash: copyBytes(ref.seedHash) }))
  };
}

/** NodeSigner 是可由本地私钥、Worker、Vault 或 HSM 实现的异步窄接口。 */
export interface NodeSigner {
  /** 返回 signer 公钥的独立副本。 */
  publicKey(): PublicKey;
  /** 根据结构化字段签署唯一的 V1 域分离消息。 */
  signNode(fields: NodeSigningFields, signal?: AbortSignal): Promise<Signature>;
}
