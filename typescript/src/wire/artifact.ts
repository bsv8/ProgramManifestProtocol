import { copyBytes, type ChannelPublicKey, type Digest, type PublicKey, type ReleaseSalt, type StreamID } from "../protocol/ids.js";
import type { WireKind } from "../protocol/constants.js";
import { createDecodedNode, type DecodedNode, type NodeDocument } from "../node/types.js";
import { createDecodedProgram, type DecodedProgram, type ProgramInfo } from "../program/types.js";

type ArtifactValue = DecodedProgram | DecodedNode;

const ARTIFACT_TOKEN: unique symbol = Symbol("streamseed.artifact");
const artifactInstances = new WeakSet<Artifact>();

/**
 * 顶层路由后的规范对象。
 *
 * Artifact 只表示严格结构解析成功，不表示 hash 或签名可信；所有字节 getter
 * 都返回副本，避免调用方修改 Artifact 内部状态。
 */
export class Artifact {
  readonly #storedVersion: number;
  readonly #storedKind: WireKind;
  readonly #storedRaw: Uint8Array;
  readonly #storedValue: ArtifactValue;

  /** @internal 只有 parseArtifact 通过模块内 token 创建实例。 */
  constructor(version: number, kind: WireKind, raw: Uint8Array, value: ArtifactValue, token: typeof ARTIFACT_TOKEN) {
    if (token !== ARTIFACT_TOKEN) throw new TypeError("Artifact must be created by parseArtifact");
    this.#storedVersion = version;
    this.#storedKind = kind;
    this.#storedRaw = copyBytes(raw);
    this.#storedValue = cloneArtifactValue(value);
    artifactInstances.add(this);
    Object.freeze(this);
  }

  get version(): number { return this.#storedVersion; }

  get kind(): WireKind { return this.#storedKind; }

  get raw(): Uint8Array { return copyBytes(this.#storedRaw); }

  get value(): ArtifactValue { return cloneArtifactValue(this.#storedValue); }
}

Object.freeze(Artifact.prototype);

/** @internal 供 wire codec 使用；不从 SDK 根入口导出。 */
export function createArtifact(version: number, kind: WireKind, raw: Uint8Array, value: ArtifactValue): Artifact {
  return new Artifact(version, kind, raw, value, ARTIFACT_TOKEN);
}

/** 判断值是否为 SDK parseArtifact 生成的实例。 */
export function isArtifact(value: unknown): value is Artifact {
  return typeof value === "object" && value !== null && artifactInstances.has(value as Artifact);
}

/** 返回 Artifact exact bytes 的独立副本。 */
export function artifactBytes(artifact: Artifact): Uint8Array {
  return copyBytes(artifact.raw);
}

function cloneArtifactValue(value: ArtifactValue): ArtifactValue {
  if ("info" in value) {
    return createDecodedProgram(cloneProgramInfo(value.info), value.objectBytes);
  }
  return createDecodedNode(
    value.kind,
    cloneDocument(value.document),
    value.documentBytes,
    value.signature,
    value.seedHash,
    value.mediaContainer,
    value.mediaBlocks,
    value.objectBytes
  );
}

function cloneProgramInfo(info: ProgramInfo): ProgramInfo {
  return {
    name: info.name,
    publishedAtMs: info.publishedAtMs,
    nodePublisherKey: copyBytes(info.nodePublisherKey) as PublicKey,
    description: info.description,
    coverMediaType: info.coverMediaType,
    coverBytes: copyBytes(info.coverBytes),
    releaseSalt: copyBytes(info.releaseSalt) as ReleaseSalt,
    channelPublisherKey: copyBytes(info.channelPublisherKey) as ChannelPublicKey
  };
}

function cloneDocument(document: NodeDocument): NodeDocument {
  return {
    streamId: copyBytes(document.streamId) as StreamID,
    nodeId: document.nodeId,
    publisherPublicKey: copyBytes(document.publisherPublicKey) as PublicKey,
    payloadSize: document.payloadSize,
    payloadHash: copyBytes(document.payloadHash) as Digest,
    refs: document.refs.map((ref) => ({ nodeId: ref.nodeId, seedHash: copyBytes(ref.seedHash) as Digest }))
  };
}
