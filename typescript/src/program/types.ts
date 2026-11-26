import { copyBytes, type ChannelPublicKey, type PublicKey, type ReleaseSalt, type StreamID } from "../protocol/ids.js";

/** 参与 stream ID 计算的不可变节目发行信息。 */
export interface ProgramInfo {
  /** NFC 规范化后的节目名称。 */
  name: string;
  /** 发布者声明的 Unix Epoch 毫秒，完整 uint64。 */
  publishedAtMs: bigint;
  /** 签署 Node 的严格 Ed25519 公钥。 */
  nodePublisherKey: PublicKey;
  /** NFC 规范化后的节目简介，可以为空。 */
  description: string;
  /** image/jpeg、image/png 或 image/webp。 */
  coverMediaType: string;
  /** 内嵌封面原始字节，最多 1 MiB。 */
  coverBytes: Uint8Array;
  /** 本次发行的非全零随机盐。 */
  releaseSalt: ReleaseSalt;
  /** 签署 Channel 公共消息的压缩 secp256k1 公钥。 */
  channelPublisherKey: ChannelPublicKey;
}

const PROGRAM_OBJECT_TOKEN: unique symbol = Symbol("streamseed.program-object");
const DECODED_PROGRAM_TOKEN: unique symbol = Symbol("streamseed.decoded-program");
const VERIFIED_PROGRAM_TOKEN: unique symbol = Symbol("streamseed.verified-program");
const verifiedProgramInstances = new WeakSet<VerifiedProgram>();

/** 构造成功的完整 ProgramInfo CBOR 和 MasterSeed stream ID。byte getter 返回副本。 */
export class ProgramObject {
  readonly #storedInfo: ProgramInfo;
  readonly #storedStreamId: StreamID;
  readonly #storedBytes: Uint8Array;

  /** @internal 只有 buildProgramObject 通过模块内 token 创建实例。 */
  constructor(info: ProgramInfo, streamId: StreamID, bytes: Uint8Array, token: typeof PROGRAM_OBJECT_TOKEN) {
    if (token !== PROGRAM_OBJECT_TOKEN) throw new TypeError("ProgramObject must be created by buildProgramObject");
    this.#storedInfo = cloneProgramInfo(info);
    this.#storedStreamId = copyBytes(streamId);
    this.#storedBytes = copyBytes(bytes);
    Object.freeze(this);
  }

  get info(): ProgramInfo { return cloneProgramInfo(this.#storedInfo); }
  get streamId(): StreamID { return copyBytes(this.#storedStreamId); }
  get bytes(): Uint8Array { return copyBytes(this.#storedBytes); }
}

/** 严格解析但尚未通过目标 Seed Hash 验证的 ProgramInfo；byte getter 返回副本。 */
export class DecodedProgram {
  readonly #storedInfo: ProgramInfo;
  readonly #storedObjectBytes: Uint8Array;

  /** @internal 只有 decodeProgramObject 通过模块内 token 创建实例。 */
  constructor(info: ProgramInfo, objectBytes: Uint8Array, token: typeof DECODED_PROGRAM_TOKEN) {
    if (token !== DECODED_PROGRAM_TOKEN) throw new TypeError("DecodedProgram must be created by decodeProgramObject");
    this.#storedInfo = cloneProgramInfo(info);
    this.#storedObjectBytes = copyBytes(objectBytes);
    Object.freeze(this);
  }

  get info(): ProgramInfo { return cloneProgramInfo(this.#storedInfo); }
  get objectBytes(): Uint8Array { return copyBytes(this.#storedObjectBytes); }
}

/** 已与 expected stream ID 做 MasterSeed Seed Hash 校验的 ProgramInfo。 */
export class VerifiedProgram {
  readonly #storedInfo: ProgramInfo;
  readonly #storedStreamId: StreamID;
  readonly #storedObjectBytes: Uint8Array;

  /** @internal 只有 verifyProgramObject 通过模块内 token 创建实例。 */
  constructor(info: ProgramInfo, streamId: StreamID, objectBytes: Uint8Array, token: typeof VERIFIED_PROGRAM_TOKEN) {
    if (token !== VERIFIED_PROGRAM_TOKEN) throw new TypeError("VerifiedProgram must be created by verifyProgramObject");
    this.#storedInfo = cloneProgramInfo(info);
    this.#storedStreamId = copyBytes(streamId);
    this.#storedObjectBytes = copyBytes(objectBytes);
    verifiedProgramInstances.add(this);
    Object.freeze(this);
  }

  get info(): ProgramInfo { return cloneProgramInfo(this.#storedInfo); }
  get streamId(): StreamID { return copyBytes(this.#storedStreamId); }
  get objectBytes(): Uint8Array { return copyBytes(this.#storedObjectBytes); }
}

Object.freeze(ProgramObject.prototype);
Object.freeze(DecodedProgram.prototype);
Object.freeze(VerifiedProgram.prototype);

/** @internal 供 program codec 使用；不从 SDK 根入口导出。 */
export function createProgramObject(info: ProgramInfo, streamId: StreamID, bytes: Uint8Array): ProgramObject {
  return new ProgramObject(info, streamId, bytes, PROGRAM_OBJECT_TOKEN);
}

/** @internal 供 program codec 使用；不从 SDK 根入口导出。 */
export function createDecodedProgram(info: ProgramInfo, objectBytes: Uint8Array): DecodedProgram {
  return new DecodedProgram(info, objectBytes, DECODED_PROGRAM_TOKEN);
}

/** @internal 供 program codec 使用；不从 SDK 根入口导出。 */
export function createVerifiedProgram(info: ProgramInfo, streamId: StreamID, objectBytes: Uint8Array): VerifiedProgram {
  return new VerifiedProgram(info, streamId, objectBytes, VERIFIED_PROGRAM_TOKEN);
}

/** 判断值是否为 SDK 验证流程生成的 VerifiedProgram 实例。 */
export function isVerifiedProgram(value: unknown): value is VerifiedProgram {
  return typeof value === "object" && value !== null && verifiedProgramInstances.has(value as VerifiedProgram);
}

/** @internal 供 node codec 使用；不从 SDK 根入口导出。 */
export function cloneProgramInfo(info: ProgramInfo): ProgramInfo {
  return {
    name: info.name,
    publishedAtMs: info.publishedAtMs,
    nodePublisherKey: copyBytes(info.nodePublisherKey),
    description: info.description,
    coverMediaType: info.coverMediaType,
    coverBytes: copyBytes(info.coverBytes),
    releaseSalt: copyBytes(info.releaseSalt),
    channelPublisherKey: copyBytes(info.channelPublisherKey)
  };
}
