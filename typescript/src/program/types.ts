import { copyBytes, type Digest, type PublicKey, type ReleaseSalt, type StreamID } from "../protocol/ids.js";

/** 参与 stream ID 计算的不可变节目发行信息。 */
export interface ProgramInfo {
  /** NFC 规范化后的节目名称。 */
  name: string;
  /** 发布者声明的 Unix Epoch 毫秒，完整 uint64。 */
  publishedAtMs: bigint;
  /** 签署 Node 的严格 Ed25519 公钥。 */
  publisherPublicKey: PublicKey;
  /** NFC 规范化后的节目简介，可以为空。 */
  description: string;
  /** 封面 MasterSeed 的 32 字节 raw seed hash。 */
  coverSeedHash: Digest;
  /** 本次发行的非全零随机盐。 */
  releaseSalt: ReleaseSalt;
}

const PROGRAM_OBJECT_TOKEN: unique symbol = Symbol("streamseed.program-object");
const DECODED_PROGRAM_TOKEN: unique symbol = Symbol("streamseed.decoded-program");
const VERIFIED_PROGRAM_TOKEN: unique symbol = Symbol("streamseed.verified-program");
const verifiedProgramInstances = new WeakSet<VerifiedProgram>();

/** 构造成功的完整 ProgramInfo CBOR 和 stream ID。byte getter 返回副本。 */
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

/** 严格解析但尚未通过目标 hash 验证的 ProgramInfo；byte getter 返回副本。 */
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

/**
 * 已与 expected stream ID 做 exact SHA-256 校验的 ProgramInfo。
 *
 * 构造器需要模块私有 token，且实例还要通过 WeakSet 认证；普通对象字面量、
 * 复制字段或自行实现同名接口都不能作为 VerifyNode 的信任输入。
 */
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

  /** 返回节目发行信息副本；其中的字节字段也会复制。 */
  get info(): ProgramInfo { return cloneProgramInfo(this.#storedInfo); }

  /** 返回已绑定的 stream ID 副本。 */
  get streamId(): StreamID { return copyBytes(this.#storedStreamId); }

  /** 返回通过验证的完整 ProgramInfo CBOR 副本。 */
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

function cloneProgramInfo(info: ProgramInfo): ProgramInfo {
  return {
    name: info.name,
    publishedAtMs: info.publishedAtMs,
    publisherPublicKey: copyBytes(info.publisherPublicKey),
    description: info.description,
    coverSeedHash: copyBytes(info.coverSeedHash),
    releaseSalt: copyBytes(info.releaseSalt)
  };
}
