import { DEFAULT_REFERENCE_COUNT, MAX_MEDIA_BLOCKS, MAX_REFERENCES } from "../protocol/constants.js";
import { ERROR_CODES, streamSeedError } from "../protocol/errors.js";
import { assertNodeID, copyBytes, newStreamID, nextNodeID, type NodeID } from "../protocol/ids.js";
import { MAX_UINT64 } from "../protocol/constants.js";
import { awaitWithAbort } from "../internal/abort.js";
import { isValidPublicKey } from "../internal/ed25519.js";
import { validateReferences } from "./document.js";
import { buildDataNode, buildEndNode } from "./codec.js";
import type { BuiltNode, NodeFields, NodeRef, NodeSigner } from "./types.js";

/** 恢复连续节点构造所需的已提交状态。 */
export interface NodeBuilderState {
  /** 下一次构造将使用的序号。 */
  nextNodeId: NodeID;
  /** 最新在前、最多 64 条已提交节点引用。 */
  recentRefs: NodeRef[];
  /** END 是否已经成功构造。 */
  sealed: boolean;
  /** 已经构造 MaxUint64 节点且无法继续递增。 */
  exhausted: boolean;
  /** 后续节点默认写入的引用数量。 */
  referenceCount: number;
}

/** 串行安全的状态式连续 Node 构造器。 */
export class NodeBuilder {
  private readonly streamId: Uint8Array;
  private readonly signer: NodeSigner;
  private next: bigint;
  private recentRefs: NodeRef[];
  private readonly refLimit: number;
  private sealed: boolean;
  private exhausted = false;
  private queue: Promise<void> = Promise.resolve();

  constructor(
    streamId: Uint8Array,
    signer: NodeSigner,
    state: NodeBuilderState = { nextNodeId: 0n, recentRefs: [], sealed: false, exhausted: false, referenceCount: DEFAULT_REFERENCE_COUNT },
    referenceCount = state.referenceCount || DEFAULT_REFERENCE_COUNT
  ) {
    if (streamId.length !== 32) throw streamSeedError(ERROR_CODES.INVALID_LENGTH, "stream ID must be 32 bytes");
    if (!signer || typeof signer.publicKey !== "function" || typeof signer.signNode !== "function") throw streamSeedError(ERROR_CODES.SIGNER_FAILURE, "NodeSigner is required");
    if (!isValidPublicKey(signer.publicKey())) throw streamSeedError(ERROR_CODES.INVALID_PUBLIC_KEY, "NodeSigner public key is invalid");
    if (!Number.isSafeInteger(referenceCount) || referenceCount < 1 || referenceCount > MAX_REFERENCES) {
      throw streamSeedError(ERROR_CODES.INVALID_LENGTH, `reference count must be between 1 and ${MAX_REFERENCES}`);
    }
    assertNodeID(state.nextNodeId);
    if (state.exhausted) {
      if (state.nextNodeId !== MAX_UINT64) throw streamSeedError(ERROR_CODES.INVALID_NODE_SEQUENCE, "exhausted state must retain MaxUint64 node ID");
      validateReferenceHistory(state.nextNodeId, state.recentRefs);
    } else {
      validateReferences(state.nextNodeId, state.recentRefs);
    }
    if (state.nextNodeId > 0n && state.recentRefs.length === 0) {
      throw streamSeedError(ERROR_CODES.INVALID_REFERENCE, `restored node ${state.nextNodeId} requires its immediate predecessor`);
    }
    this.streamId = newStreamID(streamId);
    this.signer = signer;
    this.next = state.nextNodeId;
    this.recentRefs = cloneRefs(state.recentRefs);
    this.refLimit = referenceCount;
    this.sealed = state.sealed;
    this.exhausted = state.exhausted;
  }

  /** 从已提交状态恢复 builder。 */
  static restore(streamId: Uint8Array, signer: NodeSigner, state: NodeBuilderState, referenceCount = state.referenceCount || DEFAULT_REFERENCE_COUNT): NodeBuilder {
    return new NodeBuilder(streamId, signer, state, referenceCount);
  }

  /** 返回下一次构造将使用的 node ID。 */
  currentNodeId(): bigint { return this.next; }

  /** 返回可用于持久化与恢复的构造状态深拷贝。 */
  state(): NodeBuilderState {
    return { nextNodeId: this.next, recentRefs: cloneRefs(this.recentRefs), sealed: this.sealed, exhausted: this.exhausted, referenceCount: this.refLimit };
  }

  /** END 成功后为 true。 */
  isSealed(): boolean { return this.sealed; }

  /** 构造当前 ID 的 DATA；失败不会跳号。调用会按提交顺序串行化。 */
  async buildNextData(mediaBlocks: readonly Uint8Array[], signal?: AbortSignal): Promise<BuiltNode> {
    if (!Array.isArray(mediaBlocks)) throw streamSeedError(ERROR_CODES.INVALID_MEDIA_CONTAINER, "mediaBlocks must be an array");
    if (mediaBlocks.length === 0 || mediaBlocks.length > MAX_MEDIA_BLOCKS) {
      throw streamSeedError(ERROR_CODES.INVALID_MEDIA_CONTAINER, `media block count ${mediaBlocks.length} is outside 1..${MAX_MEDIA_BLOCKS}`);
    }
    const snapshot = mediaBlocks.map((block) => copyBytes(block));
    return this.serial(async () => {
      this.checkOpen();
      const node = await buildDataNode(this.fields(), snapshot, this.signer, signal);
      this.commit(node);
      return node;
    }, signal);
  }

  /** 构造当前 ID 的 END；成功后 sealed。 */
  async buildEnd(signal?: AbortSignal): Promise<BuiltNode> {
    return this.serial(async () => {
      this.checkOpen();
      const node = await buildEndNode(this.fields(), this.signer, signal);
      this.sealed = true;
      this.commit(node);
      return node;
    }, signal);
  }

  private fields(): NodeFields {
    const refs = this.recentRefs.slice(0, this.refLimit);
    return {
      streamId: newStreamID(this.streamId),
      nodeId: this.next,
      publisherPublicKey: this.signer.publicKey(),
      refs: cloneRefs(refs)
    };
  }

  private checkOpen(): void {
    if (this.sealed) throw streamSeedError(ERROR_CODES.INVALID_NODE_SEQUENCE, "NodeBuilder is sealed");
    if (this.exhausted) throw streamSeedError(ERROR_CODES.NODE_ID_OVERFLOW, "node ID cannot advance");
  }

  private commit(node: BuiltNode): void {
    this.recentRefs = [{ nodeId: node.document.nodeId, seedHash: copyBytes(node.seedHash) }, ...this.recentRefs].slice(0, MAX_REFERENCES);
    if (this.next === MAX_UINT64) {
      this.exhausted = true;
      return;
    }
    this.next = nextNodeID(this.next);
  }

  private async serial<T>(operation: () => Promise<T>, signal?: AbortSignal): Promise<T> {
    // 任务本身挂在队列链上；调用方取消只能结束自己的等待，不能提前释放内部队列。
    const run = this.queue.then(operation);
    // 无论本任务成功还是失败，后续任务都必须等到本任务真正结束后再开始。
    this.queue = run.then(
      () => undefined,
      () => undefined
    );
    return await awaitWithAbort(run, signal);
  }
}

function cloneRefs(refs: readonly NodeRef[]): NodeRef[] {
  return refs.map((ref) => ({ nodeId: ref.nodeId, seedHash: copyBytes(ref.seedHash) }));
}

function validateReferenceHistory(tailId: bigint, refs: readonly NodeRef[]): void {
  if (refs.length === 0 || refs.length > MAX_REFERENCES || refs[0]?.nodeId !== tailId) {
    throw streamSeedError(ERROR_CODES.INVALID_REFERENCE, `recent references do not start at tail node ${tailId}`);
  }
  let expected = tailId;
  for (let index = 0; index < refs.length; index += 1) {
    const ref = refs[index]!;
    if (ref.nodeId !== expected) throw streamSeedError(ERROR_CODES.INVALID_REFERENCE, `reference ${index} has node ID ${ref.nodeId}, expected ${expected}`);
    if (expected === 0n) {
      if (index !== refs.length - 1) throw streamSeedError(ERROR_CODES.INVALID_REFERENCE, "references continue past node 0");
      break;
    }
    expected -= 1n;
  }
}
