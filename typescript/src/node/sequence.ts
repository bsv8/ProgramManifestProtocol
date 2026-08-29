import { ERROR_CODES, streamSeedError } from "../protocol/errors.js";
import { assertNodeID, copyBytes, newStreamID, nextNodeID } from "../protocol/ids.js";
import { MAX_UINT64 } from "../protocol/constants.js";
import { awaitWithAbort } from "../internal/abort.js";
import { buildDataNode, buildEndNode } from "./codec.js";
import type { BuiltNode, NodeFields, NodeSigner } from "./types.js";

/** 串行安全的状态式连续 Node 构造器。 */
export class NodeBuilder {
  private readonly streamId: Uint8Array;
  private readonly signer: NodeSigner;
  private next: bigint;
  private sealed = false;
  private exhausted = false;
  private queue: Promise<void> = Promise.resolve();

  constructor(streamId: Uint8Array, signer: NodeSigner, startNodeId: bigint = 0n) {
    if (streamId.length !== 32) throw streamSeedError(ERROR_CODES.INVALID_LENGTH, "stream ID must be 32 bytes");
    if (!signer) throw streamSeedError(ERROR_CODES.SIGNER_FAILURE, "NodeSigner is required");
    assertNodeID(startNodeId);
    this.streamId = newStreamID(streamId);
    this.signer = signer;
    this.next = startNodeId;
  }

  /** 返回下一次构造将使用的 node ID。 */
  currentNodeId(): bigint { return this.next; }

  /** END 成功后为 true。 */
  isSealed(): boolean { return this.sealed; }

  /** 构造当前 ID 的 DATA；失败不会跳号。调用会按提交顺序串行化。 */
  async buildNextData(payload: Uint8Array, signal?: AbortSignal): Promise<BuiltNode> {
    return this.serial(async () => {
      this.checkOpen();
      const node = await buildDataNode(this.fields(), payload, this.signer, signal);
      this.commit();
      return node;
    }, signal);
  }

  /** 构造当前 ID 的 END；成功后 sealed。 */
  async buildEnd(signal?: AbortSignal): Promise<BuiltNode> {
    return this.serial(async () => {
      this.checkOpen();
      const node = await buildEndNode(this.fields(), this.signer, signal);
      this.sealed = true;
      this.commit();
      return node;
    }, signal);
  }

  private fields(): NodeFields {
    return { streamId: newStreamID(this.streamId), nodeId: this.next, publisherPublicKey: this.signer.publicKey() };
  }

  private checkOpen(): void {
    if (this.sealed) throw streamSeedError(ERROR_CODES.INVALID_NODE_SEQUENCE, "NodeBuilder is sealed");
    if (this.exhausted) throw streamSeedError(ERROR_CODES.NODE_ID_OVERFLOW, "node ID cannot advance");
  }

  private commit(): void {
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
