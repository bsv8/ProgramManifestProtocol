import { MAX_PROGRAM_OBJECT_SIZE } from "../protocol/constants.js";
import { ERROR_CODES, StreamSeedError, streamSeedError } from "../protocol/errors.js";
import { copyBytes, newDigest, newStreamID, type Digest } from "../protocol/ids.js";
import { verifyProgramObject } from "./codec.js";
import type { VerifiedProgram } from "./types.js";
import { awaitWithAbort } from "../internal/abort.js";

/** 调用方提供的按 32 字节摘要获取 exact object bytes 的抽象。 */
export type GetByHash = (hash: Digest, signal?: AbortSignal) => Promise<Uint8Array>;

/** 可被 SDK 限制读取量的异步字节流。 */
export type ByteStream = AsyncIterable<Uint8Array> | ReadableStream<Uint8Array>;

/** 流式内容寻址获取函数；SDK 会在读取阶段执行 maxBytes 限制。 */
export type GetByHashReader = (hash: Digest, signal?: AbortSignal) => Promise<ByteStream>;

/** 获取并验证 ProgramInfo；普通 []byte getter 使用协议默认上限。 */
export async function resolveProgram(
  streamId: Uint8Array,
  getter: GetByHash,
  signal?: AbortSignal
): Promise<VerifiedProgram> {
  return resolveProgramWithMaxBytes(streamId, getter, MAX_PROGRAM_OBJECT_SIZE, signal);
}

/**
 * 为 []byte getter 增加调用方大小上限。
 *
 * 该上限保护 SDK 的 hash/解析阶段；若要限制供应商读取阶段的内存，请使用
 * resolveProgramReader。供应商在 GetByHash 回调内部如何分配内存不受此函数控制。
 */
export async function resolveProgramWithMaxBytes(
  streamId: Uint8Array,
  getter: GetByHash,
  maxBytes: number,
  signal?: AbortSignal
): Promise<VerifiedProgram> {
  validateMaxBytes(maxBytes);
  checkAbort(signal);
  const expected = newStreamID(streamId);
  if (typeof getter !== "function") throw streamSeedError(ERROR_CODES.READ_FAILURE, "getter must be a function");
  let object: Uint8Array;
  try {
    object = await awaitWithAbort(getter(newDigest(expected), signal), signal);
  } catch (error) {
    throw mapReadError(error, signal);
  }
  checkAbort(signal);
  if (!(object instanceof Uint8Array)) throw streamSeedError(ERROR_CODES.READ_FAILURE, "GetByHash did not return Uint8Array");
  if (object.length > maxBytes) throw streamSeedError(ERROR_CODES.FIELD_TOO_LARGE, `program object exceeds ${maxBytes} bytes`);
  return verifyProgramObject(expected, object, signal);
}

/**
 * 流式获取并验证 ProgramInfo。
 *
 * 内部最多保留 maxBytes+1 字节；读到超限时立即取消 ReadableStream，或停止消费
 * AsyncIterable，避免超大对象被完整读入内存。
 */
export async function resolveProgramReader(
  streamId: Uint8Array,
  getter: GetByHashReader,
  maxBytes: number = MAX_PROGRAM_OBJECT_SIZE,
  signal?: AbortSignal
): Promise<VerifiedProgram> {
  validateMaxBytes(maxBytes);
  checkAbort(signal);
  const expected = newStreamID(streamId);
  if (typeof getter !== "function") throw streamSeedError(ERROR_CODES.READ_FAILURE, "reader getter must be a function");
  let stream: ByteStream;
  try {
    stream = await awaitWithAbort(getter(newDigest(expected), signal), signal);
  } catch (error) {
    throw mapReadError(error, signal);
  }
  checkAbort(signal);
  let object: Uint8Array;
  try {
    object = await readLimitedBytes(stream, maxBytes, signal);
  } catch (error) {
    throw mapReadError(error, signal);
  }
  checkAbort(signal);
  return verifyProgramObject(expected, object, signal);
}

function validateMaxBytes(maxBytes: number): void {
  if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0 || maxBytes > MAX_PROGRAM_OBJECT_SIZE) {
    throw streamSeedError(ERROR_CODES.INVALID_LENGTH, `maxBytes must be between 1 and ${MAX_PROGRAM_OBJECT_SIZE}`);
  }
}

async function readLimitedBytes(stream: ByteStream, maxBytes: number, signal?: AbortSignal): Promise<Uint8Array> {
  if (isReadableStream(stream)) {
    const reader = stream.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    const abortCleanup = (): void => cancelReader(reader, "ProgramInfo resolution was aborted");
    signal?.addEventListener("abort", abortCleanup, { once: true });
    try {
      while (true) {
        checkAbort(signal);
        const result = await awaitWithAbort(reader.read(), signal);
        if (result.done) break;
        const chunk = result.value;
        if (!(chunk instanceof Uint8Array)) throw streamSeedError(ERROR_CODES.READ_FAILURE, "ReadableStream returned non-byte data");
        total += chunk.length;
        if (total > maxBytes) {
          cancelReader(reader, "ProgramInfo exceeds maxBytes");
          throw streamSeedError(ERROR_CODES.FIELD_TOO_LARGE, `program object exceeds ${maxBytes} bytes`);
        }
        chunks.push(copyBytes(chunk));
      }
    } finally {
      signal?.removeEventListener("abort", abortCleanup);
      try {
        reader.releaseLock();
      } catch {
        // abort 时底层 read 可能仍在等待；cancel 已被触发，不能让清理覆盖 CANCELLED。
      }
    }
    return joinChunks(chunks, total);
  }

  if (isAsyncIterable(stream)) {
    const chunks: Uint8Array[] = [];
    let total = 0;
    const iterator = stream[Symbol.asyncIterator]();
    let completed = false;
    let returned = false;
    const returnIterator = (): void => {
      if (returned || completed) return;
      returned = true;
      try {
        const result = iterator.return?.();
        if (result !== undefined) void Promise.resolve(result).catch(() => undefined);
      } catch {
        // 清理阶段不能覆盖原始读取/取消错误。
      }
    };
    const abortCleanup = (): void => returnIterator();
    signal?.addEventListener("abort", abortCleanup, { once: true });
    try {
      while (true) {
        checkAbort(signal);
        const result = await awaitWithAbort(iterator.next(), signal);
        if (result.done) {
          completed = true;
          break;
        }
        const chunk = result.value;
        if (!(chunk instanceof Uint8Array)) throw streamSeedError(ERROR_CODES.READ_FAILURE, "AsyncIterable returned non-byte data");
        total += chunk.length;
        if (total > maxBytes) throw streamSeedError(ERROR_CODES.FIELD_TOO_LARGE, `program object exceeds ${maxBytes} bytes`);
        chunks.push(copyBytes(chunk));
      }
    } finally {
      signal?.removeEventListener("abort", abortCleanup);
      returnIterator();
    }
    return joinChunks(chunks, total);
  }

  throw streamSeedError(ERROR_CODES.READ_FAILURE, "reader getter did not return a byte stream");
}

function cancelReader(reader: ReadableStreamDefaultReader<Uint8Array>, reason: string): void {
  try {
    void Promise.resolve(reader.cancel(reason)).catch(() => undefined);
  } catch {
    // 资源清理不得覆盖 awaitWithAbort 返回的 CANCELLED。
  }
}

function joinChunks(chunks: Uint8Array[], total: number): Uint8Array {
  const output = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    output.set(chunk, offset);
    offset += chunk.length;
  }
  return output;
}

function isReadableStream(value: ByteStream): value is ReadableStream<Uint8Array> {
  return typeof value === "object" && value !== null && typeof (value as ReadableStream<Uint8Array>).getReader === "function";
}

function isAsyncIterable(value: ByteStream): value is AsyncIterable<Uint8Array> {
  return typeof value === "object" && value !== null && Symbol.asyncIterator in value;
}

function checkAbort(signal?: AbortSignal): void {
  if (signal?.aborted) throw streamSeedError(ERROR_CODES.CANCELLED, "program resolution was aborted");
}

function mapReadError(error: unknown, signal?: AbortSignal): StreamSeedError {
  if (signal?.aborted || isAbortError(error)) return streamSeedError(ERROR_CODES.CANCELLED, "program resolution was aborted", error);
  if (error instanceof StreamSeedError) return error;
  return streamSeedError(ERROR_CODES.READ_FAILURE, "program resolution failed", error);
}

function isAbortError(error: unknown): boolean {
  return typeof DOMException !== "undefined" && error instanceof DOMException && error.name === "AbortError";
}
