import { ERROR_CODES, streamSeedError } from "../protocol/errors.js";

/**
 * 等待可取消的异步操作。
 *
 * AbortSignal 不能强制终止外部 Promise 的执行，但可以让 SDK 的等待方立即结束；
 * 调用方若拥有底层资源，还应在 abort 监听器中主动关闭该资源。
 */
export function awaitWithAbort<T>(promise: PromiseLike<T>, signal?: AbortSignal): Promise<T> {
  const pending = Promise.resolve(promise);
  if (signal === undefined) return pending;
  if (signal.aborted) {
    pending.catch(() => undefined);
    return Promise.reject(cancelled(signal));
  }

  return new Promise<T>((resolve, reject) => {
    let settled = false;
    const cleanup = (): void => {
      signal.removeEventListener("abort", onAbort);
    };
    const onAbort = (): void => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(cancelled(signal));
    };

    signal.addEventListener("abort", onAbort, { once: true });
    if (signal.aborted) {
      onAbort();
      pending.catch(() => undefined);
      return;
    }

    pending.then(
      (value) => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(value);
      },
      (error: unknown) => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(error);
      }
    );
  });
}

function cancelled(signal: AbortSignal): ReturnType<typeof streamSeedError> {
  return streamSeedError(ERROR_CODES.CANCELLED, "operation was aborted", signal.reason);
}
