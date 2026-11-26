/** 与 Go SDK 对齐的稳定错误代码。 */
export const ERROR_CODES = {
  UNSUPPORTED_VERSION: "UNSUPPORTED_VERSION",
  UNSUPPORTED_KIND: "UNSUPPORTED_KIND",
  INVALID_LENGTH: "INVALID_LENGTH",
  FIELD_TOO_LARGE: "FIELD_TOO_LARGE",
  INVALID_CBOR: "INVALID_CBOR",
  NON_CANONICAL_CBOR: "NON_CANONICAL_CBOR",
  INVALID_UTF8: "INVALID_UTF8",
  NON_CANONICAL_TEXT: "NON_CANONICAL_TEXT",
  INVALID_HASH_ENCODING: "INVALID_HASH_ENCODING",
  INVALID_PUBLIC_KEY: "INVALID_PUBLIC_KEY",
  INVALID_SIGNATURE_ENCODING: "INVALID_SIGNATURE_ENCODING",
  INVALID_VERIFIED_PROGRAM: "INVALID_VERIFIED_PROGRAM",
  SEED_HASH_MISMATCH: "SEED_HASH_MISMATCH",
  SEED_HASH_FAILURE: "SEED_HASH_FAILURE",
  STREAM_ID_MISMATCH: "STREAM_ID_MISMATCH",
  PUBLISHER_KEY_MISMATCH: "PUBLISHER_KEY_MISMATCH",
  PAYLOAD_HASH_MISMATCH: "PAYLOAD_HASH_MISMATCH",
  SIGNATURE_MISMATCH: "SIGNATURE_MISMATCH",
  NODE_ID_MISMATCH: "NODE_ID_MISMATCH",
  INVALID_NODE_SEQUENCE: "INVALID_NODE_SEQUENCE",
  INVALID_REFERENCE: "INVALID_REFERENCE",
  INVALID_MEDIA_CONTAINER: "INVALID_MEDIA_CONTAINER",
  UNSUPPORTED_MEDIA_TYPE: "UNSUPPORTED_MEDIA_TYPE",
  NODE_ID_OVERFLOW: "NODE_ID_OVERFLOW",
  TRAILING_DATA: "TRAILING_DATA",
  RANDOM_SOURCE_FAILURE: "RANDOM_SOURCE_FAILURE",
  READ_FAILURE: "READ_FAILURE",
  WRITE_FAILURE: "WRITE_FAILURE",
  SIGNER_FAILURE: "SIGNER_FAILURE",
  CANCELLED: "CANCELLED"
} as const;

export type ErrorCode = (typeof ERROR_CODES)[keyof typeof ERROR_CODES];

/** 带稳定 code 的 SDK 错误；调用方应按 code 判断，不解析 message。 */
export class StreamSeedError extends Error {
  readonly code: ErrorCode;

  constructor(code: ErrorCode, message?: string, options?: { cause?: unknown }) {
    super(message ?? code, options);
    this.name = "StreamSeedError";
    this.code = code;
  }
}

export function streamSeedError(code: ErrorCode, message?: string, cause?: unknown): StreamSeedError {
  if (cause === undefined) return new StreamSeedError(code, message ?? code);
  return new StreamSeedError(code, message ?? code, { cause });
}

export function isStreamSeedError(value: unknown): value is StreamSeedError {
  return value instanceof StreamSeedError;
}

/** 将未知异常映射为稳定 code；已分类错误保持原样。 */
export function asStreamSeedError(value: unknown, fallback: ErrorCode, message = fallback): StreamSeedError {
  if (isStreamSeedError(value)) return value;
  return streamSeedError(fallback, message, value);
}
