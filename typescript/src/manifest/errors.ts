export const PROGRAM_MANIFEST_ERROR_CODES = {
  INVALID_CBOR: "INVALID_CBOR",
  INVALID_SCHEMA: "INVALID_SCHEMA",
  UNSUPPORTED_VERSION: "UNSUPPORTED_VERSION",
  INVALID_LANGUAGE: "INVALID_LANGUAGE",
  NON_CANONICAL: "NON_CANONICAL"
} as const;

export type ProgramManifestErrorCode = (typeof PROGRAM_MANIFEST_ERROR_CODES)[keyof typeof PROGRAM_MANIFEST_ERROR_CODES];

/** 节目单 SDK 的稳定错误；path 是 RFC 6901 JSON Pointer。 */
export class ProgramManifestError extends Error {
  readonly code: ProgramManifestErrorCode;
  readonly path: string;

  constructor(code: ProgramManifestErrorCode, path: string, message?: string, options?: { cause?: unknown }) {
    super(message ?? code, options);
    this.name = "ProgramManifestError";
    this.code = code;
    this.path = path;
  }
}

export const ManifestError = ProgramManifestError;
export type ManifestErrorCode = ProgramManifestErrorCode;

export function isProgramManifestError(value: unknown): value is ProgramManifestError {
  return value instanceof ProgramManifestError;
}
