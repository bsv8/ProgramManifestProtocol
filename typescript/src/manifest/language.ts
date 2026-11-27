import { PROGRAM_MANIFEST_ERROR_CODES, ProgramManifestError } from "./errors.js";

const languagePattern = /^[A-Za-z]{2,3}(?:-[A-Za-z]{4})?(?:-(?:[A-Za-z]{2}|[0-9]{3}))?$/;

/** 校验 v1 语言结构并统一大小写；无效结构返回 path 为空的 INVALID_LANGUAGE。 */
export function normalizeLanguageTag(tag: string): string {
  const normalized = normalizeLanguageTagValue(tag);
  if (normalized === undefined) {
    throw new ProgramManifestError(PROGRAM_MANIFEST_ERROR_CODES.INVALID_LANGUAGE, "", "invalid v1 language tag");
  }
  return normalized;
}

export function normalizeLanguageTagValue(tag: unknown): string | undefined {
  if (typeof tag !== "string" || !languagePattern.test(tag)) return undefined;
  const parts = tag.split("-");
  const primary = parts[0]!.toLowerCase();
  if (primary === "und" && parts.length !== 1) return undefined;
  return [primary, ...parts.slice(1).map((part) => {
    if (part.length === 4) return part[0]!.toUpperCase() + part.slice(1).toLowerCase();
    if (part.length === 2) return part.toUpperCase();
    return part;
  })].join("-");
}
