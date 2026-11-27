import { MANIFEST_SCHEMA } from "./constants.js";
import { PROGRAM_MANIFEST_ERROR_CODES, ProgramManifestError } from "./errors.js";
import {
  cborBytesValue,
  cborMapValue,
  cborModelInteger,
  cborTextValue,
  canonicalCBOR,
  parseCBORDocument,
  pointerChild,
  type CborValue
} from "./cbor.js";
import { normalizeLanguageTagValue } from "./language.js";
import type {
  Cover,
  LiveAudio,
  LiveSource,
  LiveSubtitle,
  LiveTracks,
  LiveVideo,
  ProgramManifest,
  VodAudio,
  VodPart,
  VodSubtitle,
  VodVideo
} from "./types.js";

const encoder = new TextEncoder();
const identifierPattern = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const seedHashPattern = /^[0-9a-f]{64}$/;
const sessionIDPattern = /^live_[A-Za-z0-9_-]{1,96}$/;

/** 验证模型并返回确定性 CBOR 字节。 */
export function encodeProgramManifest(manifest: ProgramManifest): Uint8Array {
  let root: CborValue;
  try {
    root = toCborValue(manifest, "");
  } catch (error) {
    if (error instanceof ProgramManifestError) throw error;
    throw schemaError("", "manifest model cannot be represented as CBOR");
  }
  validateManifestCBOR(root);
  return canonicalCBOR(root);
}

/** 严格验证原字节并返回已验证的静态或直播节目单。 */
export function decodeProgramManifest(bytes: Uint8Array): ProgramManifest {
  if (!(bytes instanceof Uint8Array)) throw schemaError("", "input must be Uint8Array");
  const { root, nonCanonical } = parseCBORDocument(bytes);
  const manifest = validateManifestCBOR(root);
  if (nonCanonical || !bytesEqual(canonicalCBOR(root), bytes)) {
    throw new ProgramManifestError(PROGRAM_MANIFEST_ERROR_CODES.NON_CANONICAL, "", "manifest bytes are not deterministic CBOR");
  }
  return manifest;
}

function toCborValue(input: unknown, path: string, ancestors = new WeakSet<object>()): CborValue {
  if (input === null) return { kind: "other" };
  if (input instanceof Uint8Array) return cborBytesValue(input);
  switch (typeof input) {
    case "string": return cborTextValue(input);
    case "boolean": return { kind: "other" };
    case "number": return cborModelInteger(input);
    case "object": break;
    default: return { kind: "other" };
  }
  if (ancestors.has(input)) throw schemaError(path, "cyclic values are not valid CBOR");
  ancestors.add(input);
  try {
    if (Array.isArray(input)) {
      const value: CborValue[] = [];
      for (let index = 0; index < input.length; index += 1) value.push(toCborValue(input[index], pointerChild(path, String(index)), ancestors));
      return { kind: "array", value, indefinite: false, declared: 0n };
    }
    if (Object.getOwnPropertySymbols(input).some((symbol) => Object.prototype.propertyIsEnumerable.call(input, symbol))) {
      throw schemaError(path, "symbol keys are not valid CBOR fields");
    }
    const value = new Map<string, CborValue>();
    for (const key of Object.keys(input)) value.set(key, toCborValue((input as Record<string, unknown>)[key], pointerChild(path, key), ancestors));
    return cborMapValue(value);
  } finally {
    ancestors.delete(input);
  }
}

function validateManifestCBOR(root: CborValue): ProgramManifest {
  const object = requireMap(root, "");
  const schema = requiredText(object, "schema", "");
  if (schema !== MANIFEST_SCHEMA) throw schemaError("/schema", `schema must be ${MANIFEST_SCHEMA}`);
  const version = requiredValue(object, "version", "");
  if (version.kind !== "uint") throw schemaError("/version", "version must be an unsigned integer");
  if (version.value !== 1n) {
    throw new ProgramManifestError(PROGRAM_MANIFEST_ERROR_CODES.UNSUPPORTED_VERSION, "/version", "unsupported program manifest version");
  }
  const kind = requiredText(object, "kind", "");
  if (kind !== "vod" && kind !== "live") throw schemaError("/kind", "kind must be vod or live");
  const allowed = new Set(["schema", "version", "kind", "title", "description", "cover"]);
  if (kind === "vod") allowed.add("parts");
  else {
    allowed.add("source");
    allowed.add("tracks");
  }
  checkMapKeys(object, allowed, "");

  const title = requiredText(object, "title", "");
  if (title.length === 0 || encoder.encode(title).length > 1024 || isAllWhitespace(title)) {
    throw schemaError("/title", "title must contain 1-1024 UTF-8 bytes and a non-whitespace character");
  }
  const description = requiredText(object, "description", "");
  if (encoder.encode(description).length > 65535) throw schemaError("/description", "description exceeds 65535 UTF-8 bytes");
  const cover = decodeCover(requiredValue(object, "cover", ""), "/cover");
  const base = { schema: MANIFEST_SCHEMA, version: 1 as const, title, description, cover };
  if (kind === "vod") {
    return { ...base, kind: "vod", parts: decodeParts(requiredValue(object, "parts", ""), "/parts") };
  }
  return {
    ...base,
    kind: "live",
    source: decodeLiveSource(requiredValue(object, "source", ""), "/source"),
    tracks: decodeLiveTracks(requiredValue(object, "tracks", ""), "/tracks")
  };
}

function requiredValue(object: Map<string, CborValue>, key: string, path: string): CborValue {
  const value = object.get(key);
  if (value === undefined) throw schemaError(pointerChild(path, key), "required field is missing");
  return value;
}

function requireMap(value: CborValue, path: string): Map<string, CborValue> {
  if (value.kind !== "map") throw schemaError(path, "value must be a map");
  return new Map(value.value.entries.map((entry) => [entry.key, entry.value]));
}

function requireArray(value: CborValue, path: string, minimum: number, maximum: number): CborValue[] {
  if (value.kind !== "array") throw schemaError(path, "value must be an array");
  if (value.value.length < minimum || value.value.length > maximum) throw schemaError(path, `array length must be ${minimum}-${maximum}`);
  return value.value;
}

function requiredText(object: Map<string, CborValue>, key: string, path: string): string {
  return requireText(requiredValue(object, key, path), pointerChild(path, key));
}

function requireText(value: CborValue, path: string): string {
  if (value.kind !== "text") throw schemaError(path, "value must be a text string");
  if (hasUnpairedSurrogate(value.value)) {
    throw schemaError(path, "text contains an unpaired surrogate");
  }
  return value.value;
}

function requiredInteger(object: Map<string, CborValue>, key: string, path: string, minimum: number, maximum: number): number {
  const value = requiredValue(object, key, path);
  if (value.kind !== "uint") throw schemaError(pointerChild(path, key), "value must be an unsigned integer");
  if (value.value < BigInt(minimum) || value.value > BigInt(maximum)) {
    throw schemaError(pointerChild(path, key), `unsigned integer must be in range ${minimum}-${maximum}`);
  }
  return Number(value.value);
}

function checkMapKeys(object: Map<string, CborValue>, allowed: Set<string>, path: string): void {
  const unknown = [...object.keys()].filter((key) => !allowed.has(key)).sort();
  if (unknown.length > 0) throw schemaError(pointerChild(path, unknown[0]!), "unknown field");
}

function decodeCover(value: CborValue, path: string): Cover {
  const object = requireMap(value, path);
  checkMapKeys(object, new Set(["mediaType", "data"]), path);
  const mediaType = requiredText(object, "mediaType", path);
  if (mediaType !== "image/jpeg" && mediaType !== "image/png" && mediaType !== "image/webp") {
    throw schemaError(`${path}/mediaType`, "unsupported cover media type");
  }
  const data = requiredValue(object, "data", path);
  if (data.kind !== "bytes") throw schemaError(`${path}/data`, "cover data must be a byte string");
  if (data.value.length === 0) throw schemaError(`${path}/data`, "cover data must not be empty");
  return { mediaType, data: Uint8Array.from(data.value) };
}

function decodeParts(value: CborValue, path: string): VodPart[] {
  const items = requireArray(value, path, 1, 64);
  const partIDs = new Set<string>();
  return items.map((item, index) => {
    const itemPath = pointerChild(path, String(index));
    const part = decodePart(item, itemPath);
    if (partIDs.has(part.id)) throw schemaError(`${itemPath}/id`, "duplicate part ID");
    partIDs.add(part.id);
    return part;
  });
}

function decodePart(value: CborValue, path: string): VodPart {
  const object = requireMap(value, path);
  checkMapKeys(object, new Set(["id", "video", "audio", "subtitles"]), path);
  const id = requiredIdentifier(object, "id", path);
  const video = decodeStaticVideos(requiredValue(object, "video", path), `${path}/video`);
  const audio = decodeStaticAudio(requiredValue(object, "audio", path), `${path}/audio`);
  const subtitles = decodeStaticSubtitles(requiredValue(object, "subtitles", path), `${path}/subtitles`);
  const trackIDs = new Set<string>();
  registerTrackIDs(trackIDs, video, `${path}/video`);
  registerTrackIDs(trackIDs, audio, `${path}/audio`);
  registerTrackIDs(trackIDs, subtitles, `${path}/subtitles`);
  return { id, video, audio, subtitles };
}

function decodeStaticVideos(value: CborValue, path: string): VodVideo[] {
  const items = requireArray(value, path, 1, 16);
  const resolutions = new Set<string>();
  return items.map((item, index) => {
    const itemPath = pointerChild(path, String(index));
    const object = requireMap(item, itemPath);
    checkMapKeys(object, new Set(["id", "width", "height", "mediaType", "seedHash"]), itemPath);
    const id = requiredIdentifier(object, "id", itemPath);
    const width = requiredInteger(object, "width", itemPath, 1, 16384);
    const height = requiredInteger(object, "height", itemPath, 1, 16384);
    const resolution = `${width}x${height}`;
    if (resolutions.has(resolution)) throw schemaError(itemPath, "duplicate video resolution");
    resolutions.add(resolution);
    const mediaType = requiredText(object, "mediaType", itemPath);
    if (mediaType !== "video/mp4" && mediaType !== "video/webm") throw schemaError(`${itemPath}/mediaType`, "unsupported video media type");
    const seedHash = requiredSeedHash(object, itemPath);
    return { id, width, height, mediaType, seedHash };
  });
}

function decodeStaticAudio(value: CborValue, path: string): VodAudio[] {
  return requireArray(value, path, 0, 32).map((item, index) => {
    const itemPath = pointerChild(path, String(index));
    const object = requireMap(item, itemPath);
    checkMapKeys(object, new Set(["id", "language", "mediaType", "seedHash"]), itemPath);
    return decodeStaticFileTrack(object, itemPath, "audio") as VodAudio;
  });
}

function decodeStaticSubtitles(value: CborValue, path: string): VodSubtitle[] {
  return requireArray(value, path, 0, 32).map((item, index) => {
    const itemPath = pointerChild(path, String(index));
    const object = requireMap(item, itemPath);
    checkMapKeys(object, new Set(["id", "language", "mediaType", "seedHash"]), itemPath);
    return decodeStaticFileTrack(object, itemPath, "subtitle") as VodSubtitle;
  });
}

function decodeStaticFileTrack(object: Map<string, CborValue>, path: string, kind: "audio" | "subtitle"): VodAudio | VodSubtitle {
  const id = requiredIdentifier(object, "id", path);
  const language = requiredManifestLanguage(object, path);
  const mediaType = requiredText(object, "mediaType", path);
  const valid = kind === "audio"
    ? mediaType === "audio/mp4" || mediaType === "audio/webm" || mediaType === "audio/mpeg"
    : mediaType === "text/vtt";
  if (!valid) throw schemaError(`${path}/mediaType`, `unsupported ${kind} media type`);
  const seedHash = requiredSeedHash(object, path);
  return { id, language, mediaType, seedHash } as VodAudio | VodSubtitle;
}

function decodeLiveSource(value: CborValue, path: string): LiveSource {
  const object = requireMap(value, path);
  checkMapKeys(object, new Set(["transport", "sessionId"]), path);
  const transport = requiredText(object, "transport", path);
  if (transport !== "streamseed") throw schemaError(`${path}/transport`, "transport must be streamseed");
  const sessionId = requiredText(object, "sessionId", path);
  if (!sessionIDPattern.test(sessionId)) throw schemaError(`${path}/sessionId`, "invalid live session ID");
  return { transport: "streamseed", sessionId };
}

function decodeLiveTracks(value: CborValue, path: string): LiveTracks {
  const object = requireMap(value, path);
  checkMapKeys(object, new Set(["video", "audio", "subtitles"]), path);
  const video = decodeLiveVideos(requiredValue(object, "video", path), `${path}/video`);
  const audio = decodeLiveAudio(requiredValue(object, "audio", path), `${path}/audio`);
  const subtitles = decodeLiveSubtitles(requiredValue(object, "subtitles", path), `${path}/subtitles`);
  const trackIDs = new Set<string>();
  registerTrackIDs(trackIDs, video, `${path}/video`);
  registerTrackIDs(trackIDs, audio, `${path}/audio`);
  registerTrackIDs(trackIDs, subtitles, `${path}/subtitles`);
  return { video, audio, subtitles };
}

function decodeLiveVideos(value: CborValue, path: string): LiveVideo[] {
  const items = requireArray(value, path, 1, 16);
  const resolutions = new Set<string>();
  return items.map((item, index) => {
    const itemPath = pointerChild(path, String(index));
    const object = requireMap(item, itemPath);
    checkMapKeys(object, new Set(["id", "width", "height"]), itemPath);
    const id = requiredIdentifier(object, "id", itemPath);
    const width = requiredInteger(object, "width", itemPath, 1, 16384);
    const height = requiredInteger(object, "height", itemPath, 1, 16384);
    const resolution = `${width}x${height}`;
    if (resolutions.has(resolution)) throw schemaError(itemPath, "duplicate video resolution");
    resolutions.add(resolution);
    return { id, width, height };
  });
}

function decodeLiveAudio(value: CborValue, path: string): LiveAudio[] {
  return requireArray(value, path, 0, 32).map((item, index) => decodeLiveLanguageTrack(item, pointerChild(path, String(index))));
}

function decodeLiveSubtitles(value: CborValue, path: string): LiveSubtitle[] {
  return requireArray(value, path, 0, 32).map((item, index) => decodeLiveLanguageTrack(item, pointerChild(path, String(index))));
}

function decodeLiveLanguageTrack(value: CborValue, path: string): LiveAudio | LiveSubtitle {
  const object = requireMap(value, path);
  checkMapKeys(object, new Set(["id", "language"]), path);
  const id = requiredIdentifier(object, "id", path);
  const language = requiredManifestLanguage(object, path);
  return { id, language };
}

function requiredIdentifier(object: Map<string, CborValue>, key: string, path: string): string {
  const id = requiredText(object, key, path);
  if (!identifierPattern.test(id)) throw schemaError(pointerChild(path, key), "invalid identifier");
  return id;
}

function requiredManifestLanguage(object: Map<string, CborValue>, path: string): string {
  const language = requiredText(object, "language", path);
  const normalized = normalizeLanguageTagValue(language);
  if (normalized === undefined || normalized !== language) {
    throw new ProgramManifestError(PROGRAM_MANIFEST_ERROR_CODES.INVALID_LANGUAGE, `${path}/language`, "language tag must use canonical v1 casing");
  }
  return language;
}

function requiredSeedHash(object: Map<string, CborValue>, path: string): string {
  const seedHash = requiredText(object, "seedHash", path);
  if (!seedHashPattern.test(seedHash)) throw schemaError(`${path}/seedHash`, "seedHash must be 64 lowercase hexadecimal characters");
  return seedHash;
}

function registerTrackIDs(ids: Set<string>, tracks: Array<{ id: string }>, path: string): void {
  tracks.forEach((track, index) => {
    if (ids.has(track.id)) throw schemaError(`${pointerChild(path, String(index))}/id`, "duplicate track ID");
    ids.add(track.id);
  });
}

function isAllWhitespace(value: string): boolean {
  for (const character of value) {
    const codePoint = character.codePointAt(0)!;
    const whitespace = (codePoint >= 0x0009 && codePoint <= 0x000d)
      || codePoint === 0x0020 || codePoint === 0x0085 || codePoint === 0x00a0
      || codePoint === 0x1680 || (codePoint >= 0x2000 && codePoint <= 0x200a)
      || codePoint === 0x2028 || codePoint === 0x2029 || codePoint === 0x202f
      || codePoint === 0x205f || codePoint === 0x3000;
    if (!whitespace) return false;
  }
  return true;
}

function hasUnpairedSurrogate(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (index + 1 >= value.length) return true;
      const next = value.charCodeAt(index + 1);
      if (next < 0xdc00 || next > 0xdfff) return true;
      index += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) return true;
  }
  return false;
}

function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  for (let index = 0; index < left.length; index += 1) if (left[index] !== right[index]) return false;
  return true;
}

function schemaError(path: string, message: string): ProgramManifestError {
  return new ProgramManifestError(PROGRAM_MANIFEST_ERROR_CODES.INVALID_SCHEMA, path, message);
}
