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
import { sha256 } from "@noble/hashes/sha2.js";
import { normalizeLanguageTagValue } from "./language.js";
import type {
  EmbeddedCover,
  LiveSource,
  ProgramManifest,
  SeedCover,
  VodEpisode,
  VodProgramManifest,
  VodScreenshot,
  VodSeason
} from "./types.js";

const encoder = new TextEncoder();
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
  if (kind === "vod") {
    allowed.add("videoSpec");
    allowed.add("screenshots");
    allowed.add("seeds");
    allowed.add("video");
    allowed.add("episodes");
    allowed.add("seasons");
  } else {
    allowed.add("source");
  }
  checkMapKeys(object, allowed, "");

  const title = requiredText(object, "title", "");
  validateTitleText(title, "/title");
  const description = requiredText(object, "description", "");
  if (encoder.encode(description).length > 65535) throw schemaError("/description", "description exceeds 65535 UTF-8 bytes");
  const base = { schema: MANIFEST_SCHEMA, version: 1 as const, title, description };
  if (kind === "vod") {
    const cover = decodeCoverRef(requiredValue(object, "cover", ""), "/cover");
    const videoSpec = requiredText(object, "videoSpec", "");
    const form = decodeVodForm(object);
    const screenshots = decodeScreenshots(requiredValue(object, "screenshots", ""), "/screenshots");
    const { seeds, index } = decodeSeeds(
      requiredValue(object, "seeds", ""),
      "/seeds",
      vodReferences(cover, screenshots, form.refs)
    );
    const manifest = {
      ...base, kind: "vod" as const, videoSpec, cover, screenshots, seeds, ...form.fields,
    } as unknown as VodProgramManifest;
    // getSeed 为解码快照的不可枚举方法：不参与编码、JSON 与对象展开，
    // 查询返回独立副本，改写返回值或公开 seeds 数组不影响索引。
    Object.defineProperty(manifest, "getSeed", {
      enumerable: false,
      value: (seedHash: string): Uint8Array | undefined => {
        const hit = index.get(seedHash);
        return hit === undefined ? undefined : Uint8Array.from(hit);
      },
    });
    return manifest;
  }
  const cover = decodeCover(requiredValue(object, "cover", ""), "/cover");
  return {
    ...base,
    kind: "live",
    cover,
    source: decodeLiveSource(requiredValue(object, "source", ""), "/source")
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

function decodeCover(value: CborValue, path: string): EmbeddedCover {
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

function decodeCoverRef(value: CborValue, path: string): SeedCover {
  const object = requireMap(value, path);
  checkMapKeys(object, new Set(["mediaType", "seedHash"]), path);
  const mediaType = requiredText(object, "mediaType", path);
  if (mediaType !== "image/jpeg" && mediaType !== "image/png" && mediaType !== "image/webp") {
    throw schemaError(`${path}/mediaType`, "unsupported cover media type");
  }
  const seedHash = requiredSeedHash(object, path);
  return { mediaType, seedHash };
}

function decodeScreenshots(value: CborValue, path: string): VodScreenshot[] {
  if (value.kind !== "array") throw schemaError(path, "value must be an array");
  return value.value.map((item, index) => {
    const itemPath = pointerChild(path, String(index));
    const object = requireMap(item, itemPath);
    checkMapKeys(object, new Set(["mediaType", "seedHash"]), itemPath);
    const mediaType = requiredText(object, "mediaType", itemPath);
    if (mediaType !== "image/jpeg" && mediaType !== "image/png" && mediaType !== "image/webp") {
      throw schemaError(`${itemPath}/mediaType`, "unsupported screenshot media type");
    }
    const seedHash = requiredSeedHash(object, itemPath);
    return { mediaType, seedHash };
  });
}

interface SeedReference {
  hash: string;
  path: string;
}

function seedHashText(value: CborValue, path: string): string {
  const text = requireText(value, path);
  if (!seedHashPattern.test(text)) throw schemaError(path, "seedHash must be 64 lowercase hexadecimal characters");
  return text;
}

// 按作品标题同一规则校验季标题与集标题：1–1024 UTF-8 字节且非整空白。
function validateTitleText(value: string, path: string): void {
  if (value.length === 0 || encoder.encode(value).length > 1024 || isAllWhitespace(value)) {
    throw schemaError(path, "title must contain 1-1024 UTF-8 bytes and a non-whitespace character");
  }
}

function decodeEpisode(value: CborValue, path: string): { episode: VodEpisode; ref: SeedReference } {
  const object = requireMap(value, path);
  checkMapKeys(object, new Set(["video", "title"]), path);
  const hash = seedHashText(requiredValue(object, "video", path), `${path}/video`);
  const episode: VodEpisode = { video: hash };
  if (object.has("title")) {
    const title = requireText(object.get("title")!, `${path}/title`);
    validateTitleText(title, `${path}/title`);
    episode.title = title;
  }
  return { episode, ref: { hash, path: `${path}/video` } };
}

// 三选一：video / episodes / seasons 必须且只能出现一个。
// 缺选或多选指向根；基数错误指向对应数组；单项错误指向实际位置。
function decodeVodForm(object: Map<string, CborValue>): {
  fields: { video: string } | { episodes: VodEpisode[] } | { seasons: VodSeason[] };
  refs: SeedReference[];
} {
  const keys = ["video", "episodes", "seasons"].filter((key) => object.has(key));
  if (keys.length !== 1) {
    throw schemaError("", "exactly one of video, episodes, seasons is required");
  }
  if (keys[0] === "video") {
    const hash = seedHashText(object.get("video")!, "/video");
    return { fields: { video: hash }, refs: [{ hash, path: "/video" }] };
  }
  if (keys[0] === "episodes") {
    const value = object.get("episodes")!;
    if (value.kind !== "array") throw schemaError("/episodes", "value must be an array");
    if (value.value.length < 2) throw schemaError("/episodes", "episodes must contain at least two episodes");
    const episodes: VodEpisode[] = [];
    const refs: SeedReference[] = [];
    value.value.forEach((item, index) => {
      const decoded = decodeEpisode(item, pointerChild("/episodes", String(index)));
      episodes.push(decoded.episode);
      refs.push(decoded.ref);
    });
    return { fields: { episodes }, refs };
  }
  const value = object.get("seasons")!;
  if (value.kind !== "array") throw schemaError("/seasons", "value must be an array");
  if (value.value.length < 2) throw schemaError("/seasons", "seasons must contain at least two seasons");
  const seasons: VodSeason[] = [];
  const refs: SeedReference[] = [];
  value.value.forEach((seasonValue, seasonIndex) => {
    const seasonPath = pointerChild("/seasons", String(seasonIndex));
    const seasonObject = requireMap(seasonValue, seasonPath);
    checkMapKeys(seasonObject, new Set(["title", "episodes"]), seasonPath);
    const title = requiredText(seasonObject, "title", seasonPath);
    validateTitleText(title, `${seasonPath}/title`);
    const episodesValue = requiredValue(seasonObject, "episodes", seasonPath);
    if (episodesValue.kind !== "array") throw schemaError(`${seasonPath}/episodes`, "value must be an array");
    if (episodesValue.value.length < 1) throw schemaError(`${seasonPath}/episodes`, "season must contain at least one episode");
    const episodes: VodEpisode[] = [];
    episodesValue.value.forEach((item, episodeIndex) => {
      const decoded = decodeEpisode(item, pointerChild(`${seasonPath}/episodes`, String(episodeIndex)));
      episodes.push(decoded.episode);
      refs.push(decoded.ref);
    });
    seasons.push({ title, episodes });
  });
  return { fields: { seasons }, refs };
}

function vodReferences(cover: SeedCover, screenshots: VodScreenshot[], videoRefs: SeedReference[]): SeedReference[] {
  const refs: SeedReference[] = [{ hash: cover.seedHash, path: "/cover/seedHash" }];
  screenshots.forEach((screenshot, index) => {
    refs.push({ hash: screenshot.seedHash, path: pointerChild("/screenshots", String(index)) + "/seedHash" });
  });
  return [...refs, ...videoRefs];
}

// 每项种子是原始 Seed（长度为 32 的倍数），SHA-256 必须等于被引用文件的
// Seed Hash；种子按该哈希严格升序，且与全部引用一一对应。
// 返回的索引持有独立副本，供解码快照的 getSeed 查询。
function decodeSeeds(value: CborValue, path: string, refs: SeedReference[]): { seeds: Uint8Array[]; index: Map<string, Uint8Array> } {
  if (value.kind !== "array") throw schemaError(path, "value must be an array");
  const referenced = new Set(refs.map((ref) => ref.hash));
  const index = new Map<string, Uint8Array>();
  const seeds: Uint8Array[] = [];
  let previous = "";
  value.value.forEach((item, indexPosition) => {
    const itemPath = pointerChild(path, String(indexPosition));
    if (item.kind !== "bytes") throw schemaError(itemPath, "seed must be a byte string");
    if (item.value.length % 32 !== 0) throw schemaError(itemPath, "seed length must be a multiple of 32");
    const hash = toHex(sha256(item.value));
    if (indexPosition > 0 && hash <= previous) {
      throw schemaError(itemPath, "seeds must be in strictly ascending seed hash order");
    }
    previous = hash;
    if (!referenced.has(hash)) throw schemaError(itemPath, "seed is not referenced");
    index.set(hash, Uint8Array.from(item.value));
    seeds.push(Uint8Array.from(item.value));
  });
  for (const ref of refs) {
    if (!index.has(ref.hash)) throw schemaError(ref.path, "referenced seed hash has no seed");
  }
  return { seeds, index };
}

function toHex(bytes: Uint8Array): string {
  let hex = "";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return hex;
}

function decodeLiveSource(value: CborValue, path: string): LiveSource {
  const object = requireMap(value, path);
  checkMapKeys(object, new Set(["transport", "sessionId", "streamId"]), path);
  const transport = requiredText(object, "transport", path);
  if (transport !== "streamseed") throw schemaError(`${path}/transport`, "transport must be streamseed");
  const sessionId = requiredText(object, "sessionId", path);
  if (!sessionIDPattern.test(sessionId)) throw schemaError(`${path}/sessionId`, "invalid live session ID");
  const streamId = requiredText(object, "streamId", path);
  if (!seedHashPattern.test(streamId)) throw schemaError(`${path}/streamId`, "streamId must be 64 lowercase hexadecimal characters");
  return { transport: "streamseed", sessionId, streamId };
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
