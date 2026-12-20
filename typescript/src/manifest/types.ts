export interface EmbeddedCover {
  mediaType: "image/jpeg" | "image/png" | "image/webp";
  data: Uint8Array;
}

export interface SeedCover {
  mediaType: "image/jpeg" | "image/png" | "image/webp";
  seedHash: string;
}

export type Cover = EmbeddedCover | SeedCover;

export interface VodScreenshot {
  mediaType: "image/jpeg" | "image/png" | "image/webp";
  seedHash: string;
}

export interface LiveSource {
  transport: "streamseed";
  sessionId: string;
  streamId: string;
}

interface ProgramManifestBase {
  schema: "bsv8.program-manifest";
  version: 1;
  title: string;
  description: string;
}

interface VodManifestBase extends ProgramManifestBase {
  kind: "vod";
  videoSpec: string;
  cover: SeedCover;
  screenshots: VodScreenshot[];
  seeds: Uint8Array[];
  /** 解码快照的种子映射查询：命中返回原始 Seed 字节副本，未命中返回 undefined。 */
  getSeed(seedHash: string): Uint8Array | undefined;
}

export interface VodSingleManifest extends VodManifestBase {
  video: string;
  episodes?: never;
  seasons?: never;
}

/** 多集或季内的一集：video 是完整视频文件的 Seed Hash，title 选填（缺键省略）。 */
export interface VodEpisode {
  video: string;
  title?: string;
}

/** 多季形态的一季：title 必填，episodes 至少一集。 */
export interface VodSeason {
  title: string;
  episodes: VodEpisode[];
}

export interface VodEpisodesManifest extends VodManifestBase {
  episodes: VodEpisode[];
  video?: never;
  seasons?: never;
}

export interface VodSeasonsManifest extends VodManifestBase {
  seasons: VodSeason[];
  video?: never;
  episodes?: never;
}

export type VodProgramManifest = VodSingleManifest | VodEpisodesManifest | VodSeasonsManifest;

export interface LiveProgramManifest extends ProgramManifestBase {
  kind: "live";
  cover: EmbeddedCover;
  source: LiveSource;
  videoSpec?: never;
  screenshots?: never;
  video?: never;
  episodes?: never;
  seasons?: never;
  seeds?: never;
}

export type ProgramManifest = VodProgramManifest | LiveProgramManifest;
