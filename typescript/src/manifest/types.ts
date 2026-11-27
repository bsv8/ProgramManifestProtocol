export interface Cover {
  mediaType: "image/jpeg" | "image/png" | "image/webp";
  data: Uint8Array;
}

export interface VodVideo {
  id: string;
  width: number;
  height: number;
  mediaType: "video/mp4" | "video/webm";
  seedHash: string;
}

export interface VodAudio {
  id: string;
  language: string;
  mediaType: "audio/mp4" | "audio/webm" | "audio/mpeg";
  seedHash: string;
}

export interface VodSubtitle {
  id: string;
  language: string;
  mediaType: "text/vtt";
  seedHash: string;
}

export interface VodPart {
  id: string;
  video: VodVideo[];
  audio: VodAudio[];
  subtitles: VodSubtitle[];
}

export interface LiveSource {
  transport: "streamseed";
  sessionId: string;
}

export interface LiveVideo {
  id: string;
  width: number;
  height: number;
}

export interface LiveAudio {
  id: string;
  language: string;
}

export interface LiveSubtitle {
  id: string;
  language: string;
}

export interface LiveTracks {
  video: LiveVideo[];
  audio: LiveAudio[];
  subtitles: LiveSubtitle[];
}

interface ProgramManifestBase {
  schema: "bsv8.program-manifest";
  version: 1;
  title: string;
  description: string;
  cover: Cover;
}

export interface VodProgramManifest extends ProgramManifestBase {
  kind: "vod";
  parts: VodPart[];
  source?: never;
  tracks?: never;
}

export interface LiveProgramManifest extends ProgramManifestBase {
  kind: "live";
  source: LiveSource;
  tracks: LiveTracks;
  parts?: never;
}

export type ProgramManifest = VodProgramManifest | LiveProgramManifest;
