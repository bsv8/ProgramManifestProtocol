/** StreamSeed V1 线上格式版本。 */
export const WIRE_VERSION = 1;

/** ProgramInfo、DATA、END 的线上种类。 */
export const KIND_PROGRAM_INFO = 1;
export const KIND_DATA_NODE = 2;
export const KIND_END_NODE = 3;
export type WireKind = 1 | 2 | 3;

/** 固定字节长度与解析上限。 */
export const DIGEST_SIZE = 32;
export const PUBLIC_KEY_SIZE = 32;
export const CHANNEL_PUBLIC_KEY_SIZE = 33;
export const SIGNATURE_SIZE = 64;
export const MAX_COVER_BYTES = 1024 * 1024;
export const MAX_PROGRAM_OBJECT_SIZE = MAX_COVER_BYTES + 128 * 1024;
export const MAX_NAME_BYTES = 1024;
export const MAX_DESCRIPTION_BYTES = 65535;
export const MAX_MEDIA_CONTAINER_BYTES = 16 * 1024 * 1024;
/** 保留为媒体容器上限的兼容名称。 */
export const MAX_PAYLOAD_BYTES = MAX_MEDIA_CONTAINER_BYTES;
export const MAX_MEDIA_BLOCKS = 4096;
export const MAX_REFERENCES = 64;
export const DEFAULT_REFERENCE_COUNT = 16;
export const MAX_NODE_DOCUMENT_SIZE = 4096;
export const MAX_NODE_OBJECT_SIZE = MAX_MEDIA_CONTAINER_BYTES + 4096;
export const PROGRAM_INFO_ARRAY_LENGTH = 10;
export const NODE_DOCUMENT_ARRAY_LENGTH = 6;
export const NODE_REF_ARRAY_LENGTH = 2;
export const DATA_NODE_ARRAY_LENGTH = 5;
export const END_NODE_ARRAY_LENGTH = 4;
export const NODE_SIGNATURE_DOMAIN = "streamseed/node-signature";

/** CBOR uint64 的边界，公开 Node API 必须使用 bigint。 */
export const MAX_UINT64 = 0xffff_ffff_ffff_ffffn;
