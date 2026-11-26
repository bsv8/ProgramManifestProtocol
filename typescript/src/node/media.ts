import { MAX_MEDIA_BLOCKS, MAX_MEDIA_CONTAINER_BYTES } from "../protocol/constants.js";
import { ERROR_CODES, streamSeedError } from "../protocol/errors.js";
import { bytesEqual, copyBytes } from "../protocol/ids.js";
import { CBORDecoder, CBOREncoder } from "../internal/cbor-codec.js";

/** Encode the exact deterministic-CBOR media array authenticated by DATA. */
export function encodeMediaContainer(blocks: readonly Uint8Array[]): Uint8Array {
  if (blocks.length === 0 || blocks.length > MAX_MEDIA_BLOCKS) {
    throw streamSeedError(ERROR_CODES.INVALID_MEDIA_CONTAINER, `media block count ${blocks.length} is outside 1..${MAX_MEDIA_BLOCKS}`);
  }
  let total = cborHeadSize(BigInt(blocks.length));
  for (let index = 0; index < blocks.length; index += 1) {
    const block = blocks[index]!;
    if (!(block instanceof Uint8Array) || block.length === 0) {
      throw streamSeedError(ERROR_CODES.INVALID_MEDIA_CONTAINER, `media block ${index} is empty or invalid`);
    }
    if (block.length > MAX_MEDIA_CONTAINER_BYTES) {
      throw streamSeedError(ERROR_CODES.FIELD_TOO_LARGE, `media block ${index} exceeds ${MAX_MEDIA_CONTAINER_BYTES} bytes`);
    }
    total += cborHeadSize(BigInt(block.length)) + block.length;
    if (total > MAX_MEDIA_CONTAINER_BYTES) {
      throw streamSeedError(ERROR_CODES.FIELD_TOO_LARGE, `media container exceeds ${MAX_MEDIA_CONTAINER_BYTES} bytes`);
    }
  }
  const output = new CBOREncoder();
  output.array(blocks.length);
  for (const block of blocks) output.bytes(block);
  return output.finish();
}

/** Strictly decode the exact media array bytes carried by DATA. */
export function decodeMediaContainer(data: Uint8Array): Uint8Array[] {
  if (data.length === 0) throw streamSeedError(ERROR_CODES.INVALID_MEDIA_CONTAINER, "media container is empty");
  if (data.length > MAX_MEDIA_CONTAINER_BYTES) {
    throw streamSeedError(ERROR_CODES.FIELD_TOO_LARGE, `media container exceeds ${MAX_MEDIA_CONTAINER_BYTES} bytes`);
  }
  const input = new CBORDecoder(data, BigInt(MAX_MEDIA_CONTAINER_BYTES));
  const count = input.array();
  if (count === 0 || count > MAX_MEDIA_BLOCKS) {
    throw streamSeedError(ERROR_CODES.INVALID_MEDIA_CONTAINER, `media block count ${count} is outside 1..${MAX_MEDIA_BLOCKS}`);
  }
  const blocks: Uint8Array[] = [];
  for (let index = 0; index < count; index += 1) {
    const block = input.bytes(MAX_MEDIA_CONTAINER_BYTES);
    if (block.length === 0) throw streamSeedError(ERROR_CODES.INVALID_MEDIA_CONTAINER, `media block ${index} is empty`);
    blocks.push(block);
  }
  input.requireEOF();
  if (!bytesEqual(encodeMediaContainer(blocks), data)) {
    throw streamSeedError(ERROR_CODES.NON_CANONICAL_CBOR, "media container does not re-encode byte-for-byte");
  }
  return blocks;
}

export function cloneMediaBlocks(blocks: readonly Uint8Array[] | undefined): Uint8Array[] | undefined {
  return blocks === undefined ? undefined : blocks.map((block) => copyBytes(block));
}

function cborHeadSize(value: bigint): number {
  if (value < 24n) return 1;
  if (value <= 0xffn) return 2;
  if (value <= 0xffffn) return 3;
  if (value <= 0xffff_ffffn) return 5;
  return 9;
}
