import {
  MAX_PAYLOAD_BYTES,
  NODE_DOCUMENT_ARRAY_LENGTH,
  NODE_SIGNATURE_DOMAIN,
  WIRE_VERSION,
  KIND_DATA_NODE,
  KIND_END_NODE
} from "../protocol/constants.js";
import { ERROR_CODES, streamSeedError } from "../protocol/errors.js";
import { bytesEqual, newDigest, newPublicKey, newStreamID, assertNodeID } from "../protocol/ids.js";
import { CBOREncoder, CBORDecoder } from "../internal/cbor-codec.js";
import { isValidPublicKey } from "../internal/ed25519.js";
import type { NodeDocument } from "./types.js";

/** 编码 Node 认证子文档的唯一 V1 表示。 */
export function encodeNodeDocument(document: NodeDocument): Uint8Array {
  validateDocument(document);
  const output = new CBOREncoder();
  output.array(NODE_DOCUMENT_ARRAY_LENGTH);
  output.bytes(document.streamId);
  output.uint(document.nodeId);
  output.bytes(document.publisherPublicKey);
  output.uint(document.payloadSize);
  output.bytes(document.payloadHash);
  return output.finish();
}

/** 严格解析 NodeDocument，拒绝尾随数据和非规范编码。 */
export function decodeNodeDocument(data: Uint8Array): NodeDocument {
  if (data.length === 0 || data.length > 1024) throw streamSeedError(ERROR_CODES.INVALID_LENGTH, "invalid NodeDocument size");
  const input = new CBORDecoder(data, 1024n);
  if (input.array() !== NODE_DOCUMENT_ARRAY_LENGTH) throw streamSeedError(ERROR_CODES.INVALID_LENGTH, "NodeDocument must contain exactly 5 items");
  const streamBytes = input.bytes(32);
  if (streamBytes.length !== 32) throw streamSeedError(ERROR_CODES.INVALID_LENGTH, "NodeDocument stream ID must be 32 bytes");
  const nodeId = input.uint();
  assertNodeID(nodeId);
  const keyBytes = input.bytes(32);
  if (keyBytes.length !== 32 || !isValidPublicKey(keyBytes)) throw streamSeedError(ERROR_CODES.INVALID_PUBLIC_KEY, "NodeDocument public key is invalid");
  const payloadSize = input.uint();
  if (payloadSize > BigInt(MAX_PAYLOAD_BYTES)) throw streamSeedError(ERROR_CODES.FIELD_TOO_LARGE, "NodeDocument payload size exceeds V1 limit");
  const payloadHashBytes = input.bytes(32);
  if (payloadHashBytes.length !== 32) throw streamSeedError(ERROR_CODES.INVALID_LENGTH, "NodeDocument payload hash must be 32 bytes");
  input.requireEOF();
  const document: NodeDocument = {
    streamId: newStreamID(streamBytes),
    nodeId,
    publisherPublicKey: newPublicKey(keyBytes),
    payloadSize,
    payloadHash: newDigest(payloadHashBytes)
  };
  if (!bytesEqual(encodeNodeDocument(document), data)) throw streamSeedError(ERROR_CODES.NON_CANONICAL_CBOR, "NodeDocument does not re-encode byte-for-byte");
  return document;
}

/** 构造 DATA/END 共用的域分离签名输入。 */
export function buildNodeSignatureInput(kind: Exclude<1 | 2 | 3, 1>, exactDocumentCBOR: Uint8Array): Uint8Array {
  if (kind !== KIND_DATA_NODE && kind !== KIND_END_NODE) throw streamSeedError(ERROR_CODES.UNSUPPORTED_KIND, "invalid node signing kind");
  if (exactDocumentCBOR.length === 0 || exactDocumentCBOR.length > 1024) throw streamSeedError(ERROR_CODES.INVALID_LENGTH, "invalid NodeDocument size");
  decodeNodeDocument(exactDocumentCBOR);
  const output = new CBOREncoder();
  output.array(4);
  output.text(NODE_SIGNATURE_DOMAIN);
  output.uint(BigInt(WIRE_VERSION));
  output.uint(BigInt(kind));
  output.bytes(exactDocumentCBOR);
  return output.finish();
}

export function validateDocument(document: NodeDocument): void {
  if (!(document.streamId instanceof Uint8Array) || document.streamId.length !== 32) throw streamSeedError(ERROR_CODES.INVALID_LENGTH, "stream ID must be 32 bytes");
  assertNodeID(document.nodeId);
  if (!(document.publisherPublicKey instanceof Uint8Array) || !isValidPublicKey(document.publisherPublicKey)) throw streamSeedError(ERROR_CODES.INVALID_PUBLIC_KEY, "publisher public key is invalid");
  if (typeof document.payloadSize !== "bigint" || document.payloadSize < 0n || document.payloadSize > BigInt(MAX_PAYLOAD_BYTES)) throw streamSeedError(ERROR_CODES.FIELD_TOO_LARGE, "payload size is outside V1 limit");
  if (!(document.payloadHash instanceof Uint8Array) || document.payloadHash.length !== 32) throw streamSeedError(ERROR_CODES.INVALID_LENGTH, "payload hash must be 32 bytes");
}
