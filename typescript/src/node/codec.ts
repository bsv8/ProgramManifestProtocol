import {
  DATA_NODE_ARRAY_LENGTH,
  END_NODE_ARRAY_LENGTH,
  KIND_DATA_NODE,
  KIND_END_NODE,
  MAX_MEDIA_CONTAINER_BYTES,
  MAX_NODE_DOCUMENT_SIZE,
  MAX_NODE_OBJECT_SIZE,
  WIRE_VERSION
} from "../protocol/constants.js";
import { ERROR_CODES, StreamSeedError, streamSeedError } from "../protocol/errors.js";
import {
  assertNodeID,
  bytesEqual,
  copyBytes,
  emptyPayloadHash,
  newDigest,
  newSignature,
  newStreamID,
  type Digest,
  type NodeID
} from "../protocol/ids.js";
import { masterSeedHash, sha256 } from "../protocol/hash.js";
import { CBOREncoder, CBORDecoder } from "../internal/cbor-codec.js";
import { isValidSignatureEncoding, verifyEd25519 } from "../internal/ed25519.js";
import { awaitWithAbort } from "../internal/abort.js";
import { buildNodeSignatureInput, encodeNodeDocument, decodeNodeDocument } from "./document.js";
import { cloneMediaBlocks, decodeMediaContainer, encodeMediaContainer } from "./media.js";
import {
  createDecodedNode,
  createVerifiedNode,
  type BuiltNode,
  type DecodedNode,
  type NodeDocument,
  type NodeFields,
  type NodeSigner,
  type VerifiedNode
} from "./types.js";
import { isVerifiedProgram, type VerifiedProgram } from "../program/types.js";

/** 构造、签署并本地复验一个 DATA Node。 */
export async function buildDataNode(
  fields: NodeFields,
  mediaBlocks: readonly Uint8Array[],
  signer: NodeSigner,
  signal?: AbortSignal
): Promise<BuiltNode> {
  checkAbort(signal);
  const blocks = mediaBlocks.map((block) => copyBytes(block));
  const mediaContainer = encodeMediaContainer(blocks);
  const document: NodeDocument = {
    streamId: copyBytes(fields.streamId),
    nodeId: fields.nodeId,
    publisherPublicKey: copyBytes(fields.publisherPublicKey),
    payloadSize: BigInt(mediaContainer.length),
    payloadHash: newDigest(sha256(mediaContainer)),
    refs: fields.refs.map((ref) => ({ nodeId: ref.nodeId, seedHash: copyBytes(ref.seedHash) }))
  };
  return buildNode(KIND_DATA_NODE, document, mediaContainer, blocks, signer, signal);
}

/** 构造、签署并本地复验一个 END Node。 */
export async function buildEndNode(fields: NodeFields, signer: NodeSigner, signal?: AbortSignal): Promise<BuiltNode> {
  checkAbort(signal);
  const document: NodeDocument = {
    streamId: copyBytes(fields.streamId),
    nodeId: fields.nodeId,
    publisherPublicKey: copyBytes(fields.publisherPublicKey),
    payloadSize: 0n,
    payloadHash: emptyPayloadHash(),
    refs: fields.refs.map((ref) => ({ nodeId: ref.nodeId, seedHash: copyBytes(ref.seedHash) }))
  };
  return buildNode(KIND_END_NODE, document, undefined, undefined, signer, signal);
}

/** 编码 DATA Node；不绑定目标 ProgramInfo。 */
export function encodeDataNode(value: DecodedNode): Uint8Array {
  if (value.kind !== KIND_DATA_NODE) throw streamSeedError(ERROR_CODES.UNSUPPORTED_KIND, "expected DATA Node");
  return encodeNodeValue(value.kind, value.document, value.signature, value.mediaContainer);
}

/** 编码 END Node；不绑定目标 ProgramInfo。 */
export function encodeEndNode(value: DecodedNode): Uint8Array {
  if (value.kind !== KIND_END_NODE) throw streamSeedError(ERROR_CODES.UNSUPPORTED_KIND, "expected END Node");
  return encodeNodeValue(value.kind, value.document, value.signature, undefined);
}

/** 按 Kind 路由到唯一的 Node encoder。 */
export function encodeNode(value: DecodedNode): Uint8Array {
  if (value.kind === KIND_DATA_NODE) return encodeDataNode(value);
  if (value.kind === KIND_END_NODE) return encodeEndNode(value);
  throw streamSeedError(ERROR_CODES.UNSUPPORTED_KIND, "unsupported Node kind");
}

/** 严格解析单个 Node，验证媒体容器 size/hash，并计算完整文件 MasterSeed Seed Hash。 */
export async function decodeNode(data: Uint8Array, signal?: AbortSignal): Promise<DecodedNode> {
  if (data.length > MAX_NODE_OBJECT_SIZE) throw streamSeedError(ERROR_CODES.FIELD_TOO_LARGE, "Node object exceeds V1 limit");
  const snapshot = copyBytes(data);
  const seedHash = await masterSeedHash(snapshot, signal);
  checkAbort(signal);
  return decodeNodeValue(snapshot, seedHash);
}

function decodeNodeValue(data: Uint8Array, seedHash: Digest): DecodedNode {
  const input = new CBORDecoder(data, BigInt(MAX_NODE_OBJECT_SIZE));
  const length = input.array();
  if (input.uint() !== BigInt(WIRE_VERSION)) throw streamSeedError(ERROR_CODES.UNSUPPORTED_VERSION, "unsupported Node wire version");
  const kind = Number(input.uint());
  if (kind !== KIND_DATA_NODE && kind !== KIND_END_NODE) throw streamSeedError(ERROR_CODES.UNSUPPORTED_KIND, "unsupported Node kind");
  const expectedLength = kind === KIND_DATA_NODE ? DATA_NODE_ARRAY_LENGTH : END_NODE_ARRAY_LENGTH;
  if (length !== expectedLength) throw streamSeedError(ERROR_CODES.INVALID_LENGTH, "Node array length does not match Kind");
  const documentBytes = input.bytes(MAX_NODE_DOCUMENT_SIZE);
  const document = decodeNodeDocument(documentBytes);
  const signatureBytes = input.bytes(64);
  if (signatureBytes.length !== 64) throw streamSeedError(ERROR_CODES.INVALID_SIGNATURE_ENCODING, "Node signature must be 64 bytes");
  const signature = newSignature(signatureBytes);
  let mediaContainer: Uint8Array | undefined;
  let mediaBlocks: Uint8Array[] | undefined;
  if (kind === KIND_DATA_NODE) {
    mediaContainer = input.bytes(MAX_MEDIA_CONTAINER_BYTES);
    mediaBlocks = decodeMediaContainer(mediaContainer);
    if (BigInt(mediaContainer.length) !== document.payloadSize) throw streamSeedError(ERROR_CODES.INVALID_LENGTH, "media container size does not match NodeDocument");
    if (!bytesEqual(sha256(mediaContainer), document.payloadHash)) throw streamSeedError(ERROR_CODES.PAYLOAD_HASH_MISMATCH, "media container hash does not match NodeDocument");
  } else {
    if (document.payloadSize !== 0n) throw streamSeedError(ERROR_CODES.INVALID_LENGTH, "END media container size must be zero");
    if (!bytesEqual(document.payloadHash, emptyPayloadHash())) throw streamSeedError(ERROR_CODES.PAYLOAD_HASH_MISMATCH, "END payload hash must be SHA-256(empty)");
  }
  if (!isValidSignatureEncoding(signature)) throw streamSeedError(ERROR_CODES.INVALID_SIGNATURE_ENCODING, "Node signature encoding is invalid");
  input.requireEOF();
  const value = createDecodedNode(kind as 2 | 3, document, documentBytes, signature, seedHash, mediaContainer, mediaBlocks, data);
  if (!bytesEqual(encodeNode(value), data)) throw streamSeedError(ERROR_CODES.NON_CANONICAL_CBOR, "Node does not re-encode byte-for-byte");
  return value;
}

/** 使用期望 Seed Hash、期望序号和已验证 ProgramInfo 独立认证任意 Node。 */
export async function verifyNodeObject(
  data: Uint8Array,
  expectedSeedHash: Uint8Array,
  expectedNodeId: NodeID,
  verifiedProgram: VerifiedProgram,
  signal?: AbortSignal
): Promise<VerifiedNode> {
  if (data.length > MAX_NODE_OBJECT_SIZE) throw streamSeedError(ERROR_CODES.FIELD_TOO_LARGE, "Node object exceeds V1 limit");
  const snapshot = copyBytes(data);
  const expectedSeed = newDigest(expectedSeedHash);
  assertNodeID(expectedNodeId);
  const seedHash = await masterSeedHash(snapshot, signal);
  checkAbort(signal);
  if (!bytesEqual(seedHash, expectedSeed)) throw streamSeedError(ERROR_CODES.SEED_HASH_MISMATCH, "Node MasterSeed hash does not match expected seed hash");
  return verifyNodeObjectSemantics(snapshot, seedHash, expectedNodeId, verifiedProgram);
}

/**
 * 使用调用方已经通过 BitFS 完整组装与验收的 Seed Hash 执行同一节点语义验证，
 * 避免重复计算 MasterSeed。调用方必须保证 snapshot 不可变且确实已完成完整文件验收。
 */
export function verifyNodeObjectWithSeedHash(
  data: Uint8Array,
  expectedSeedHash: Uint8Array,
  expectedNodeId: NodeID,
  verifiedProgram: VerifiedProgram
): VerifiedNode {
  if (data.length > MAX_NODE_OBJECT_SIZE) throw streamSeedError(ERROR_CODES.FIELD_TOO_LARGE, "Node object exceeds V1 limit");
  const snapshot = copyBytes(data);
  const expectedSeed = newDigest(expectedSeedHash);
  assertNodeID(expectedNodeId);
  return verifyNodeObjectSemantics(snapshot, expectedSeed, expectedNodeId, verifiedProgram);
}

function verifyNodeObjectSemantics(data: Uint8Array, seedHash: Digest, expectedNodeId: NodeID, verifiedProgram: VerifiedProgram): VerifiedNode {
  if (!isVerifiedProgram(verifiedProgram)) throw streamSeedError(ERROR_CODES.INVALID_VERIFIED_PROGRAM, "VerifiedProgram was not created by verifyProgramObject");
  if (data.length > MAX_NODE_OBJECT_SIZE) throw streamSeedError(ERROR_CODES.FIELD_TOO_LARGE, "Node object exceeds V1 limit");
  const decoded = decodeNodeValue(data, seedHash);
  if (!bytesEqual(decoded.document.streamId, verifiedProgram.streamId)) throw streamSeedError(ERROR_CODES.STREAM_ID_MISMATCH, "Node stream ID does not match VerifiedProgram");
  if (!bytesEqual(decoded.document.publisherPublicKey, verifiedProgram.info.nodePublisherKey)) throw streamSeedError(ERROR_CODES.PUBLISHER_KEY_MISMATCH, "Node public key does not match ProgramInfo");
  if (decoded.document.nodeId !== expectedNodeId) throw streamSeedError(ERROR_CODES.NODE_ID_MISMATCH, `Node ID ${decoded.document.nodeId} does not match expected ${expectedNodeId}`);
  const input = buildNodeSignatureInput(decoded.kind, decoded.documentBytes);
  if (!verifyEd25519(decoded.document.publisherPublicKey, input, decoded.signature)) throw streamSeedError(ERROR_CODES.SIGNATURE_MISMATCH, "Node signature verification failed");
  return createVerifiedNode(decoded.kind, decoded.document, decoded.documentBytes, decoded.signature, seedHash, decoded.mediaContainer, decoded.mediaBlocks, data);
}

async function buildNode(
  kind: 2 | 3,
  document: NodeDocument,
  mediaContainer: Uint8Array | undefined,
  mediaBlocks: Uint8Array[] | undefined,
  signer: NodeSigner,
  signal?: AbortSignal
): Promise<BuiltNode> {
  if (!signer || typeof signer.publicKey !== "function" || typeof signer.signNode !== "function") throw streamSeedError(ERROR_CODES.SIGNER_FAILURE, "invalid NodeSigner");
  const signerKey = signer.publicKey();
  if (!bytesEqual(signerKey, document.publisherPublicKey)) throw streamSeedError(ERROR_CODES.PUBLISHER_KEY_MISMATCH, "NodeFields key does not match signer key");
  const documentBytes = encodeNodeDocument(document);
  let signature: Uint8Array;
  try {
    signature = await awaitWithAbort(signer.signNode({ kind, document: cloneDocument(document) }, signal), signal);
  } catch (error) {
    if (signal?.aborted || isAbortError(error)) throw streamSeedError(ERROR_CODES.CANCELLED, "Node signing was aborted", error);
    if (error instanceof StreamSeedError) throw error;
    throw streamSeedError(ERROR_CODES.SIGNER_FAILURE, "Node signer failed", error);
  }
  checkAbort(signal);
  if (!(signature instanceof Uint8Array) || signature.length !== 64 || !isValidSignatureEncoding(signature)) {
    throw streamSeedError(ERROR_CODES.INVALID_SIGNATURE_ENCODING, "Node signer returned invalid signature encoding");
  }
  const signatureCopy = newSignature(signature);
  const signingInput = buildNodeSignatureInput(kind, documentBytes);
  if (!verifyEd25519(signerKey, signingInput, signatureCopy)) throw streamSeedError(ERROR_CODES.SIGNATURE_MISMATCH, "Node signer returned a signature that does not verify");
  const value = createDecodedNode(kind, document, documentBytes, signatureCopy, document.payloadHash, mediaContainer, mediaBlocks, new Uint8Array());
  const objectBytes = encodeNode(value);
  const seedHash = await masterSeedHash(objectBytes, signal);
  checkAbort(signal);
  return createDecodedNode(kind, document, documentBytes, signatureCopy, seedHash, mediaContainer, mediaBlocks, objectBytes);
}

function encodeNodeValue(kind: 2 | 3, document: NodeDocument, signature: Uint8Array, mediaContainer: Uint8Array | undefined): Uint8Array {
  const documentBytes = encodeNodeDocument(document);
  if (signature.length !== 64 || !isValidSignatureEncoding(signature)) throw streamSeedError(ERROR_CODES.INVALID_SIGNATURE_ENCODING, "invalid Node signature");
  const output = new CBOREncoder();
  if (kind === KIND_DATA_NODE) {
    if (mediaContainer === undefined || mediaContainer.length === 0 || mediaContainer.length > MAX_MEDIA_CONTAINER_BYTES) throw streamSeedError(ERROR_CODES.INVALID_LENGTH, "invalid DATA media container");
    if (BigInt(mediaContainer.length) !== document.payloadSize) throw streamSeedError(ERROR_CODES.INVALID_LENGTH, "media container size mismatch");
    if (!bytesEqual(sha256(mediaContainer), document.payloadHash)) throw streamSeedError(ERROR_CODES.PAYLOAD_HASH_MISMATCH, "media container hash mismatch");
    output.array(DATA_NODE_ARRAY_LENGTH);
    output.uint(BigInt(WIRE_VERSION));
    output.uint(BigInt(KIND_DATA_NODE));
    output.bytes(documentBytes);
    output.bytes(signature);
    output.bytes(mediaContainer);
  } else {
    if (document.payloadSize !== 0n || !bytesEqual(document.payloadHash, emptyPayloadHash())) throw streamSeedError(ERROR_CODES.INVALID_LENGTH, "invalid END payload declaration");
    output.array(END_NODE_ARRAY_LENGTH);
    output.uint(BigInt(WIRE_VERSION));
    output.uint(BigInt(KIND_END_NODE));
    output.bytes(documentBytes);
    output.bytes(signature);
  }
  return output.finish();
}

function cloneDocument(document: NodeDocument): NodeDocument {
  return {
    streamId: copyBytes(document.streamId),
    nodeId: document.nodeId,
    publisherPublicKey: copyBytes(document.publisherPublicKey),
    payloadSize: document.payloadSize,
    payloadHash: copyBytes(document.payloadHash),
    refs: document.refs.map((ref) => ({ nodeId: ref.nodeId, seedHash: copyBytes(ref.seedHash) }))
  };
}

function checkAbort(signal?: AbortSignal): void {
  if (signal?.aborted) throw streamSeedError(ERROR_CODES.CANCELLED, "operation was aborted");
}

function isAbortError(error: unknown): boolean {
  return typeof DOMException !== "undefined" && error instanceof DOMException && error.name === "AbortError";
}
