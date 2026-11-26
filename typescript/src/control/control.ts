import { sha256 } from "../protocol/hash.js";
import { CHANNEL_PUBLIC_KEY_SIZE } from "../protocol/constants.js";
import {
  assertNodeID,
  bytesEqual,
  copyBytes,
  newChannelPublicKey,
  newDigest,
  type ChannelPublicKey,
  type Digest,
  type NodeID
} from "../protocol/ids.js";
import { CBORDecoder, CBOREncoder } from "../internal/cbor-codec.js";
import { awaitWithAbort } from "../internal/abort.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";

export const CONTROL_PROTOCOL_ID = "/streamseed/control/1.0.0";
export const MAX_CONTROL_MESSAGE_BYTES = 64 * 1024;
export const CONTROL_SIGNATURE_DOMAIN = "streamseed/control-signature";

const QUOTE_DOMAIN = "streamseed/program-quote";
const REQUEST_DOMAIN = "streamseed/node-request";
const ERROR_DOMAIN = "streamseed/control-error";

export const CONTROL_KIND_PROGRAM_QUOTE = 1;
export const CONTROL_KIND_NODE_REQUEST = 2;
export const CONTROL_KIND_CONTROL_ERROR = 3;
export type ControlKind = 1 | 2 | 3;

export const CONTROL_ERROR_CODES = {
  UNSUPPORTED_VERSION: "UNSUPPORTED_VERSION",
  MALFORMED_CONTROL: "MALFORMED_CONTROL",
  UNSUPPORTED_MESSAGE_KIND: "UNSUPPORTED_MESSAGE_KIND",
  INVALID_SIGNATURE: "INVALID_SIGNATURE",
  IDENTITY_MISMATCH: "IDENTITY_MISMATCH",
  INVALID_BODY: "INVALID_BODY",
  QUOTE_EXPIRED: "QUOTE_EXPIRED",
  REQUEST_BINDING_MISMATCH: "REQUEST_BINDING_MISMATCH",
  PROGRAM_NOT_FOUND: "PROGRAM_NOT_FOUND",
  PROGRAM_UNVERIFIED: "PROGRAM_UNVERIFIED",
  NODE_NOT_IN_PROGRAM: "NODE_NOT_IN_PROGRAM",
  CONTENT_UNAVAILABLE: "CONTENT_UNAVAILABLE",
  PRICE_MISMATCH: "PRICE_MISMATCH",
  ARCHIVE_INCOMPLETE: "ARCHIVE_INCOMPLETE",
  SEQUENCE_CONFLICT: "SEQUENCE_CONFLICT",
  RATE_LIMITED: "RATE_LIMITED",
  INTERNAL: "INTERNAL"
} as const;
export type ControlErrorCode = (typeof CONTROL_ERROR_CODES)[keyof typeof CONTROL_ERROR_CODES];

export class ControlProtocolError extends Error {
  readonly code: string;
  constructor(code: string, message?: string, options?: { cause?: unknown }) {
    super(message ?? code, options);
    this.name = "ControlProtocolError";
    this.code = code;
  }
}

function controlError(code: string, message?: string, cause?: unknown): ControlProtocolError {
  return cause === undefined ? new ControlProtocolError(code, message) : new ControlProtocolError(code, message, { cause });
}

export interface ControlSigner {
  publicKey(): ChannelPublicKey;
  signDigest(digest: Uint8Array, signal?: AbortSignal): Promise<Uint8Array>;
}

export interface ProgramQuoteBody {
  programSeedHash: Digest;
  buyerPublicKey: ChannelPublicKey;
  sellerPublicKey: ChannelPublicKey;
  demandId: Uint8Array;
  demandDigest: Digest;
  expiresAtMs: bigint;
  fullBlockPriceSatoshis: bigint;
  hasEnd: boolean;
  endNodeId: NodeID;
  endNodeSeedHash: Digest;
}

export interface NodeRequestBody {
  programSeedHash: Digest;
  buyerPublicKey: ChannelPublicKey;
  sellerPublicKey: ChannelPublicKey;
  demandId: Uint8Array;
  requestId: Uint8Array;
  expiresAtMs: bigint;
  quoteDigest: Digest;
  nodeId: NodeID;
  nodeSeedHash: Digest;
}

export interface ControlErrorBody {
  buyerPublicKey: ChannelPublicKey;
  sellerPublicKey: ChannelPublicKey;
  requestId: Uint8Array;
  code: ControlErrorCode;
}

const MESSAGE_TOKEN: unique symbol = Symbol("streamseed.control-message");

export class ControlMessage {
  readonly #kind: ControlKind;
  readonly #quote: ProgramQuoteBody | undefined;
  readonly #request: NodeRequestBody | undefined;
  readonly #errorBody: ControlErrorBody | undefined;
  readonly #bodyBytes: Uint8Array;
  readonly #signature: Uint8Array;
  readonly #bytes: Uint8Array;
  readonly #verified: boolean;

  /** @internal */
  constructor(
    kind: ControlKind,
    quote: ProgramQuoteBody | undefined,
    request: NodeRequestBody | undefined,
    errorBody: ControlErrorBody | undefined,
    bodyBytes: Uint8Array,
    signature: Uint8Array,
    bytes: Uint8Array,
    verified: boolean,
    token: typeof MESSAGE_TOKEN
  ) {
    if (token !== MESSAGE_TOKEN) throw new TypeError("ControlMessage must be created by the StreamSeed control codec");
    this.#kind = kind;
    this.#quote = quote === undefined ? undefined : cloneQuote(quote);
    this.#request = request === undefined ? undefined : cloneRequest(request);
    this.#errorBody = errorBody === undefined ? undefined : cloneError(errorBody);
    this.#bodyBytes = copyBytes(bodyBytes);
    this.#signature = copyBytes(signature);
    this.#bytes = copyBytes(bytes);
    this.#verified = verified;
    Object.freeze(this);
  }

  get kind(): ControlKind { return this.#kind; }
  get isVerified(): boolean { return this.#verified; }
  get bytes(): Uint8Array { return copyBytes(this.#bytes); }
  get bodyBytes(): Uint8Array { return copyBytes(this.#bodyBytes); }
  get signature(): Uint8Array { return copyBytes(this.#signature); }
  get quote(): ProgramQuoteBody | undefined { return this.#quote === undefined ? undefined : cloneQuote(this.#quote); }
  get request(): NodeRequestBody | undefined { return this.#request === undefined ? undefined : cloneRequest(this.#request); }
  get errorBody(): ControlErrorBody | undefined { return this.#errorBody === undefined ? undefined : cloneError(this.#errorBody); }
}

Object.freeze(ControlMessage.prototype);

export async function buildProgramQuote(body: ProgramQuoteBody, signer: ControlSigner, signal?: AbortSignal): Promise<ControlMessage> {
  return build(CONTROL_KIND_PROGRAM_QUOTE, encodeQuote(body), body.sellerPublicKey, signer, signal);
}

export async function buildNodeRequest(body: NodeRequestBody, signer: ControlSigner, signal?: AbortSignal): Promise<ControlMessage> {
  return build(CONTROL_KIND_NODE_REQUEST, encodeRequest(body), body.buyerPublicKey, signer, signal);
}

export async function buildControlError(body: ControlErrorBody, signer: ControlSigner, signal?: AbortSignal): Promise<ControlMessage> {
  return build(CONTROL_KIND_CONTROL_ERROR, encodeError(body), body.sellerPublicKey, signer, signal);
}

export function decodeControl(data: Uint8Array): ControlMessage {
  try {
    return decodeControlValue(data);
  } catch (error) {
    if (error instanceof ControlProtocolError) throw error;
    throw controlError("MALFORMED_CONTROL", "malformed StreamSeed control message", error);
  }
}

function decodeControlValue(data: Uint8Array): ControlMessage {
  if (data.length === 0 || data.length > MAX_CONTROL_MESSAGE_BYTES) throw controlError("MALFORMED_CONTROL", `control message size ${data.length}`);
  const snapshot = copyBytes(data);
  const input = new CBORDecoder(snapshot, BigInt(MAX_CONTROL_MESSAGE_BYTES));
  if (input.array() !== 4) throw controlError("MALFORMED_CONTROL", "control envelope must contain 4 items");
  if (input.uint() !== 1n) throw controlError("UNSUPPORTED_VERSION", "unsupported control version");
  const kindValue = input.uint();
  if (kindValue !== 1n && kindValue !== 2n && kindValue !== 3n) throw controlError("UNSUPPORTED_MESSAGE_KIND", `unsupported control kind ${kindValue}`);
  const kind = Number(kindValue) as ControlKind;
  const bodyBytes = input.bytes(MAX_CONTROL_MESSAGE_BYTES);
  const signature = input.bytes(72);
  if (signature.length < 8 || signature.length > 72) throw controlError("INVALID_SIGNATURE", `DER signature length ${signature.length}`);
  input.requireEOF();
  let quote: ProgramQuoteBody | undefined;
  let request: NodeRequestBody | undefined;
  let errorBody: ControlErrorBody | undefined;
  if (kind === CONTROL_KIND_PROGRAM_QUOTE) quote = decodeQuote(bodyBytes);
  else if (kind === CONTROL_KIND_NODE_REQUEST) request = decodeRequest(bodyBytes);
  else errorBody = decodeError(bodyBytes);
  const canonical = encodeEnvelope(kind, bodyBytes, signature);
  if (!bytesEqual(canonical, snapshot)) throw controlError("MALFORMED_CONTROL", "control message is not canonical CBOR");
  return new ControlMessage(kind, quote, request, errorBody, bodyBytes, signature, snapshot, false, MESSAGE_TOKEN);
}

export function controlSignatureInput(kind: ControlKind, exactBodyCBOR: Uint8Array): Uint8Array {
  if (kind !== CONTROL_KIND_PROGRAM_QUOTE && kind !== CONTROL_KIND_NODE_REQUEST && kind !== CONTROL_KIND_CONTROL_ERROR) {
    throw controlError("UNSUPPORTED_MESSAGE_KIND", `unsupported control kind ${kind}`);
  }
  if (exactBodyCBOR.length === 0 || exactBodyCBOR.length > MAX_CONTROL_MESSAGE_BYTES) {
    throw controlError("INVALID_BODY", `control body size ${exactBodyCBOR.length}`);
  }
  decodeControl(encodeEnvelope(kind, exactBodyCBOR, new Uint8Array(64)));
  return signatureInput(kind, exactBodyCBOR);
}

export function verifyControl(data: Uint8Array, expectedKind: ControlKind, remoteKey: Uint8Array): ControlMessage {
  const message = decodeControl(data);
  if (message.kind !== expectedKind) throw controlError("UNSUPPORTED_MESSAGE_KIND", `expected control kind ${expectedKind}, got ${message.kind}`);
  const remote = readRemoteKey(remoteKey);
  const signingKey = message.kind === CONTROL_KIND_PROGRAM_QUOTE
    ? message.quote!.sellerPublicKey
    : message.kind === CONTROL_KIND_NODE_REQUEST
      ? message.request!.buyerPublicKey
      : message.errorBody!.sellerPublicKey;
  if (!bytesEqual(signingKey, remote)) throw controlError("IDENTITY_MISMATCH", "control signing key does not match authenticated remote");
  const digest = sha256(signatureInput(message.kind, message.bodyBytes));
  let valid = false;
  try {
    valid = secp256k1.verify(message.signature, digest, signingKey, { format: "der", prehash: false, lowS: true });
  } catch {
    valid = false;
  }
  if (!valid) throw controlError("INVALID_SIGNATURE", "control signature verification failed");
  return new ControlMessage(message.kind, message.quote, message.request, message.errorBody, message.bodyBytes, message.signature, message.bytes, true, MESSAGE_TOKEN);
}

async function build(kind: ControlKind, bodyBytes: Uint8Array, signingKey: ChannelPublicKey, signer: ControlSigner, signal?: AbortSignal): Promise<ControlMessage> {
  if (signal?.aborted) throw controlError("CANCELLED", "control signing was aborted");
  if (!signer || typeof signer.publicKey !== "function" || typeof signer.signDigest !== "function") throw controlError("SIGNER_FAILURE", "invalid control signer");
  const keySnapshot = copyBytes(signingKey);
  if (!bytesEqual(signer.publicKey(), keySnapshot)) throw controlError("IDENTITY_MISMATCH", "control body key does not match signer");
  // Validate the complete body before requesting an external signature.
  decodeControl(encodeEnvelope(kind, bodyBytes, new Uint8Array(64)));
  const digest = sha256(signatureInput(kind, bodyBytes));
  let signature: Uint8Array;
  try {
    signature = await awaitWithAbort(signer.signDigest(digest, signal), signal);
  } catch (error) {
    if (signal?.aborted || (typeof DOMException !== "undefined" && error instanceof DOMException && error.name === "AbortError")) {
      throw controlError("CANCELLED", "control signing was aborted", error);
    }
    throw controlError("SIGNER_FAILURE", "control signer failed", error);
  }
  if (signal?.aborted) throw controlError("CANCELLED", "control signing was aborted");
  const message = decodeControl(encodeEnvelope(kind, bodyBytes, signature));
  return verifyControl(message.bytes, kind, keySnapshot);
}

function encodeEnvelope(kind: ControlKind, bodyBytes: Uint8Array, signature: Uint8Array): Uint8Array {
  const output = new CBOREncoder();
  output.array(4);
  output.uint(1n);
  output.uint(BigInt(kind));
  output.bytes(bodyBytes);
  output.bytes(signature);
  return output.finish();
}

function signatureInput(kind: ControlKind, bodyBytes: Uint8Array): Uint8Array {
  const output = new CBOREncoder();
  output.array(4);
  output.text(CONTROL_SIGNATURE_DOMAIN);
  output.uint(1n);
  output.uint(BigInt(kind));
  output.bytes(bodyBytes);
  return output.finish();
}

function encodeQuote(body: ProgramQuoteBody): Uint8Array {
  const output = new CBOREncoder();
  output.array(12);
  output.text(QUOTE_DOMAIN);
  output.uint(2n);
  output.bytes(body.programSeedHash);
  output.bytes(body.buyerPublicKey);
  output.bytes(body.sellerPublicKey);
  output.bytes(body.demandId);
  output.bytes(body.demandDigest);
  output.uint(body.expiresAtMs);
  output.uint(body.fullBlockPriceSatoshis);
  output.uint(body.hasEnd ? 1n : 0n);
  output.uint(body.endNodeId);
  output.bytes(body.endNodeSeedHash);
  return output.finish();
}

function decodeQuote(data: Uint8Array): ProgramQuoteBody {
  const input = new CBORDecoder(data, BigInt(MAX_CONTROL_MESSAGE_BYTES));
  if (input.array() !== 12) throw controlError("INVALID_BODY", "program quote body must contain 12 items");
  if (input.text(64) !== QUOTE_DOMAIN) throw controlError("INVALID_BODY", "unexpected program quote domain");
  if (input.uint() !== 2n) throw controlError("INVALID_BODY", "program quote type must be stream");
  const body: ProgramQuoteBody = {
    programSeedHash: readDigest(input),
    buyerPublicKey: readChannelKey(input),
    sellerPublicKey: readChannelKey(input),
    demandId: readID(input),
    demandDigest: readDigest(input),
    expiresAtMs: input.uint(),
    fullBlockPriceSatoshis: input.uint(),
    hasEnd: false,
    endNodeId: 0n,
    endNodeSeedHash: newDigest(new Uint8Array(32))
  };
  const hasEnd = input.uint();
  if (hasEnd !== 0n && hasEnd !== 1n) throw controlError("INVALID_BODY", "hasEnd must be 0 or 1");
  body.hasEnd = hasEnd === 1n;
  body.endNodeId = input.uint();
  assertNodeID(body.endNodeId);
  body.endNodeSeedHash = readDigest(input);
  input.requireEOF();
  if (!body.hasEnd && (body.endNodeId !== 0n || !bytesEqual(body.endNodeSeedHash, new Uint8Array(32)))) {
    throw controlError("INVALID_BODY", "non-archive quote END fields must be zero");
  }
  if (!bytesEqual(encodeQuote(body), data)) throw controlError("MALFORMED_CONTROL", "program quote body is not canonical CBOR");
  return body;
}

function encodeRequest(body: NodeRequestBody): Uint8Array {
  const output = new CBOREncoder();
  output.array(10);
  output.text(REQUEST_DOMAIN);
  output.bytes(body.programSeedHash);
  output.bytes(body.buyerPublicKey);
  output.bytes(body.sellerPublicKey);
  output.bytes(body.demandId);
  output.bytes(body.requestId);
  output.uint(body.expiresAtMs);
  output.bytes(body.quoteDigest);
  output.uint(body.nodeId);
  output.bytes(body.nodeSeedHash);
  return output.finish();
}

function decodeRequest(data: Uint8Array): NodeRequestBody {
  const input = new CBORDecoder(data, BigInt(MAX_CONTROL_MESSAGE_BYTES));
  if (input.array() !== 10) throw controlError("INVALID_BODY", "node request body must contain 10 items");
  if (input.text(64) !== REQUEST_DOMAIN) throw controlError("INVALID_BODY", "unexpected node request domain");
  const body: NodeRequestBody = {
    programSeedHash: readDigest(input),
    buyerPublicKey: readChannelKey(input),
    sellerPublicKey: readChannelKey(input),
    demandId: readID(input),
    requestId: readID(input),
    expiresAtMs: input.uint(),
    quoteDigest: readDigest(input),
    nodeId: 0n,
    nodeSeedHash: newDigest(new Uint8Array(32))
  };
  body.nodeId = input.uint();
  assertNodeID(body.nodeId);
  body.nodeSeedHash = readDigest(input);
  input.requireEOF();
  if (!bytesEqual(encodeRequest(body), data)) throw controlError("MALFORMED_CONTROL", "node request body is not canonical CBOR");
  return body;
}

function encodeError(body: ControlErrorBody): Uint8Array {
  const output = new CBOREncoder();
  output.array(5);
  output.text(ERROR_DOMAIN);
  output.bytes(body.buyerPublicKey);
  output.bytes(body.sellerPublicKey);
  output.bytes(body.requestId);
  output.text(body.code);
  return output.finish();
}

function decodeError(data: Uint8Array): ControlErrorBody {
  const input = new CBORDecoder(data, BigInt(MAX_CONTROL_MESSAGE_BYTES));
  if (input.array() !== 5) throw controlError("INVALID_BODY", "control error body must contain 5 items");
  if (input.text(64) !== ERROR_DOMAIN) throw controlError("INVALID_BODY", "unexpected control error domain");
  const body: ControlErrorBody = {
    buyerPublicKey: readChannelKey(input),
    sellerPublicKey: readChannelKey(input),
    requestId: readID(input),
    code: "INTERNAL"
  };
  const code = input.text(64);
  if (!(Object.values(CONTROL_ERROR_CODES) as string[]).includes(code)) throw controlError("INVALID_BODY", `unknown control error code ${code}`);
  body.code = code as ControlErrorCode;
  input.requireEOF();
  if (!bytesEqual(encodeError(body), data)) throw controlError("MALFORMED_CONTROL", "control error body is not canonical CBOR");
  return body;
}

function readDigest(input: CBORDecoder): Digest {
  const value = input.bytes(32);
  if (value.length !== 32) throw controlError("INVALID_BODY", "digest must be 32 bytes");
  return newDigest(value);
}

function readChannelKey(input: CBORDecoder): ChannelPublicKey {
  const value = input.bytes(CHANNEL_PUBLIC_KEY_SIZE);
  try {
    return newChannelPublicKey(value);
  } catch (error) {
    throw controlError("INVALID_BODY", "invalid Channel public key", error);
  }
}

function readRemoteKey(value: Uint8Array): ChannelPublicKey {
  try {
    return newChannelPublicKey(value);
  } catch (error) {
    throw controlError("IDENTITY_MISMATCH", "invalid authenticated remote key", error);
  }
}

function readID(input: CBORDecoder): Uint8Array {
  const value = input.bytes(32);
  if (value.length !== 32) throw controlError("INVALID_BODY", "ID must be 32 bytes");
  return value;
}

function cloneQuote(body: ProgramQuoteBody): ProgramQuoteBody {
  return {
    programSeedHash: copyBytes(body.programSeedHash),
    buyerPublicKey: copyBytes(body.buyerPublicKey),
    sellerPublicKey: copyBytes(body.sellerPublicKey),
    demandId: copyBytes(body.demandId),
    demandDigest: copyBytes(body.demandDigest),
    expiresAtMs: body.expiresAtMs,
    fullBlockPriceSatoshis: body.fullBlockPriceSatoshis,
    hasEnd: body.hasEnd,
    endNodeId: body.endNodeId,
    endNodeSeedHash: copyBytes(body.endNodeSeedHash)
  };
}

function cloneRequest(body: NodeRequestBody): NodeRequestBody {
  return {
    programSeedHash: copyBytes(body.programSeedHash),
    buyerPublicKey: copyBytes(body.buyerPublicKey),
    sellerPublicKey: copyBytes(body.sellerPublicKey),
    demandId: copyBytes(body.demandId),
    requestId: copyBytes(body.requestId),
    expiresAtMs: body.expiresAtMs,
    quoteDigest: copyBytes(body.quoteDigest),
    nodeId: body.nodeId,
    nodeSeedHash: copyBytes(body.nodeSeedHash)
  };
}

function cloneError(body: ControlErrorBody): ControlErrorBody {
  return {
    buyerPublicKey: copyBytes(body.buyerPublicKey),
    sellerPublicKey: copyBytes(body.sellerPublicKey),
    requestId: copyBytes(body.requestId),
    code: body.code
  };
}
