import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import {
  CONTROL_ERROR_CODES,
  CONTROL_KIND_CONTROL_ERROR,
  CONTROL_KIND_NODE_REQUEST,
  CONTROL_KIND_PROGRAM_QUOTE,
  CONTROL_PROTOCOL_ID,
  CONTROL_SIGNATURE_DOMAIN,
  MAX_CONTROL_MESSAGE_BYTES,
  ControlMessage,
  ControlProtocolError,
  buildControlError,
  buildNodeRequest,
  buildProgramQuote,
  bytesToHex,
  controlSignatureInput,
  decodeControl,
  newChannelPublicKey,
  newDigest,
  sha256,
  verifyControl
} from "../src/index.js";
import type {
  ChannelPublicKey,
  ControlErrorBody,
  ControlErrorCode,
  ControlKind,
  ControlSigner,
  NodeRequestBody,
  ProgramQuoteBody
} from "../src/index.js";
import { CBORDecoder, CBOREncoder } from "../src/internal/cbor-codec.js";

interface ControlVector {
  kind: ControlKind;
  body_cbor: string;
  signature_input: string;
  signature: string;
  cbor: string;
}

interface ControlVectorFile {
  version: number;
  seller_private_key: string;
  buyer_private_key: string;
  messages: ControlVector[];
}

const vectors = JSON.parse(
  readFileSync(new URL("../../../testdata/v1/control-vectors.json", import.meta.url), "utf8")
) as ControlVectorFile;
const DER_LOW_S = { format: "der", lowS: true, prehash: false } as const;
const SECP256K1_ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const BODY_DOMAINS: Record<ControlKind, string> = {
  [CONTROL_KIND_PROGRAM_QUOTE]: "streamseed/program-quote",
  [CONTROL_KIND_NODE_REQUEST]: "streamseed/node-request",
  [CONTROL_KIND_CONTROL_ERROR]: "streamseed/control-error"
};

function hex(value: string): Uint8Array {
  assert.equal(value.length % 2, 0, "hex vector must contain whole bytes");
  const output = new Uint8Array(value.length / 2);
  for (let index = 0; index < output.length; index += 1) {
    output[index] = Number.parseInt(value.slice(index * 2, index * 2 + 2), 16);
  }
  return output;
}

function concatBytes(...values: readonly Uint8Array[]): Uint8Array {
  const output = new Uint8Array(values.reduce((length, value) => length + value.length, 0));
  let offset = 0;
  for (const value of values) {
    output.set(value, offset);
    offset += value.length;
  }
  return output;
}

function findBytes(haystack: Uint8Array, needle: Uint8Array): number {
  outer: for (let index = 0; index <= haystack.length - needle.length; index += 1) {
    for (let offset = 0; offset < needle.length; offset += 1) {
      if (haystack[index + offset] !== needle[offset]) continue outer;
    }
    return index;
  }
  return -1;
}

function replaceBytes(value: Uint8Array, needle: Uint8Array, replacement: Uint8Array): Uint8Array {
  const index = findBytes(value, needle);
  assert.notEqual(index, -1, `test replacement ${bytesToHex(needle)} not found`);
  const output = value.slice();
  output.set(replacement, index);
  return output;
}

function hasCode(code: string): (error: unknown) => boolean {
  return (error: unknown) => error instanceof ControlProtocolError && error.code === code;
}

function withTimeout<T>(promise: Promise<T>, label: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`${label} timed out`)), 1000);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (error: unknown) => {
        clearTimeout(timer);
        reject(error);
      }
    );
  });
}

class VectorSigner implements ControlSigner {
  readonly secretKey: Uint8Array;
  readonly #publicKey: ChannelPublicKey;
  readonly digests: Uint8Array[] = [];
  calls = 0;

  constructor(seedHex: string) {
    this.secretKey = hex(seedHex);
    this.#publicKey = newChannelPublicKey(secp256k1.getPublicKey(this.secretKey, true));
  }

  publicKey(): ChannelPublicKey {
    return newChannelPublicKey(this.#publicKey);
  }

  async signDigest(digest: Uint8Array, _signal?: AbortSignal): Promise<Uint8Array> {
    this.calls += 1;
    this.digests.push(digest.slice());
    return secp256k1.sign(digest, this.secretKey, DER_LOW_S);
  }
}

function signerFor(kind: ControlKind): VectorSigner {
  return new VectorSigner(kind === CONTROL_KIND_NODE_REQUEST ? vectors.buyer_private_key : vectors.seller_private_key);
}

function bodyOf(message: ControlMessage): ProgramQuoteBody | NodeRequestBody | ControlErrorBody {
  switch (message.kind) {
    case CONTROL_KIND_PROGRAM_QUOTE:
      return message.quote!;
    case CONTROL_KIND_NODE_REQUEST:
      return message.request!;
    case CONTROL_KIND_CONTROL_ERROR:
      return message.errorBody!;
  }
}

async function buildBody(
  kind: ControlKind,
  body: ProgramQuoteBody | NodeRequestBody | ControlErrorBody,
  signer: ControlSigner,
  signal?: AbortSignal
): Promise<ControlMessage> {
  switch (kind) {
    case CONTROL_KIND_PROGRAM_QUOTE:
      return buildProgramQuote(body as ProgramQuoteBody, signer, signal);
    case CONTROL_KIND_NODE_REQUEST:
      return buildNodeRequest(body as NodeRequestBody, signer, signal);
    case CONTROL_KIND_CONTROL_ERROR:
      return buildControlError(body as ControlErrorBody, signer, signal);
  }
}

function encodeEnvelope(kind: number, body: Uint8Array, signature: Uint8Array): Uint8Array {
  const output = new CBOREncoder();
  output.array(4);
  output.uint(1n);
  output.uint(BigInt(kind));
  output.bytes(body);
  output.bytes(signature);
  return output.finish();
}

function splitEnvelope(data: Uint8Array): { kind: ControlKind; body: Uint8Array; signature: Uint8Array } {
  const input = new CBORDecoder(data, BigInt(MAX_CONTROL_MESSAGE_BYTES));
  assert.equal(input.array(), 4);
  assert.equal(input.uint(), 1n);
  const kind = Number(input.uint()) as ControlKind;
  const body = input.bytes(MAX_CONTROL_MESSAGE_BYTES);
  const signature = input.bytes(72);
  input.requireEOF();
  return { kind, body, signature };
}

function signatureInputFor(kind: ControlKind, body: Uint8Array): Uint8Array {
  const output = new CBOREncoder();
  output.array(4);
  output.text(CONTROL_SIGNATURE_DOMAIN);
  output.uint(1n);
  output.uint(BigInt(kind));
  output.bytes(body);
  return output.finish();
}

function encodeErrorBody(body: ControlErrorBody, code: string): Uint8Array {
  const output = new CBOREncoder();
  output.array(5);
  output.text(BODY_DOMAINS[CONTROL_KIND_CONTROL_ERROR]);
  output.bytes(body.buyerPublicKey);
  output.bytes(body.sellerPublicKey);
  output.bytes(body.requestId);
  output.text(code);
  return output.finish();
}

test("control shared vectors rebuild exact CBOR, signature input and DER", async () => {
  assert.equal(vectors.version, 1);
  assert.equal(vectors.messages.length, 3);
  assert.equal(CONTROL_PROTOCOL_ID, "/streamseed/control/1.0.0");

  for (const vector of vectors.messages) {
    const expectedCBOR = hex(vector.cbor);
    const expectedBody = hex(vector.body_cbor);
    const expectedInput = hex(vector.signature_input);
    const expectedSignature = hex(vector.signature);
    const signer = signerFor(vector.kind);

    const decoded = decodeControl(expectedCBOR);
    assert.equal(decoded.kind, vector.kind);
    assert.equal(decoded.isVerified, false);
    assert.deepEqual(decoded.bodyBytes, expectedBody);
    assert.deepEqual(decoded.signature, expectedSignature);
    assert.deepEqual(signatureInputFor(vector.kind, expectedBody), expectedInput);
    assert.deepEqual(controlSignatureInput(vector.kind, expectedBody), expectedInput);

    const digest = sha256(expectedInput);
    const directSignature = secp256k1.sign(digest, signer.secretKey, DER_LOW_S);
    assert.equal(bytesToHex(directSignature), vector.signature, `kind ${vector.kind} noble signature`);
    const parsed = secp256k1.Signature.fromBytes(expectedSignature, "der");
    assert.equal(parsed.hasHighS(), false, `kind ${vector.kind} must be low-S`);
    assert.equal(bytesToHex(parsed.toBytes("der")), vector.signature, `kind ${vector.kind} must be canonical DER`);

    const built = await buildBody(vector.kind, bodyOf(decoded), signer);
    assert.equal(built.kind, vector.kind);
    assert.equal(built.isVerified, true);
    assert.equal(bytesToHex(built.bytes), vector.cbor, `kind ${vector.kind} exact CBOR`);
    assert.equal(bytesToHex(built.bodyBytes), vector.body_cbor, `kind ${vector.kind} exact body`);
    assert.equal(bytesToHex(built.signature), vector.signature, `kind ${vector.kind} exact signature`);
    assert.deepEqual(bodyOf(built), bodyOf(decoded));
    assert.equal(signer.calls, 1);
    assert.deepEqual(signer.digests[0], digest, "builder must sign SHA-256(signature input)");

    const verified = verifyControl(expectedCBOR, vector.kind, signer.publicKey());
    assert.equal(verified.isVerified, true);
    assert.deepEqual(verified.bytes, expectedCBOR);
    assert.deepEqual(bodyOf(verified), bodyOf(decoded));
  }
});

test("control binds buyer/seller identity and message kind", async () => {
  for (const vector of vectors.messages) {
    const data = hex(vector.cbor);
    const decoded = decodeControl(data);
    const wrongSigner = vector.kind === CONTROL_KIND_NODE_REQUEST
      ? new VectorSigner(vectors.seller_private_key)
      : new VectorSigner(vectors.buyer_private_key);

    await assert.rejects(
      () => buildBody(vector.kind, bodyOf(decoded), wrongSigner),
      hasCode(CONTROL_ERROR_CODES.IDENTITY_MISMATCH),
      `kind ${vector.kind} body/signer identity`
    );
    assert.equal(wrongSigner.calls, 0, "identity-mismatched signer must not be called");
    assert.throws(
      () => verifyControl(data, vector.kind, wrongSigner.publicKey()),
      hasCode(CONTROL_ERROR_CODES.IDENTITY_MISMATCH),
      `kind ${vector.kind} authenticated remote identity`
    );

    const wrongKind = vector.kind === CONTROL_KIND_PROGRAM_QUOTE ? CONTROL_KIND_NODE_REQUEST : CONTROL_KIND_PROGRAM_QUOTE;
    assert.throws(
      () => verifyControl(data, wrongKind, signerFor(vector.kind).publicKey()),
      hasCode(CONTROL_ERROR_CODES.UNSUPPORTED_MESSAGE_KIND)
    );
  }

  const first = vectors.messages[0]!;
  const { body, signature } = splitEnvelope(hex(first.cbor));
  assert.throws(
    () => decodeControl(encodeEnvelope(99, body, signature)),
    hasCode(CONTROL_ERROR_CODES.UNSUPPORTED_MESSAGE_KIND)
  );
  const unsupportedVersion = hex(first.cbor);
  unsupportedVersion[1] = 2;
  assert.throws(
    () => decodeControl(unsupportedVersion),
    hasCode(CONTROL_ERROR_CODES.UNSUPPORTED_VERSION)
  );
});

test("control rejects non-canonical CBOR, wrong arrays, domains and error codes", async () => {
  for (const vector of vectors.messages) {
    const data = hex(vector.cbor);
    const { body, signature } = splitEnvelope(data);

    const nonCanonicalVersion = concatBytes(Uint8Array.of(0x84, 0x18, 0x01), data.slice(3));
    assert.throws(() => decodeControl(nonCanonicalVersion), hasCode(CONTROL_ERROR_CODES.MALFORMED_CONTROL));
    const indefinite = concatBytes(Uint8Array.of(0x9f), data.slice(1), Uint8Array.of(0xff));
    assert.throws(() => decodeControl(indefinite), hasCode(CONTROL_ERROR_CODES.MALFORMED_CONTROL));
    assert.throws(
      () => decodeControl(concatBytes(data, Uint8Array.of(0))),
      hasCode(CONTROL_ERROR_CODES.MALFORMED_CONTROL)
    );

    for (const length of [3, 5]) {
      const output = new CBOREncoder();
      output.array(length);
      output.uint(1n);
      output.uint(BigInt(vector.kind));
      output.bytes(body);
      output.bytes(signature);
      if (length === 5) output.uint(0n);
      assert.throws(
        () => decodeControl(output.finish()),
        hasCode(CONTROL_ERROR_CODES.MALFORMED_CONTROL),
        `envelope array length ${length}`
      );
    }

    const arrayLength = body[0]! & 0x1f;
    const nonCanonicalBody = concatBytes(Uint8Array.of(0x98, arrayLength), body.slice(1));
    assert.throws(
      () => decodeControl(encodeEnvelope(vector.kind, nonCanonicalBody, signature)),
      hasCode(CONTROL_ERROR_CODES.MALFORMED_CONTROL)
    );
    const wrongArrayBody = body.slice();
    wrongArrayBody[0] = 0x80 | (arrayLength - 1);
    assert.throws(
      () => decodeControl(encodeEnvelope(vector.kind, wrongArrayBody, signature)),
      hasCode(CONTROL_ERROR_CODES.INVALID_BODY)
    );

    const domain = new TextEncoder().encode(BODY_DOMAINS[vector.kind]);
    const wrongDomain = domain.slice();
    wrongDomain[wrongDomain.length - 1]! ^= 1;
    const wrongDomainBody = replaceBytes(body, domain, wrongDomain);
    assert.throws(
      () => decodeControl(encodeEnvelope(vector.kind, wrongDomainBody, signature)),
      hasCode(CONTROL_ERROR_CODES.INVALID_BODY)
    );
  }

  const errorVector = vectors.messages[2]!;
  const errorMessage = decodeControl(hex(errorVector.cbor));
  const invalidWireBody = encodeErrorBody(errorMessage.errorBody!, "SIGNER_FAILURE");
  assert.throws(
    () => decodeControl(encodeEnvelope(CONTROL_KIND_CONTROL_ERROR, invalidWireBody, errorMessage.signature)),
    hasCode(CONTROL_ERROR_CODES.INVALID_BODY)
  );
  await assert.rejects(
    () => buildControlError(
      { ...errorMessage.errorBody!, code: "SIGNER_FAILURE" as ControlErrorCode },
      signerFor(CONTROL_KIND_CONTROL_ERROR)
    ),
    hasCode(CONTROL_ERROR_CODES.INVALID_BODY)
  );
});

test("control rejects body/signature tampering, high-S and non-canonical DER", async () => {
  for (const vector of vectors.messages) {
    const data = hex(vector.cbor);
    const { body, signature } = splitEnvelope(data);
    const remoteKey = signerFor(vector.kind).publicKey();

    const tamperedBody = body.slice();
    if (vector.kind === CONTROL_KIND_CONTROL_ERROR) {
      const codeOffset = findBytes(tamperedBody, new TextEncoder().encode("CONTENT_UNAVAILABLE"));
      assert.ok(codeOffset >= 2, "control error code must be present in vector body");
      tamperedBody[codeOffset - 2]! ^= 1; // Last RequestID byte; codeOffset-1 is the text header.
    } else {
      tamperedBody[tamperedBody.length - 1]! ^= 1;
    }
    const tamperedMessage = encodeEnvelope(vector.kind, tamperedBody, signature);
    assert.doesNotThrow(() => decodeControl(tamperedMessage), "tampered body must remain structurally decodable");
    assert.throws(
      () => verifyControl(tamperedMessage, vector.kind, remoteKey),
      hasCode(CONTROL_ERROR_CODES.INVALID_SIGNATURE)
    );

    const tamperedSignature = signature.slice();
    tamperedSignature[tamperedSignature.length - 1]! ^= 1;
    assert.throws(
      () => verifyControl(encodeEnvelope(vector.kind, body, tamperedSignature), vector.kind, remoteKey),
      hasCode(CONTROL_ERROR_CODES.INVALID_SIGNATURE)
    );
  }

  const first = vectors.messages[0]!;
  const { body, signature } = splitEnvelope(hex(first.cbor));
  const remoteKey = signerFor(first.kind).publicKey();
  const digest = sha256(signatureInputFor(first.kind, body));
  const parsed = secp256k1.Signature.fromBytes(signature, "der");
  const highSignature = new secp256k1.Signature(parsed.r, SECP256K1_ORDER - parsed.s).toBytes("der");
  assert.equal(
    secp256k1.verify(highSignature, digest, remoteKey, { format: "der", prehash: false, lowS: false }),
    true,
    "high-S fixture must be mathematically valid"
  );
  assert.throws(
    () => verifyControl(encodeEnvelope(first.kind, body, highSignature), first.kind, remoteKey),
    hasCode(CONTROL_ERROR_CODES.INVALID_SIGNATURE)
  );

  const nonCanonicalDER = hex("300702020001020101");
  assert.throws(
    () => verifyControl(encodeEnvelope(first.kind, body, nonCanonicalDER), first.kind, remoteKey),
    hasCode(CONTROL_ERROR_CODES.INVALID_SIGNATURE)
  );
});

test("non-archive quotes reject non-zero END fields", async () => {
  const quote = decodeControl(hex(vectors.messages[0]!.cbor)).quote!;
  assert.equal(quote.hasEnd, true);
  assert.notEqual(quote.endNodeId, 0n);
  assert.notEqual(bytesToHex(quote.endNodeSeedHash), bytesToHex(new Uint8Array(32)));
  const signer = signerFor(CONTROL_KIND_PROGRAM_QUOTE);

  for (const candidate of [
    { ...quote, hasEnd: false },
    { ...quote, hasEnd: false, endNodeId: 0n },
    { ...quote, hasEnd: false, endNodeSeedHash: newDigest(new Uint8Array(32)) }
  ]) {
    const calls = signer.calls;
    await assert.rejects(
      () => buildProgramQuote(candidate, signer),
      hasCode(CONTROL_ERROR_CODES.INVALID_BODY)
    );
    assert.equal(signer.calls, calls, "invalid archive quote must not reach signer");
  }
});

test("control build propagates AbortSignal cancellation to an asynchronous signer", async () => {
  const quote = decodeControl(hex(vectors.messages[0]!.cbor)).quote!;
  const signer = signerFor(CONTROL_KIND_PROGRAM_QUOTE);
  const preCancelled = new AbortController();
  preCancelled.abort();
  const calls = signer.calls;
  await assert.rejects(
    () => buildProgramQuote(quote, signer, preCancelled.signal),
    hasCode("CANCELLED")
  );
  assert.equal(signer.calls, calls, "pre-cancelled build must not reach signer");

  let signerStarted!: () => void;
  const started = new Promise<void>((resolve) => { signerStarted = resolve; });
  let pendingCalls = 0;
  const pendingSigner: ControlSigner = {
    publicKey: () => signer.publicKey(),
    signDigest(): Promise<Uint8Array> {
      pendingCalls += 1;
      signerStarted();
      return new Promise<Uint8Array>(() => undefined);
    }
  };
  const controller = new AbortController();
  const pending = buildProgramQuote(quote, pendingSigner, controller.signal);
  await started;
  controller.abort();
  await assert.rejects(
    () => withTimeout(pending, "pending control signer"),
    hasCode("CANCELLED")
  );
  assert.equal(pendingCalls, 1);
});

test("control build snapshots caller input and signer digest across await", async () => {
  const expected = await buildProgramQuote(
    decodeControl(hex(vectors.messages[0]!.cbor)).quote!,
    signerFor(CONTROL_KIND_PROGRAM_QUOTE)
  );
  const mutable = expected.quote!;
  const signer = signerFor(CONTROL_KIND_PROGRAM_QUOTE);
  let releaseSigner!: () => void;
  const gate = new Promise<void>((resolve) => { releaseSigner = resolve; });
  let signerStarted!: () => void;
  const started = new Promise<void>((resolve) => { signerStarted = resolve; });
  let receivedDigest: Uint8Array | undefined;
  const gatedSigner: ControlSigner = {
    publicKey: () => signer.publicKey(),
    async signDigest(digest: Uint8Array, _signal?: AbortSignal): Promise<Uint8Array> {
      receivedDigest = digest.slice();
      signerStarted();
      await gate;
      digest.fill(0);
      return secp256k1.sign(receivedDigest!, signer.secretKey, DER_LOW_S);
    }
  };

  const pending = buildProgramQuote(mutable, gatedSigner);
  await started;
  mutable.programSeedHash.fill(0);
  mutable.buyerPublicKey.fill(0);
  mutable.sellerPublicKey.fill(0);
  mutable.demandId.fill(0);
  mutable.demandDigest.fill(0);
  mutable.endNodeSeedHash.fill(0);
  mutable.expiresAtMs = 0n;
  mutable.fullBlockPriceSatoshis = 0n;
  mutable.hasEnd = false;
  mutable.endNodeId = 0n;
  releaseSigner();

  const built = await pending;
  assert.deepEqual(receivedDigest, sha256(signatureInputFor(expected.kind, expected.bodyBytes)));
  assert.deepEqual(built.bytes, expected.bytes);
  assert.deepEqual(built.bodyBytes, expected.bodyBytes);
  assert.deepEqual(built.signature, expected.signature);
});

test("control message bytes and decoded bodies are defensive copies", async () => {
  for (const vector of vectors.messages) {
    const message = await buildBody(vector.kind, bodyOf(decodeControl(hex(vector.cbor))), signerFor(vector.kind));
    const expectedBytes = message.bytes;
    const expectedBodyBytes = message.bodyBytes;
    const expectedSignature = message.signature;
    const expectedBody = bodyOf(message);

    const exposedBytes = message.bytes;
    const exposedBodyBytes = message.bodyBytes;
    const exposedSignature = message.signature;
    exposedBytes.fill(0);
    exposedBodyBytes.fill(0);
    exposedSignature.fill(0);

    if (message.kind === CONTROL_KIND_PROGRAM_QUOTE) {
      const quote = message.quote!;
      quote.programSeedHash.fill(0);
      quote.buyerPublicKey.fill(0);
      quote.sellerPublicKey.fill(0);
      quote.demandId.fill(0);
      quote.demandDigest.fill(0);
      quote.endNodeSeedHash.fill(0);
      quote.hasEnd = false;
      quote.endNodeId = 0n;
    } else if (message.kind === CONTROL_KIND_NODE_REQUEST) {
      const request = message.request!;
      request.programSeedHash.fill(0);
      request.buyerPublicKey.fill(0);
      request.sellerPublicKey.fill(0);
      request.demandId.fill(0);
      request.requestId.fill(0);
      request.quoteDigest.fill(0);
      request.nodeSeedHash.fill(0);
      request.nodeId = 0n;
    } else {
      const errorBody = message.errorBody!;
      errorBody.buyerPublicKey.fill(0);
      errorBody.sellerPublicKey.fill(0);
      errorBody.requestId.fill(0);
      errorBody.code = CONTROL_ERROR_CODES.INTERNAL;
    }

    assert.deepEqual(message.bytes, expectedBytes, `kind ${vector.kind} bytes copy`);
    assert.deepEqual(message.bodyBytes, expectedBodyBytes, `kind ${vector.kind} body copy`);
    assert.deepEqual(message.signature, expectedSignature, `kind ${vector.kind} signature copy`);
    assert.deepEqual(bodyOf(message), expectedBody, `kind ${vector.kind} decoded body copy`);
  }
});

test("control maps asynchronous signer failures to SIGNER_FAILURE", async () => {
  const quote = decodeControl(hex(vectors.messages[0]!.cbor)).quote!;
  const signer = signerFor(CONTROL_KIND_PROGRAM_QUOTE);
  const failure = new Error("signing service unavailable");
  const failingSigner: ControlSigner = {
    publicKey: () => signer.publicKey(),
    async signDigest(): Promise<Uint8Array> {
      throw failure;
    }
  };
  await assert.rejects(
    () => buildProgramQuote(quote, failingSigner),
    (error: unknown) => error instanceof ControlProtocolError && error.code === "SIGNER_FAILURE" && error.cause === failure
  );
});
