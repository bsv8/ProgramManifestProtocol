import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ERROR_CODES,
  MAX_UINT64,
  NodeBuilder,
  buildDataNode,
  buildEndNode,
  buildProgramObject,
  bytesToHex,
  decodeNode,
  decodeProgramObject,
  emptyPayloadHash,
  newDigest,
  newReleaseSalt,
  newPublicKey,
  nextNodeID,
  parseArtifact,
  resolveProgramReader,
  resolveProgram,
  sha256,
  verifyNode,
  verifyProgramObject
} from "../src/index.js";
import { isValidPublicKey, verifyEd25519 } from "../src/internal/ed25519.js";
import { signEd25519 } from "../src/testing/ed25519.js";
import { TestOnlyLocalNodeSigner } from "../src/testing/index.js";
import type { NodeSigner, NodeSigningFields, Signature, VerifiedProgram } from "../src/index.js";

const hex = (value: string): Uint8Array => {
  const output = new Uint8Array(value.length / 2);
  for (let index = 0; index < output.length; index += 1) output[index] = Number.parseInt(value.slice(index * 2, index * 2 + 2), 16);
  return output;
};

const seed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
const expectedPublicKey = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
const coverSeedHash = Uint8Array.from({ length: 32 }, (_, index) => index);
const releaseSalt = hex("ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221101");

function makeInfo(publicKey: Uint8Array) {
  return {
    name: "Cafe\u0301 StreamSeed",
    publishedAtMs: 18_446_744_073_709_551_614n,
    publisherPublicKey: newPublicKey(publicKey),
    description: "中文简介",
    coverSeedHash: newDigest(coverSeedHash),
    releaseSalt: newReleaseSalt(releaseSalt)
  };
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

test("SHA-2 and RFC 8032 Ed25519 vectors", () => {
  assert.equal(bytesToHex(sha256(new TextEncoder().encode("abc"))), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  const signer = TestOnlyLocalNodeSigner.fromSeed(seed);
  assert.deepEqual(signer.publicKey(), expectedPublicKey);
  const signature = signEd25519(seed, new Uint8Array());
  assert.equal(bytesToHex(signature), "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
  assert.equal(verifyEd25519(expectedPublicKey, new Uint8Array(), signature), true);
  assert.equal(isValidPublicKey(expectedPublicKey), true);
});

test("ProgramInfo is NFC, deterministic and hash-bound", () => {
  const signer = TestOnlyLocalNodeSigner.fromSeed(seed);
  const built = buildProgramObject(makeInfo(signer.publicKey()));
  assert.equal(built.info.name, "Café StreamSeed");
  const decoded = decodeProgramObject(built.bytes);
  assert.equal(decoded.info.publishedAtMs, 18_446_744_073_709_551_614n);
  const verified = verifyProgramObject(built.streamId, built.bytes);
  assert.deepEqual(verified.streamId, built.streamId);
  const altered = new Uint8Array(built.bytes);
  altered[altered.length - 1]! ^= 1;
  assert.throws(() => verifyProgramObject(built.streamId, altered), (error: unknown) => (error as { code?: string }).code === ERROR_CODES.STREAM_ID_MISMATCH);
});

test("VerifiedProgram, Artifact and fixed hashes reject mutable/forged state", async () => {
  const signer = TestOnlyLocalNodeSigner.fromSeed(seed);
  const program = buildProgramObject(makeInfo(signer.publicKey()));
  const verified = verifyProgramObject(program.streamId, program.bytes);
  const built = await buildDataNode({ streamId: program.streamId, nodeId: 0n, publisherPublicKey: signer.publicKey() }, new Uint8Array([1]), signer);

  const forged = {
    info: verified.info,
    streamId: verified.streamId,
    objectBytes: verified.objectBytes
  } as unknown as VerifiedProgram;
  assert.throws(() => verifyNode(built.objectBytes, program.streamId, forged), (error: unknown) => (error as { code?: string }).code === ERROR_CODES.INVALID_VERIFIED_PROGRAM);

  const objectBytes = verified.objectBytes;
  objectBytes[0] = 0;
  const info = verified.info;
  info.publisherPublicKey[0] = 0;
  assert.doesNotThrow(() => verifyNode(built.objectBytes, program.streamId, verified));

  const artifact = parseArtifact(program.bytes);
  artifact.raw[0] = 0;
  assert.equal(artifact.raw[0], program.bytes[0]);

  const empty = emptyPayloadHash();
  empty[0] = 0;
  assert.equal(emptyPayloadHash()[0], 0xe3);
});

test("DATA/END can be verified independently and builder does not skip IDs", async () => {
  const signer = TestOnlyLocalNodeSigner.fromSeed(seed);
  const program = buildProgramObject(makeInfo(signer.publicKey()));
  const builder = new NodeBuilder(program.streamId, signer);
  const first = await builder.buildNextData(new TextEncoder().encode("node zero"));
  const second = await builder.buildNextData(new TextEncoder().encode("node one"));
  assert.equal(first.document.nodeId, 0n);
  assert.equal(second.document.nodeId, 1n);
  const verified = verifyProgramObject(program.streamId, program.bytes);
  const checked = verifyNode(second.objectBytes, program.streamId, verified);
  assert.equal(new TextDecoder().decode(checked.payload), "node one");
  const end = await builder.buildEnd();
  assert.equal(end.kind, 3);
  assert.equal(builder.isSealed(), true);
  await assert.rejects(() => builder.buildNextData(new Uint8Array([1])), (error: unknown) => (error as { code?: string }).code === ERROR_CODES.INVALID_NODE_SEQUENCE);
  assert.throws(() => decodeNode(new Uint8Array([...end.objectBytes, 0])), (error: unknown) => (error as { code?: string }).code === ERROR_CODES.TRAILING_DATA);
});

test("resolver verifies exact bytes and all public byte arrays are copied", async () => {
  const signer = TestOnlyLocalNodeSigner.fromSeed(seed);
  const program = buildProgramObject(makeInfo(signer.publicKey()));
  const source = new Uint8Array(program.bytes);
  const resolved = await resolveProgram(program.streamId, async (hash) => {
    assert.deepEqual(hash, program.streamId);
    return source;
  });
  source[0]! ^= 1;
  assert.equal(resolved.objectBytes[0], program.bytes[0]);
  const streamed = await resolveProgramReader(program.streamId, async () => (async function* () {
    for (let offset = 0; offset < program.bytes.length; offset += 3) yield program.bytes.slice(offset, offset + 3);
  })(), program.bytes.length);
  assert.equal(streamed.objectBytes[0], program.bytes[0]);
  await assert.rejects(
    () => resolveProgramReader(program.streamId, async () => (async function* () { yield program.bytes; })(), program.bytes.length - 1),
    (error: unknown) => (error as { code?: string }).code === ERROR_CODES.FIELD_TOO_LARGE
  );
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(
    () => resolveProgram(program.streamId, async () => source, controller.signal),
    (error: unknown) => (error as { code?: string }).code === ERROR_CODES.CANCELLED
  );
});

test("AbortSignal interrupts pending signer/getter and releases NodeBuilder", async () => {
  const baseSigner = TestOnlyLocalNodeSigner.fromSeed(seed);
  const program = buildProgramObject(makeInfo(baseSigner.publicKey()));
  let signerCall = 0;
  let signerStarted!: () => void;
  const signerStartedPromise = new Promise<void>((resolve) => { signerStarted = resolve; });
  const signer: NodeSigner = {
    publicKey: () => baseSigner.publicKey(),
    signNode(fields, signal): Promise<Signature> {
      signerCall += 1;
      if (signerCall === 1) {
        signerStarted();
        return new Promise<Signature>(() => undefined);
      }
      return baseSigner.signNode(fields, signal);
    }
  };
  const builder = new NodeBuilder(program.streamId, signer);
  const signerController = new AbortController();
  const pendingNode = builder.buildNextData(new Uint8Array([1]), signerController.signal);
  await signerStartedPromise;
  const queuedController = new AbortController();
  const queuedNode = builder.buildNextData(new Uint8Array([9]), queuedController.signal);
  queuedController.abort();
  await assert.rejects(
    () => withTimeout(queuedNode, "queued NodeBuilder operation"),
    (error: unknown) => (error as { code?: string }).code === ERROR_CODES.CANCELLED
  );
  signerController.abort();
  await assert.rejects(
    () => withTimeout(pendingNode, "pending signer"),
    (error: unknown) => (error as { code?: string }).code === ERROR_CODES.CANCELLED
  );
  const nextNode = await withTimeout(builder.buildNextData(new Uint8Array([2])), "NodeBuilder after cancelled signer");
  assert.equal(nextNode.document.nodeId, 0n);

  let getterStarted!: () => void;
  const getterStartedPromise = new Promise<void>((resolve) => { getterStarted = resolve; });
  const getterController = new AbortController();
  const pendingResolve = resolveProgram(
    program.streamId,
    async () => {
      getterStarted();
      return new Promise<Uint8Array>(() => undefined);
    },
    getterController.signal
  );
  await getterStartedPromise;
  getterController.abort();
  await assert.rejects(
    () => withTimeout(pendingResolve, "pending GetByHash"),
    (error: unknown) => (error as { code?: string }).code === ERROR_CODES.CANCELLED
  );
});

test("cancelled queued NodeBuilder work cannot overtake a pending task", async () => {
  const baseSigner = TestOnlyLocalNodeSigner.fromSeed(seed);
  const program = buildProgramObject(makeInfo(baseSigner.publicKey()));
  let signerCalls = 0;
  let firstStarted!: () => void;
  const firstStartedPromise = new Promise<void>((resolve) => { firstStarted = resolve; });
  let firstFields!: NodeSigningFields;
  let completeFirst!: (signature: Signature) => void;
  const firstSignature = new Promise<Signature>((resolve) => { completeFirst = resolve; });
  const signer: NodeSigner = {
    publicKey: () => baseSigner.publicKey(),
    signNode(fields, signal): Promise<Signature> {
      signerCalls += 1;
      if (signerCalls === 1) {
        firstFields = fields;
        firstStarted();
        return firstSignature;
      }
      return baseSigner.signNode(fields, signal);
    }
  };
  const builder = new NodeBuilder(program.streamId, signer);
  const aPromise = builder.buildNextData(new Uint8Array([1]));
  await firstStartedPromise;

  const bController = new AbortController();
  const bPromise = builder.buildNextData(new Uint8Array([2]), bController.signal);
  bController.abort();
  await assert.rejects(
    () => withTimeout(bPromise, "cancelled queued NodeBuilder task"),
    (error: unknown) => (error as { code?: string }).code === ERROR_CODES.CANCELLED
  );

  const cPromise = builder.buildNextData(new Uint8Array([3]));
  await new Promise<void>((resolve) => setImmediate(resolve));
  assert.equal(signerCalls, 1, "C must not call signer while A is pending");

  completeFirst(await baseSigner.signNode(firstFields));
  const a = await withTimeout(aPromise, "NodeBuilder task A");
  const c = await withTimeout(cPromise, "NodeBuilder task C");
  assert.equal(a.document.nodeId, 0n);
  assert.equal(c.document.nodeId, 1n);
  assert.equal(builder.currentNodeId(), 2n);
});

test("AbortSignal cancels pending ReadableStream and returns async iterator", async () => {
  const signer = TestOnlyLocalNodeSigner.fromSeed(seed);
  const program = buildProgramObject(makeInfo(signer.publicKey()));

  let pullStarted!: () => void;
  const pullStartedPromise = new Promise<void>((resolve) => { pullStarted = resolve; });
  let streamCancelled = false;
  const readable = {
    getReader: () => ({
      read: (): Promise<IteratorResult<Uint8Array>> => {
        pullStarted();
        return new Promise<IteratorResult<Uint8Array>>(() => undefined);
      },
      cancel: (): Promise<void> => {
        streamCancelled = true;
        return Promise.resolve();
      },
      releaseLock: (): void => undefined
    })
  } as unknown as ReadableStream<Uint8Array>;
  const streamController = new AbortController();
  const pendingStream = resolveProgramReader(program.streamId, async () => readable, 128 * 1024, streamController.signal);
  await pullStartedPromise;
  streamController.abort();
  await assert.rejects(
    () => withTimeout(pendingStream, "pending ReadableStream"),
    (error: unknown) => (error as { code?: string }).code === ERROR_CODES.CANCELLED
  );
  assert.equal(streamCancelled, true);

  let nextStarted!: () => void;
  const nextStartedPromise = new Promise<void>((resolve) => { nextStarted = resolve; });
  let iteratorReturned = false;
  const iterable: AsyncIterable<Uint8Array> = {
    [Symbol.asyncIterator]: () => ({
      next: (): Promise<IteratorResult<Uint8Array>> => {
        nextStarted();
        return new Promise<IteratorResult<Uint8Array>>(() => undefined);
      },
      return: (): Promise<IteratorResult<Uint8Array>> => {
        iteratorReturned = true;
        return Promise.resolve({ done: true, value: undefined });
      }
    })
  };
  const iteratorController = new AbortController();
  const pendingIterator = resolveProgramReader(program.streamId, async () => iterable, 128 * 1024, iteratorController.signal);
  await nextStartedPromise;
  iteratorController.abort();
  await assert.rejects(
    () => withTimeout(pendingIterator, "pending AsyncIterable"),
    (error: unknown) => (error as { code?: string }).code === ERROR_CODES.CANCELLED
  );
  assert.equal(iteratorReturned, true);
});

test("bigint node boundaries are exact", async () => {
  assert.equal(nextNodeID(MAX_UINT64 - 1n), MAX_UINT64);
  assert.throws(() => nextNodeID(MAX_UINT64), (error: unknown) => (error as { code?: string }).code === ERROR_CODES.NODE_ID_OVERFLOW);
  const signer = TestOnlyLocalNodeSigner.fromSeed(seed);
  const program = buildProgramObject(makeInfo(signer.publicKey()));
  const node = await buildEndNode({ streamId: program.streamId, nodeId: MAX_UINT64, publisherPublicKey: signer.publicKey() }, signer);
  assert.equal(node.document.nodeId, MAX_UINT64);
  const checked = verifyNode(node.objectBytes, program.streamId, verifyProgramObject(program.streamId, program.bytes));
  assert.equal(checked.document.nodeId, MAX_UINT64);
});

test("strict Ed25519 profile rejects small-order and non-canonical encodings", () => {
  const identity = new Uint8Array(32);
  identity[0] = 1;
  assert.equal(isValidPublicKey(identity), false);
  const nonCanonicalY = new Uint8Array(32);
  nonCanonicalY[0] = 0xed;
  nonCanonicalY.fill(0xff, 1, 31);
  nonCanonicalY[31] = 0x7f;
  assert.equal(isValidPublicKey(nonCanonicalY), false);
  const signature = signEd25519(seed, new Uint8Array());
  const badR = new Uint8Array(signature);
  badR.set(identity, 0);
  assert.equal(verifyEd25519(expectedPublicKey, new Uint8Array(), badR), false);
  const badS = new Uint8Array(signature);
  badS.set(hex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"), 32);
  assert.equal(verifyEd25519(expectedPublicKey, new Uint8Array(), badS), false);
});
