import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ERROR_CODES,
  DEFAULT_REFERENCE_COUNT,
  MAX_MEDIA_BLOCKS,
  MAX_MEDIA_CONTAINER_BYTES,
  MAX_REFERENCES,
  MAX_UINT64,
  NodeBuilder,
  buildDataNode,
  buildEndNode,
  buildProgramObject,
  bytesToHex,
  decodeNode,
  decodeProgramObject,
  emptyPayloadHash,
  masterSeedHash,
  newChannelPublicKey,
  newDigest,
  newPublicKey,
  newReleaseSalt,
  nextNodeID,
  parseArtifact,
  resolveProgramReader,
  resolveProgram,
  sha256,
  verifyNodeObject,
  verifyNodeObjectWithSeedHash,
  verifyProgramObject
} from "../src/index.js";
import { isValidPublicKey, verifyEd25519 } from "../src/internal/ed25519.js";
import { signEd25519 } from "../src/testing/ed25519.js";
import { TestOnlyLocalNodeSigner } from "../src/testing/index.js";
import type {
  ChannelPublicKey,
  NodeFields,
  NodeRef,
  NodeSigner,
  NodeSigningFields,
  ProgramInfo,
  PublicKey,
  Signature,
  VerifiedProgram
} from "../src/index.js";

const hex = (value: string): Uint8Array => {
  const output = new Uint8Array(value.length / 2);
  for (let index = 0; index < output.length; index += 1) output[index] = Number.parseInt(value.slice(index * 2, index * 2 + 2), 16);
  return output;
};

const seed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
const expectedPublicKey = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
const coverBytes = Uint8Array.from([
  0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46,
  0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01,
  0x00, 0x01, 0x00, 0x00, 0xff, 0xd9
]);
const channelKey = hex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
const releaseSalt = hex("ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221101");

function makeInfo(publicKey: Uint8Array): ProgramInfo {
  return {
    name: "Cafe\u0301 StreamSeed",
    publishedAtMs: 18_446_744_073_709_551_614n,
    nodePublisherKey: newPublicKey(publicKey),
    description: "中文简介",
    coverMediaType: "image/jpeg",
    coverBytes: new Uint8Array(coverBytes),
    releaseSalt: newReleaseSalt(releaseSalt),
    channelPublisherKey: newChannelPublicKey(channelKey)
  };
}

function makeFields(streamId: Uint8Array, signer: NodeSigner, nodeId: bigint, refs: NodeRef[] = []): NodeFields {
  return { streamId: streamId as NodeFields["streamId"], nodeId, publisherPublicKey: signer.publicKey(), refs };
}

function hasCode(code: string): (error: unknown) => boolean {
  return (error: unknown) => (error as { code?: string }).code === code;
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

test("ProgramInfo is NFC, deterministic and hash-bound", async () => {
  const signer = TestOnlyLocalNodeSigner.fromSeed(seed);
  const built = await buildProgramObject(makeInfo(signer.publicKey()));
  assert.equal(built.info.name, "Café StreamSeed");
  assert.deepEqual(built.info.coverBytes, coverBytes);
  assert.deepEqual(built.info.channelPublisherKey, channelKey);
  const decoded = decodeProgramObject(built.bytes);
  assert.equal(decoded.info.publishedAtMs, 18_446_744_073_709_551_614n);
  const verified = await verifyProgramObject(built.streamId, built.bytes);
  assert.deepEqual(verified.streamId, built.streamId);
  const altered = new Uint8Array(built.bytes);
  altered[altered.length - 1]! ^= 1;
  await assert.rejects(() => verifyProgramObject(built.streamId, altered), hasCode(ERROR_CODES.STREAM_ID_MISMATCH));
});

test("VerifiedProgram and Artifact reject forged state and expose byte copies", async () => {
  const signer = TestOnlyLocalNodeSigner.fromSeed(seed);
  const program = await buildProgramObject(makeInfo(signer.publicKey()));
  const verified = await verifyProgramObject(program.streamId, program.bytes);
  const built = await buildDataNode(makeFields(program.streamId, signer, 0n), [new Uint8Array([1])], signer);

  const forged = {
    info: verified.info,
    streamId: verified.streamId,
    objectBytes: verified.objectBytes
  } as unknown as VerifiedProgram;
  await assert.rejects(
    () => verifyNodeObject(built.objectBytes, built.seedHash, built.document.nodeId, forged),
    hasCode(ERROR_CODES.INVALID_VERIFIED_PROGRAM)
  );

  const objectBytes = verified.objectBytes;
  objectBytes[0] = 0;
  const info = verified.info;
  info.nodePublisherKey[0] = 0;
  info.coverBytes[0] = 0;
  info.channelPublisherKey[0] = 0;
  const checked = await verifyNodeObject(built.objectBytes, built.seedHash, built.document.nodeId, verified);
  assert.deepEqual(checked.objectBytes, built.objectBytes);
  assert.deepEqual(verified.objectBytes, program.bytes);

  const artifactInput = new Uint8Array(program.bytes);
  const artifactPromise = parseArtifact(artifactInput);
  artifactInput[0] = 0;
  const artifact = await artifactPromise;
  assert.deepEqual(artifact.raw, program.bytes);
  artifact.raw[0] = 0;
  assert.equal(artifact.raw[0], program.bytes[0]);

  const empty = emptyPayloadHash();
  empty[0] = 0;
  assert.equal(emptyPayloadHash()[0], 0xe3);
});

test("DATA/END can be verified independently and builder does not skip IDs", async () => {
  const signer = TestOnlyLocalNodeSigner.fromSeed(seed);
  const program = await buildProgramObject(makeInfo(signer.publicKey()));
  const builder = new NodeBuilder(program.streamId, signer);
  const first = await builder.buildNextData([new TextEncoder().encode("node zero")]);
  const second = await builder.buildNextData([new TextEncoder().encode("node one")]);
  assert.equal(first.document.nodeId, 0n);
  assert.equal(second.document.nodeId, 1n);
  assert.deepEqual(second.document.refs, [{ nodeId: 0n, seedHash: first.seedHash }]);
  const verified = await verifyProgramObject(program.streamId, program.bytes);
  const checked = await verifyNodeObject(second.objectBytes, second.seedHash, second.document.nodeId, verified);
  assert.equal(new TextDecoder().decode(checked.mediaBlocks?.[0]), "node one");
  assert.deepEqual(checked.mediaBlocks, second.mediaBlocks);
  const end = await builder.buildEnd();
  assert.equal(end.kind, 3);
  assert.equal(end.document.payloadSize, 0n);
  assert.deepEqual(end.document.payloadHash, emptyPayloadHash());
  assert.equal(end.mediaContainer, undefined);
  assert.equal(end.mediaBlocks, undefined);
  assert.deepEqual(end.document.refs, [
    { nodeId: 1n, seedHash: second.seedHash },
    { nodeId: 0n, seedHash: first.seedHash }
  ]);
  const checkedEnd = await verifyNodeObject(end.objectBytes, end.seedHash, end.document.nodeId, verified);
  assert.equal(checkedEnd.kind, 3);
  assert.equal(builder.isSealed(), true);
  await assert.rejects(() => builder.buildNextData([new Uint8Array([1])]), hasCode(ERROR_CODES.INVALID_NODE_SEQUENCE));
  await assert.rejects(() => builder.buildEnd(), hasCode(ERROR_CODES.INVALID_NODE_SEQUENCE));
  await assert.rejects(
    () => decodeNode(new Uint8Array([...end.objectBytes, 0])),
    hasCode(ERROR_CODES.TRAILING_DATA)
  );
});

test("resolver verifies exact bytes and all public byte arrays are copied", async () => {
  const signer = TestOnlyLocalNodeSigner.fromSeed(seed);
  const program = await buildProgramObject(makeInfo(signer.publicKey()));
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
  const program = await buildProgramObject(makeInfo(baseSigner.publicKey()));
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
  const pendingNode = builder.buildNextData([new Uint8Array([1])], signerController.signal);
  await signerStartedPromise;
  const queuedController = new AbortController();
  const queuedNode = builder.buildNextData([new Uint8Array([9])], queuedController.signal);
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
  const nextNode = await withTimeout(builder.buildNextData([new Uint8Array([2])]), "NodeBuilder after cancelled signer");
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
  const program = await buildProgramObject(makeInfo(baseSigner.publicKey()));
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
  const aPromise = builder.buildNextData([new Uint8Array([1])]);
  await firstStartedPromise;

  const bController = new AbortController();
  const bPromise = builder.buildNextData([new Uint8Array([2])], bController.signal);
  bController.abort();
  await assert.rejects(
    () => withTimeout(bPromise, "cancelled queued NodeBuilder task"),
    (error: unknown) => (error as { code?: string }).code === ERROR_CODES.CANCELLED
  );

  const cPromise = builder.buildNextData([new Uint8Array([3])]);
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
  const program = await buildProgramObject(makeInfo(signer.publicKey()));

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

test("media block boundaries and the exact container size limit are enforced", async () => {
  const signer = TestOnlyLocalNodeSigner.fromSeed(seed);
  const program = await buildProgramObject(makeInfo(signer.publicKey()));
  const fields = makeFields(program.streamId, signer, 0n);
  const blocks: readonly Uint8Array[] = [Uint8Array.of(1, 2, 3), Uint8Array.of(4, 5)];
  const built = await buildDataNode(fields, blocks, signer);
  assert.deepEqual(built.mediaBlocks, blocks);
  assert.equal(built.document.payloadSize, BigInt(built.mediaContainer!.length));
  assert.deepEqual(built.document.payloadHash, sha256(built.mediaContainer!));

  await assert.rejects(() => buildDataNode(fields, [], signer), hasCode(ERROR_CODES.INVALID_MEDIA_CONTAINER));
  await assert.rejects(
    () => buildDataNode(fields, [new Uint8Array()], signer),
    hasCode(ERROR_CODES.INVALID_MEDIA_CONTAINER)
  );
  await assert.rejects(
    () => buildDataNode(fields, Array.from({ length: MAX_MEDIA_BLOCKS + 1 }, () => Uint8Array.of(1)), signer),
    hasCode(ERROR_CODES.INVALID_MEDIA_CONTAINER)
  );

  const maximumCount = Array.from({ length: MAX_MEDIA_BLOCKS }, () => Uint8Array.of(1));
  const countBoundary = await buildDataNode(fields, maximumCount, signer);
  assert.equal(countBoundary.mediaBlocks?.length, MAX_MEDIA_BLOCKS);

  // A one-element array has a one-byte header and this block length needs a five-byte bstr header.
  const maximumBlockLength = MAX_MEDIA_CONTAINER_BYTES - 6;
  const sizeBoundary = await buildDataNode(fields, [new Uint8Array(maximumBlockLength)], signer);
  assert.equal(sizeBoundary.mediaContainer?.length, MAX_MEDIA_CONTAINER_BYTES);
  assert.equal(sizeBoundary.document.payloadSize, BigInt(MAX_MEDIA_CONTAINER_BYTES));
  await assert.rejects(
    () => buildDataNode(fields, [new Uint8Array(maximumBlockLength + 1)], signer),
    hasCode(ERROR_CODES.FIELD_TOO_LARGE)
  );
});

test("NodeFields refs are ordered, bounded and copied into signed documents", async () => {
  const signer = TestOnlyLocalNodeSigner.fromSeed(seed);
  const program = await buildProgramObject(makeInfo(signer.publicKey()));
  const firstHash = Uint8Array.from({ length: 32 }, (_, index) => index + 1);
  const secondHash = Uint8Array.from({ length: 32 }, (_, index) => index + 2);
  const expectedRefs: NodeRef[] = [
    { nodeId: 1n, seedHash: newDigest(firstHash) },
    { nodeId: 0n, seedHash: newDigest(secondHash) }
  ];
  const refs: NodeRef[] = [
    { nodeId: 1n, seedHash: newDigest(firstHash) },
    { nodeId: 0n, seedHash: newDigest(secondHash) }
  ];
  const pending = buildDataNode(makeFields(program.streamId, signer, 2n, refs), [Uint8Array.of(7)], signer);
  refs[0]!.nodeId = 0n;
  refs[0]!.seedHash[0] = 0;
  refs.pop();
  const built = await pending;
  assert.deepEqual(built.document.refs, expectedRefs);
  const exposed = built.document;
  exposed.refs[0]!.seedHash[0] = 0;
  exposed.refs.pop();
  assert.deepEqual(built.document.refs, expectedRefs);

  await assert.rejects(
    () => buildDataNode(makeFields(program.streamId, signer, 2n), [Uint8Array.of(1)], signer),
    hasCode(ERROR_CODES.INVALID_REFERENCE)
  );
  await assert.rejects(
    () => buildDataNode(makeFields(program.streamId, signer, 2n, [
      { nodeId: 0n, seedHash: newDigest(secondHash) },
      { nodeId: 1n, seedHash: newDigest(firstHash) }
    ]), [Uint8Array.of(1)], signer),
    hasCode(ERROR_CODES.INVALID_REFERENCE)
  );
  await assert.rejects(
    () => buildDataNode(makeFields(program.streamId, signer, 0n, [expectedRefs[0]!]), [Uint8Array.of(1)], signer),
    hasCode(ERROR_CODES.INVALID_REFERENCE)
  );
  const tooManyRefs: NodeRef[] = Array.from({ length: MAX_REFERENCES + 1 }, (_, index) => ({
    nodeId: BigInt(MAX_REFERENCES - index),
    seedHash: newDigest(new Uint8Array(32))
  }));
  await assert.rejects(
    () => buildDataNode(makeFields(program.streamId, signer, BigInt(MAX_REFERENCES), tooManyRefs), [Uint8Array.of(1)], signer),
    hasCode(ERROR_CODES.INVALID_REFERENCE)
  );

  const history: NodeRef[] = Array.from({ length: MAX_REFERENCES }, (_, index) => ({
    nodeId: BigInt(MAX_REFERENCES - 1 - index),
    seedHash: newDigest(Uint8Array.from({ length: 32 }, (_, byte) => byte + index))
  }));
  const restored = NodeBuilder.restore(program.streamId, signer, {
    nextNodeId: BigInt(MAX_REFERENCES),
    recentRefs: history,
    sealed: false,
    exhausted: false,
    referenceCount: 2
  });
  const next = await restored.buildNextData([Uint8Array.of(8)]);
  assert.equal(next.document.nodeId, BigInt(MAX_REFERENCES));
  assert.deepEqual(next.document.refs, history.slice(0, 2));
  const exported = restored.state();
  assert.equal(exported.referenceCount, 2);
  assert.equal(exported.recentRefs.length, MAX_REFERENCES);
  assert.equal(exported.recentRefs[0]!.nodeId, BigInt(MAX_REFERENCES));
  const firstSeedByte = exported.recentRefs[0]!.seedHash[0];
  exported.recentRefs[0]!.seedHash[0] = firstSeedByte! ^ 0xff;
  assert.equal(restored.state().recentRefs[0]!.seedHash[0], firstSeedByte);
});

test("Seed Hash is MasterSeed rather than SHA-256 and sync verification has identical semantics", async () => {
  const signer = TestOnlyLocalNodeSigner.fromSeed(seed);
  const program = await buildProgramObject(makeInfo(signer.publicKey()));
  const programSHA256 = sha256(program.bytes);
  assert.notDeepEqual(program.streamId, programSHA256);
  await assert.rejects(
    () => verifyProgramObject(programSHA256, program.bytes),
    hasCode(ERROR_CODES.STREAM_ID_MISMATCH)
  );
  const verifiedProgram = await verifyProgramObject(program.streamId, program.bytes);
  const built = await buildDataNode(makeFields(program.streamId, signer, 0n), [Uint8Array.of(1, 2)], signer);
  const ordinarySHA256 = sha256(built.objectBytes);
  assert.notDeepEqual(built.seedHash, ordinarySHA256);
  assert.notDeepEqual(built.seedHash, built.document.payloadHash);
  assert.deepEqual(built.seedHash, await masterSeedHash(built.objectBytes));
  assert.deepEqual(built.document.payloadHash, sha256(built.mediaContainer!));
  await assert.rejects(
    () => verifyNodeObject(built.objectBytes, ordinarySHA256, built.document.nodeId, verifiedProgram),
    hasCode(ERROR_CODES.SEED_HASH_MISMATCH)
  );

  const asyncChecked = await verifyNodeObject(built.objectBytes, built.seedHash, built.document.nodeId, verifiedProgram);
  const syncChecked = verifyNodeObjectWithSeedHash(built.objectBytes, built.seedHash, built.document.nodeId, verifiedProgram);
  assert.equal(typeof (syncChecked as unknown as { then?: unknown }).then, "undefined");
  assert.deepEqual(syncChecked.objectBytes, asyncChecked.objectBytes);
  assert.deepEqual(syncChecked.document, asyncChecked.document);
  assert.deepEqual(syncChecked.seedHash, asyncChecked.seedHash);
  assert.throws(
    () => verifyNodeObjectWithSeedHash(built.objectBytes, built.seedHash, 1n, verifiedProgram),
    hasCode(ERROR_CODES.NODE_ID_MISMATCH)
  );
  const forged = { info: verifiedProgram.info } as unknown as VerifiedProgram;
  assert.throws(
    () => verifyNodeObjectWithSeedHash(built.objectBytes, built.seedHash, built.document.nodeId, forged),
    hasCode(ERROR_CODES.INVALID_VERIFIED_PROGRAM)
  );
});

test("NodeBuilder state restores continuation, sealing and MaxUint64 exhaustion", async () => {
  const signer = TestOnlyLocalNodeSigner.fromSeed(seed);
  const program = await buildProgramObject(makeInfo(signer.publicKey()));
  const builder = new NodeBuilder(program.streamId, signer);
  const first = await builder.buildNextData([Uint8Array.of(1)]);
  const second = await builder.buildNextData([Uint8Array.of(2)]);
  const expectedState = builder.state();
  assert.deepEqual(expectedState, {
    nextNodeId: 2n,
    recentRefs: [
      { nodeId: 1n, seedHash: second.seedHash },
      { nodeId: 0n, seedHash: first.seedHash }
    ],
    sealed: false,
    exhausted: false,
    referenceCount: DEFAULT_REFERENCE_COUNT
  });
  const persisted = builder.state();
  const restored = NodeBuilder.restore(program.streamId, signer, persisted);
  persisted.nextNodeId = 99n;
  persisted.recentRefs[0]!.seedHash[0] = 0;
  persisted.sealed = true;
  persisted.exhausted = true;
  persisted.referenceCount = 1;
  assert.deepEqual(restored.state(), expectedState);
  const third = await restored.buildNextData([Uint8Array.of(3)]);
  assert.equal(third.document.nodeId, 2n);
  assert.deepEqual(third.document.refs, expectedState.recentRefs);
  await restored.buildEnd();
  const sealed = NodeBuilder.restore(program.streamId, signer, restored.state());
  assert.equal(sealed.isSealed(), true);
  await assert.rejects(() => sealed.buildNextData([Uint8Array.of(4)]), hasCode(ERROR_CODES.INVALID_NODE_SEQUENCE));
  await assert.rejects(() => sealed.buildEnd(), hasCode(ERROR_CODES.INVALID_NODE_SEQUENCE));

  const predecessorHash = newDigest(Uint8Array.from({ length: 32 }, (_, index) => index + 1));
  const maximum = NodeBuilder.restore(program.streamId, signer, {
    nextNodeId: MAX_UINT64,
    recentRefs: [{ nodeId: MAX_UINT64 - 1n, seedHash: predecessorHash }],
    sealed: false,
    exhausted: false,
    referenceCount: 1
  });
  const maximumNode = await maximum.buildNextData([Uint8Array.of(9)]);
  assert.equal(maximumNode.document.nodeId, MAX_UINT64);
  assert.equal(maximum.currentNodeId(), MAX_UINT64);
  const exhaustedState = maximum.state();
  assert.deepEqual(exhaustedState, {
    nextNodeId: MAX_UINT64,
    recentRefs: [
      { nodeId: MAX_UINT64, seedHash: maximumNode.seedHash },
      { nodeId: MAX_UINT64 - 1n, seedHash: predecessorHash }
    ],
    sealed: false,
    exhausted: true,
    referenceCount: 1
  });
  await assert.rejects(() => maximum.buildNextData([Uint8Array.of(10)]), hasCode(ERROR_CODES.NODE_ID_OVERFLOW));
  await assert.rejects(() => maximum.buildEnd(), hasCode(ERROR_CODES.NODE_ID_OVERFLOW));
  const exhausted = NodeBuilder.restore(program.streamId, signer, exhaustedState);
  assert.equal(exhausted.currentNodeId(), MAX_UINT64);
  await assert.rejects(() => exhausted.buildNextData([Uint8Array.of(11)]), hasCode(ERROR_CODES.NODE_ID_OVERFLOW));
  await assert.rejects(() => exhausted.buildEnd(), hasCode(ERROR_CODES.NODE_ID_OVERFLOW));
});

test("async build, decode, parse and verify APIs snapshot caller-owned input", async () => {
  const signer = TestOnlyLocalNodeSigner.fromSeed(seed);
  const expectedProgram = await buildProgramObject(makeInfo(signer.publicKey()));
  const mutableInfo = makeInfo(signer.publicKey());
  const programPromise = buildProgramObject(mutableInfo);
  mutableInfo.nodePublisherKey.fill(0);
  mutableInfo.coverBytes.fill(0);
  mutableInfo.channelPublisherKey.fill(0);
  mutableInfo.releaseSalt.fill(0);
  const snapshottedProgram = await programPromise;
  assert.deepEqual(snapshottedProgram.bytes, expectedProgram.bytes);
  assert.deepEqual(snapshottedProgram.streamId, expectedProgram.streamId);

  const programInput = expectedProgram.bytes;
  const expectedStreamId = expectedProgram.streamId;
  const programVerifyPromise = verifyProgramObject(expectedStreamId, programInput);
  programInput[0]! ^= 1;
  expectedStreamId[0]! ^= 1;
  const verifiedProgram = await programVerifyPromise;
  assert.deepEqual(verifiedProgram.objectBytes, expectedProgram.bytes);

  const node = await buildDataNode(makeFields(expectedProgram.streamId, signer, 0n), [Uint8Array.of(1, 2)], signer);
  const decodeInput = node.objectBytes;
  const decodePromise = decodeNode(decodeInput);
  decodeInput[0]! ^= 1;
  const decoded = await decodePromise;
  assert.deepEqual(decoded.objectBytes, node.objectBytes);

  const parseInput = node.objectBytes;
  const parsePromise = parseArtifact(parseInput);
  parseInput[0]! ^= 1;
  const artifact = await parsePromise;
  assert.equal(artifact.kind, 2);
  assert.deepEqual(artifact.raw, node.objectBytes);

  const verifyInput = node.objectBytes;
  const expectedSeedHash = node.seedHash;
  const nodeVerifyPromise = verifyNodeObject(verifyInput, expectedSeedHash, node.document.nodeId, verifiedProgram);
  verifyInput[0]! ^= 1;
  expectedSeedHash[0]! ^= 1;
  const checked = await nodeVerifyPromise;
  assert.deepEqual(checked.objectBytes, node.objectBytes);

  const baseSigner = TestOnlyLocalNodeSigner.fromSeed(seed);
  let releaseSigner!: () => void;
  const signerGate = new Promise<void>((resolve) => { releaseSigner = resolve; });
  let signerStarted!: () => void;
  const signerStartedPromise = new Promise<void>((resolve) => { signerStarted = resolve; });
  const gatedSigner: NodeSigner = {
    publicKey: () => baseSigner.publicKey(),
    signNode(fields, signal): Promise<Signature> {
      signerStarted();
      return signerGate.then(() => baseSigner.signNode(fields, signal));
    }
  };
  const builder = new NodeBuilder(expectedProgram.streamId, gatedSigner);
  const mutableBlocks = [Uint8Array.of(3, 4), Uint8Array.of(5)];
  const pendingNode = builder.buildNextData(mutableBlocks);
  await signerStartedPromise;
  mutableBlocks[0]!.fill(9);
  mutableBlocks[1]!.fill(8);
  mutableBlocks.push(Uint8Array.of(6));
  releaseSigner();
  const built = await pendingNode;
  assert.deepEqual(built.mediaBlocks, [Uint8Array.of(3, 4), Uint8Array.of(5)]);
});

test("ProgramInfo copies cover/channel keys and rejects invalid publisher keys", async () => {
  const signer = TestOnlyLocalNodeSigner.fromSeed(seed);
  const program = await buildProgramObject(makeInfo(signer.publicKey()));
  const expectedInfo = program.info;
  const exposed = program.info;
  exposed.nodePublisherKey[0]! ^= 1;
  exposed.coverBytes[0]! ^= 1;
  exposed.releaseSalt[0]! ^= 1;
  exposed.channelPublisherKey[0]! ^= 1;
  assert.deepEqual(program.info, expectedInfo);

  const decoded = decodeProgramObject(program.bytes);
  const decodedInfo = decoded.info;
  decodedInfo.coverBytes[0]! ^= 1;
  decodedInfo.channelPublisherKey[0]! ^= 1;
  assert.deepEqual(decoded.info, expectedInfo);
  const verified = await verifyProgramObject(program.streamId, program.bytes);
  const verifiedInfo = verified.info;
  verifiedInfo.coverBytes[0]! ^= 1;
  verifiedInfo.channelPublisherKey[0]! ^= 1;
  assert.deepEqual(verified.info, expectedInfo);

  const identity = new Uint8Array(32);
  identity[0] = 1;
  await assert.rejects(
    () => buildProgramObject({ ...makeInfo(signer.publicKey()), nodePublisherKey: newPublicKey(identity) }),
    hasCode(ERROR_CODES.INVALID_PUBLIC_KEY)
  );
  await assert.rejects(
    () => buildProgramObject({ ...makeInfo(signer.publicKey()), nodePublisherKey: new Uint8Array(31) as PublicKey }),
    hasCode(ERROR_CODES.INVALID_PUBLIC_KEY)
  );
  await assert.rejects(
    () => buildProgramObject({ ...makeInfo(signer.publicKey()), channelPublisherKey: new Uint8Array(32) as ChannelPublicKey }),
    hasCode(ERROR_CODES.INVALID_LENGTH)
  );
  await assert.rejects(
    () => buildProgramObject({ ...makeInfo(signer.publicKey()), channelPublisherKey: new Uint8Array(33) as ChannelPublicKey }),
    hasCode(ERROR_CODES.INVALID_PUBLIC_KEY)
  );
  const uncompressed = new Uint8Array(33);
  uncompressed[0] = 0x04;
  await assert.rejects(
    () => buildProgramObject({ ...makeInfo(signer.publicKey()), channelPublisherKey: uncompressed as ChannelPublicKey }),
    hasCode(ERROR_CODES.INVALID_PUBLIC_KEY)
  );
  await assert.rejects(
    () => buildProgramObject({ ...makeInfo(signer.publicKey()), coverMediaType: "image/gif" }),
    hasCode(ERROR_CODES.UNSUPPORTED_MEDIA_TYPE)
  );
});

test("bigint node boundaries and expected node IDs are exact", async () => {
  assert.equal(nextNodeID(MAX_UINT64 - 1n), MAX_UINT64);
  assert.throws(() => nextNodeID(MAX_UINT64), hasCode(ERROR_CODES.NODE_ID_OVERFLOW));
  const signer = TestOnlyLocalNodeSigner.fromSeed(seed);
  const program = await buildProgramObject(makeInfo(signer.publicKey()));
  const refs = [{ nodeId: MAX_UINT64 - 1n, seedHash: newDigest(new Uint8Array(32)) }];
  const node = await buildEndNode(makeFields(program.streamId, signer, MAX_UINT64, refs), signer);
  assert.equal(node.document.nodeId, MAX_UINT64);
  assert.equal(node.kind, 3);
  const verified = await verifyProgramObject(program.streamId, program.bytes);
  const checked = await verifyNodeObject(node.objectBytes, node.seedHash, MAX_UINT64, verified);
  assert.equal(checked.document.nodeId, MAX_UINT64);
  await assert.rejects(
    () => verifyNodeObject(node.objectBytes, node.seedHash, MAX_UINT64 - 1n, verified),
    hasCode(ERROR_CODES.NODE_ID_MISMATCH)
  );
  assert.throws(
    () => verifyNodeObjectWithSeedHash(node.objectBytes, node.seedHash, MAX_UINT64 - 1n, verified),
    hasCode(ERROR_CODES.NODE_ID_MISMATCH)
  );
  await assert.rejects(
    () => buildDataNode(makeFields(program.streamId, signer, -1n), [new Uint8Array([1])], signer),
    hasCode(ERROR_CODES.INVALID_LENGTH)
  );
  await assert.rejects(
    () => buildDataNode(makeFields(program.streamId, signer, MAX_UINT64 + 1n), [new Uint8Array([1])], signer),
    hasCode(ERROR_CODES.INVALID_LENGTH)
  );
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
