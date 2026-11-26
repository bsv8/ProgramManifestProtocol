import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  NodeBuilder,
  buildNodeSignatureInput,
  buildProgramObject,
  bytesToHex,
  decodeNode,
  newChannelPublicKey,
  newReleaseSalt,
  sha256,
  verifyNodeObject,
  verifyNodeObjectWithSeedHash,
  verifyProgramObject
} from "../src/index.js";
import { parseArtifact } from "../src/wire/codec.js";
import { TestOnlyLocalNodeSigner } from "../src/testing/index.js";

interface Vector {
  seed: string;
  program: {
    name: string;
    published_at_ms: string;
    node_publisher_key: string;
    description: string;
    cover_media_type: string;
    cover_bytes: string;
    release_salt: string;
    channel_publisher_key: string;
    cbor: string;
    stream_id: string;
  };
  nodes: Array<{
    kind: number;
    node_id: string;
    node_document_cbor: string;
    node_signature_input: string;
    publisher_node_signature: string;
    media_blocks: string[];
    media_container_cbor: string;
    payload_hash: string;
    refs: Array<{ node_id: string; seed_hash: string }>;
    seed_hash: string;
    cbor: string;
  }>;
}

const vector = JSON.parse(readFileSync(new URL("../../../testdata/v1/vectors.json", import.meta.url), "utf8")) as Vector;

function hex(value: string): Uint8Array {
  const output = new Uint8Array(value.length / 2);
  for (let index = 0; index < output.length; index += 1) output[index] = Number.parseInt(value.slice(index * 2, index * 2 + 2), 16);
  return output;
}

test("TypeScript consumes the static cross-language V1 vector", async () => {
  const signer = TestOnlyLocalNodeSigner.fromSeed(hex(vector.seed));
  const program = await buildProgramObject({
    name: vector.program.name,
    publishedAtMs: BigInt(vector.program.published_at_ms),
    nodePublisherKey: signer.publicKey(),
    description: vector.program.description,
    coverMediaType: vector.program.cover_media_type,
    coverBytes: hex(vector.program.cover_bytes),
    releaseSalt: newReleaseSalt(hex(vector.program.release_salt)),
    channelPublisherKey: newChannelPublicKey(hex(vector.program.channel_publisher_key))
  });
  assert.equal(bytesToHex(program.bytes), vector.program.cbor);
  assert.equal(bytesToHex(program.streamId), vector.program.stream_id);
  assert.equal(bytesToHex(program.info.nodePublisherKey), vector.program.node_publisher_key);
  assert.equal(program.info.coverMediaType, vector.program.cover_media_type);
  assert.equal(bytesToHex(program.info.coverBytes), vector.program.cover_bytes);
  assert.equal(bytesToHex(program.info.channelPublisherKey), vector.program.channel_publisher_key);
  const verified = await verifyProgramObject(program.streamId, program.bytes);
  const builder = new NodeBuilder(program.streamId, signer);
  for (const expected of vector.nodes) {
    const generated = expected.kind === 2
      ? await builder.buildNextData(expected.media_blocks.map(hex))
      : await builder.buildEnd();
    assert.equal(bytesToHex(generated.objectBytes), expected.cbor);
    assert.equal(bytesToHex(generated.seedHash), expected.seed_hash);
    const decoded = await decodeNode(hex(expected.cbor));
    assert.equal(decoded.kind, expected.kind);
    assert.equal(decoded.document.nodeId.toString(), expected.node_id);
    assert.equal(bytesToHex(decoded.documentBytes), expected.node_document_cbor);
    assert.equal(bytesToHex(buildNodeSignatureInput(decoded.kind, decoded.documentBytes)), expected.node_signature_input);
    assert.equal(bytesToHex(decoded.signature), expected.publisher_node_signature);
    assert.equal(bytesToHex(decoded.document.payloadHash), expected.payload_hash);
    assert.equal(bytesToHex(decoded.document.payloadHash), bytesToHex(sha256(decoded.mediaContainer ?? new Uint8Array())));
    assert.equal(bytesToHex(decoded.mediaContainer ?? new Uint8Array()), expected.media_container_cbor);
    assert.deepEqual((decoded.mediaBlocks ?? []).map(bytesToHex), expected.media_blocks);
    assert.deepEqual(
      decoded.document.refs.map((ref) => ({ nodeId: ref.nodeId.toString(), seedHash: bytesToHex(ref.seedHash) })),
      expected.refs.map((ref) => ({ nodeId: ref.node_id, seedHash: ref.seed_hash }))
    );
    assert.notEqual(bytesToHex(sha256(hex(expected.cbor))), expected.seed_hash);
    const checked = await verifyNodeObject(
      hex(expected.cbor),
      hex(expected.seed_hash),
      BigInt(expected.node_id),
      verified
    );
    assert.deepEqual(checked.objectBytes, generated.objectBytes);
    const syncChecked = verifyNodeObjectWithSeedHash(
      hex(expected.cbor),
      hex(expected.seed_hash),
      BigInt(expected.node_id),
      verified
    );
    assert.deepEqual(syncChecked.document, checked.document);
  }
});

test("TypeScript consumes the shared invalid top-level vectors", async () => {
  const invalid = JSON.parse(readFileSync(new URL("../../../testdata/v1/invalid-vectors.json", import.meta.url), "utf8")) as Array<{ name: string; code: string; hex: string }>;
  for (const vector of invalid) {
    await assert.rejects(
      () => parseArtifact(hex(vector.hex)),
      (error: unknown) => (error as { code?: string }).code === vector.code,
      vector.name
    );
  }
});
