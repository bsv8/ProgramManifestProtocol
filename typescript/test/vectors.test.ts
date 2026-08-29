import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  NodeBuilder,
  buildNodeSignatureInput,
  buildProgramObject,
  bytesToHex,
  decodeNode,
  newDigest,
  newReleaseSalt,
  verifyNode,
  verifyProgramObject
} from "../src/index.js";
import { parseArtifact } from "../src/wire/codec.js";
import { TestOnlyLocalNodeSigner } from "../src/testing/index.js";

interface Vector {
  seed: string;
  program: {
    name: string;
    published_at_ms: string;
    publisher_public_key: string;
    description: string;
    cover_seed_hash: string;
    release_salt: string;
    cbor: string;
    stream_id: string;
  };
  nodes: Array<{
    kind: number;
    node_id: string;
    node_document_cbor: string;
    node_signature_input: string;
    publisher_node_signature: string;
    payload: string;
    payload_hash: string;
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
  const program = buildProgramObject({
    name: vector.program.name,
    publishedAtMs: BigInt(vector.program.published_at_ms),
    publisherPublicKey: signer.publicKey(),
    description: vector.program.description,
    coverSeedHash: newDigest(hex(vector.program.cover_seed_hash)),
    releaseSalt: newReleaseSalt(hex(vector.program.release_salt))
  });
  assert.equal(bytesToHex(program.bytes), vector.program.cbor);
  assert.equal(bytesToHex(program.streamId), vector.program.stream_id);
  const verified = verifyProgramObject(program.streamId, program.bytes);
  const builder = new NodeBuilder(program.streamId, signer);
  for (const expected of vector.nodes) {
    const generated = expected.kind === 2
      ? await builder.buildNextData(hex(expected.payload))
      : await builder.buildEnd();
    assert.equal(bytesToHex(generated.objectBytes), expected.cbor);
    const decoded = decodeNode(hex(expected.cbor));
    assert.equal(decoded.kind, expected.kind);
    assert.equal(decoded.document.nodeId.toString(), expected.node_id);
    assert.equal(bytesToHex(decoded.documentBytes), expected.node_document_cbor);
    assert.equal(bytesToHex(buildNodeSignatureInput(decoded.kind, decoded.documentBytes)), expected.node_signature_input);
    assert.equal(bytesToHex(decoded.signature), expected.publisher_node_signature);
    assert.equal(bytesToHex(decoded.document.payloadHash), expected.payload_hash);
    assert.equal(bytesToHex(decoded.payload ?? new Uint8Array()), expected.payload);
    assert.doesNotThrow(() => verifyNode(hex(expected.cbor), program.streamId, verified));
  }
});

test("TypeScript consumes the shared invalid top-level vectors", () => {
  const invalid = JSON.parse(readFileSync(new URL("../../../testdata/v1/invalid-vectors.json", import.meta.url), "utf8")) as Array<{ name: string; code: string; hex: string }>;
  for (const vector of invalid) {
    assert.throws(() => parseArtifact(hex(vector.hex)), (error: unknown) => (error as { code?: string }).code === vector.code, vector.name);
  }
});
