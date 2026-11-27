import {
  NodeBuilder,
  buildNodeSignatureInput,
  buildProgramObject,
  encodeNodeDocument,
  newChannelPublicKey,
  newPublicKey,
  newSignature,
  verifyNodeObject,
  verifyProgramObject
} from "../../typescript/dist/index.js";

// 示例使用 Web Crypto 托管本次进程生成的 Ed25519 密钥；生产环境可替换为 Vault/HSM/远程 signer。
const keyPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
const publicKey = newPublicKey(new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey)));
const signer = {
  publicKey: () => publicKey,
  async signNode(fields) {
    const documentBytes = encodeNodeDocument(fields.document);
    const input = buildNodeSignatureInput(fields.kind, documentBytes);
    return newSignature(new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, keyPair.privateKey, input)));
  }
};
const channelPublisherKey = newChannelPublicKey(Uint8Array.from(
  "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".match(/../g),
  (value) => Number.parseInt(value, 16)
));
const program = await buildProgramObject({
  name: "StreamSeed 示例节目",
  publishedAtMs: 1n,
  nodePublisherKey: signer.publicKey(),
  description: "媒体块由应用自行解释",
  coverMediaType: "image/jpeg",
  coverBytes: Uint8Array.of(0xff, 0xd8, 0xff, 0xd9),
  releaseSalt: Uint8Array.from([1, ...new Uint8Array(31)]),
  channelPublisherKey
});
const builder = new NodeBuilder(program.streamId, signer);
await builder.buildNextData([new TextEncoder().encode("node 0")]);
const node1 = await builder.buildNextData([
  new TextEncoder().encode("node 1"),
  new TextEncoder().encode("media block 2")
]);
const verifiedProgram = await verifyProgramObject(program.streamId, program.bytes);
const checked = await verifyNodeObject(node1.objectBytes, node1.seedHash, node1.document.nodeId, verifiedProgram);
console.log(`stream_id=${Array.from(program.streamId, (byte) => byte.toString(16).padStart(2, "0")).join("")} node_id=${checked.document.nodeId} media_blocks=${checked.mediaBlocks?.length} container_bytes=${checked.mediaContainer?.length}`);
