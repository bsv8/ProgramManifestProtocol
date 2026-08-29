import {
  NodeBuilder,
  buildProgramObject,
  verifyNode,
  verifyProgramObject
} from "../../typescript/dist/index.js";
import { TestOnlyLocalNodeSigner } from "../../typescript/dist/testing/index.js";

// 仅为可重复演示；生产代码应实现 NodeSigner 并接入 Web Crypto、Vault、HSM 或远程签名服务。
const seed = Uint8Array.from("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60".match(/../g), (value) => Number.parseInt(value, 16));
const signer = TestOnlyLocalNodeSigner.fromSeed(seed);
const program = buildProgramObject({
  name: "StreamSeed 示例节目",
  publishedAtMs: 1n,
  publisherPublicKey: signer.publicKey(),
  description: "payload 由应用自行解释",
  coverSeedHash: new Uint8Array(32),
  releaseSalt: Uint8Array.from([1, ...new Uint8Array(31)])
});
const builder = new NodeBuilder(program.streamId, signer);
await builder.buildNextData(new TextEncoder().encode("node 0"));
const node1 = await builder.buildNextData(new TextEncoder().encode("node 1"));
const verifiedProgram = verifyProgramObject(program.streamId, program.bytes);
const checked = verifyNode(node1.objectBytes, program.streamId, verifiedProgram);
console.log(`stream_id=${Array.from(program.streamId, (byte) => byte.toString(16).padStart(2, "0")).join("")} node_id=${checked.document.nodeId} payload_bytes=${checked.payload.length}`);
