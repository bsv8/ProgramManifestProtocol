# streamseed

StreamSeed V1 TypeScript SDK：发布者签名、无头、连续 Node 的不透明 payload 外壳。
本包只负责 deterministic CBOR、`streamId`、Node 签名验证和按 hash 获取，不负责网络、供应商发现、缓存、播放器或 payload 内部格式。

一个 DATA Node 在线上只有一个 payload 字节容器；该容器可以聚合 1～N 个原始媒体包。聚合数量和包边界
由打包者及上层媒体格式决定；`nodeId` 标识 StreamSeed Node，不标识原始媒体包，`payloadSize` 和
`payloadHash` 针对聚合后的完整容器。

## 安装

```sh
npm install streamseed
```

运行环境要求 Node.js `>=20`；核心二进制接口使用 `Uint8Array`，`publishedAtMs`、`nodeId` 和 `payloadSize` 使用 `bigint`。

## 最小流程

```ts
import {
  buildProgramObject,
  verifyProgramObject,
  verifyNode,
  NodeBuilder,
  newDigest,
  newReleaseSalt
} from "streamseed";
import type { NodeSigner } from "streamseed";

// 生产环境实现 NodeSigner，连接 Web Crypto、Vault、HSM 或远程签名服务。
declare const signer: NodeSigner;
declare const coverSeedHash: Uint8Array;
declare const releaseSalt: Uint8Array;
declare const payload: Uint8Array;
const program = buildProgramObject({
  name: "我的节目",                         // NFC 节目名称
  publishedAtMs: 1n,                         // 发布者声明的 Unix 毫秒
  publisherPublicKey: signer.publicKey(),    // 严格 Ed25519 公钥
  description: "简介",                      // NFC 简介，可为空
  coverSeedHash: newDigest(coverSeedHash),   // 32 字节封面 seed hash
  releaseSalt: newReleaseSalt(releaseSalt)   // 非全零发行盐
});

const builder = new NodeBuilder(program.streamId, signer);
const node = await builder.buildNextData(payload);
const verifiedProgram = verifyProgramObject(program.streamId, program.bytes);
const verifiedNode = verifyNode(node.objectBytes, program.streamId, verifiedProgram);
console.log(verifiedNode.payload?.byteLength);
```

`verifyProgramObject` 返回的 `VerifiedProgram` 不是普通接口对象：它只能由 SDK 验证流程生成，`verifyNode`
会拒绝自行拼装的对象。`VerifiedProgram`、`VerifiedNode`、`Artifact` 的 byte getter 都返回副本。

## 获取 ProgramInfo

`resolveProgram(streamId, getByHash)` 适合已有 `Promise<Uint8Array>` 的 getter；需要在供应商读取过程中
限制内存时使用：

```ts
const verified = await resolveProgramReader(
  streamId,
  async () => byteStream,       // AsyncIterable<Uint8Array> 或 ReadableStream<Uint8Array>
  128 * 1024
);
```

`resolveProgramWithMaxBytes` 可为已有 bytes getter 增加返回值上限，但不能约束 getter 内部已经完成的分配。
传入 `AbortSignal` 后，即使 signer、getter 或流读取已经进入等待，取消也会立即以 `CANCELLED` 结束 SDK
调用；ReadableStream 会触发 `reader.cancel()`，AsyncIterable 会触发迭代器 `return()`。NodeBuilder 的
取消和失败不会提交当前 Node ID；排队任务取消也不会提前释放内部串行链，后续 Node 仍按顺序等待。

## signer 与安全边界

生产包根入口不导出本地 seed signer。测试和互操作 fixture 如需固定 RFC 8032 seed，可显式使用
仓库测试入口中的 `TestOnlyLocalNodeSigner`；该实现把私钥放在 JavaScript 内存中，不能作为生产
密钥保护或 HSM 替代品。协议验证使用锁定版本的 `@noble/curves` / `@noble/hashes` 适配层。

错误应读取 `StreamSeedError.code`，不要解析错误文本。常见代码包括 `STREAM_ID_MISMATCH`、
`PUBLISHER_KEY_MISMATCH`、`PAYLOAD_HASH_MISMATCH`、`SIGNATURE_MISMATCH`、`FIELD_TOO_LARGE` 和
`INVALID_VERIFIED_PROGRAM`。

## 字段类型

| 字段 | 含义 | TypeScript 类型 |
|---|---|---|
| `streamId` | ProgramInfo exact CBOR 的 SHA-256 | `StreamID` |
| `nodeId` | stream 内递增编号 | `bigint` |
| `publisherPublicKey` | Node 发布者 Ed25519 公钥 | `PublicKey` |
| `payloadHash` | 聚合后完整 payload 字节容器的 SHA-256 | `Digest` |
| `releaseSalt` | 本次发行的非全零随机盐 | `ReleaseSalt` |

协议固定 ProgramInfo 上限为 128 KiB，单个 DATA payload 上限为 16 MiB。Node 可脱离前序 Node 独立验证；
`NodeBuilder` 只在构造和签名复验成功后推进编号，END 成功后 sealed。

## 本地开发

```sh
npm ci
npm run check
npm pack --dry-run
```

发布包本 README 已包含使用所需的安全边界和字段说明；完整 wire CDDL 由协议发布仓库维护。
