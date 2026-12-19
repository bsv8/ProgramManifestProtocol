# streamseed

StreamSeed V1 TypeScript SDK：发布者签名、无头、连续媒体块节点文件。核心只负责确定性 CBOR、MasterSeed Seed Hash、节点签名验证和按 hash 获取，不实现网络、供应商发现、缓存、播放器或 BitFS 采购。

运行环境要求 Node.js `>=20` 或支持 ES2022/Web Crypto 的现代浏览器；核心二进制接口使用 `Uint8Array`，`publishedAtMs`、`nodeId` 和 `payloadSize` 使用 `bigint`。

## 安装

```sh
pnpm add streamseed
```

## 最小流程

```ts
import {
  NodeBuilder,
  buildProgramObject,
  newChannelPublicKey,
  newReleaseSalt,
  verifyNodeObject,
  verifyProgramObject
} from "streamseed";
import type { NodeSigner } from "streamseed";

declare const signer: NodeSigner;
declare const coverBytes: Uint8Array;
declare const releaseSaltBytes: Uint8Array;
declare const channelKeyBytes: Uint8Array;

const program = await buildProgramObject({
  name: "我的节目",
  publishedAtMs: 1n,
  nodePublisherKey: signer.publicKey(),
  description: "简介",
  coverMediaType: "image/jpeg",
  coverBytes,
  releaseSalt: newReleaseSalt(releaseSaltBytes),
  channelPublisherKey: newChannelPublicKey(channelKeyBytes)
});

const builder = new NodeBuilder(program.streamId, signer);
const node = await builder.buildNextData([
  new TextEncoder().encode("media block 0"),
  new TextEncoder().encode("media block 1")
]);
const verifiedProgram = await verifyProgramObject(program.streamId, program.bytes);
const verifiedNode = await verifyNodeObject(
  node.objectBytes,
  node.seedHash,
  node.document.nodeId,
  verifiedProgram
);
console.log(verifiedNode.mediaBlocks);
```

`buildProgramObject`、`verifyProgramObject`、`decodeNode`、`parseArtifact` 和 `verifyNodeObject` 都是异步 API；官方 MasterSeed `createSeed` 需要对完整文件分块。`encodeProgramInfo`、`encodeNode` 和 `decodeProgramObject` 保持同步。

## 媒体块与前序引用

DATA 的 `mediaContainer` 是 exact `[bstr, ...]` CBOR，`mediaBlocks` 返回其中的媒体块副本。`payloadSize`/`payloadHash` 绑定完整容器 CBOR，而不是拼接后的媒体字节。每个节点最多携带 64 条 `i-1, i-2, ...` 引用；每条引用是前序完整节点文件的 MasterSeed Seed Hash。

`NodeBuilder.state()` 返回下一序号、近期引用、sealed、exhausted 和引用数量；使用 `NodeBuilder.restore(streamId, signer, state)` 恢复。默认引用最近 16 条。

宿主已经通过 BitFS 验收完整文件 Seed Hash 时，可调用同步的 `verifyNodeObjectWithSeedHash(data, seedHash, nodeId, verifiedProgram)` 避免重复计算 MasterSeed。普通场景应使用 `verifyNodeObject`。

## 点对点控制

`buildProgramQuote`、`buildNodeRequest`、`buildControlError` 生成 `/streamseed/control/1.0.0` 上的确定性 CBOR 控制消息；`decodeControl` 严格解析，`verifyControl` 验证 strict-DER/low-S secp256k1 签名及认证 remote key。控制消息不进入普通 BitFS Artifact 流。

## 获取 ProgramInfo

`resolveProgram(streamId, getter, signal?)` 返回已验证节目单。需要在供应商读取阶段限制内存时使用 `resolveProgramReader`，支持 `AsyncIterable<Uint8Array>` 和 `ReadableStream<Uint8Array>`。所有等待与 MasterSeed 计算都传播 `AbortSignal`，取消返回 `CANCELLED`。

## 信任与复制

`VerifiedProgram` 只能由 SDK 验证流程生成；普通对象不能伪造。`VerifiedNode`、`DecodedNode`、`ProgramInfo`、`NodeDocument` 和 `Artifact` 的字节 getter 都返回深拷贝，包括封面、公钥、引用和媒体块。

错误应读取 `StreamSeedError.code`。常见代码包括 `SEED_HASH_MISMATCH`、`STREAM_ID_MISMATCH`、`NODE_ID_MISMATCH`、`INVALID_REFERENCE`、`INVALID_MEDIA_CONTAINER`、`PAYLOAD_HASH_MISMATCH`、`SIGNATURE_MISMATCH`、`FIELD_TOO_LARGE` 和 `INVALID_VERIFIED_PROGRAM`。

## 发布节目单

静态与直播节目单从独立子路径导入，不与旧 `ProgramInfo` 入口混淆：

```ts
import { encodeProgramManifest, decodeProgramManifest } from "streamseed/manifest";
import type { LiveProgramManifest } from "streamseed/manifest";

declare const coverBytes: Uint8Array;
const manifest: LiveProgramManifest = {
  schema: "bsv8.program-manifest",
  version: 1,
  kind: "live",
  title: "城市夜景直播",
  description: "",
  cover: { mediaType: "image/png", data: coverBytes },
  source: {
    transport: "streamseed",
    sessionId: "live_city_walk_01",
    streamId: "1111111111111111111111111111111111111111111111111111111111111111"
  }
};
const bytes = encodeProgramManifest(manifest);
const decoded = decodeProgramManifest(bytes);
```

`encodeProgramManifest` 和 `decodeProgramManifest` 是同步 API，输入输出使用 `Uint8Array`，不设固定大小上限。点播（`kind: "vod"`）三选一引用视频（`video` 单文件、`episodes` 多集、`seasons` 多季），封面与截图使用 `{ mediaType, seedHash }` 引用，`screenshots` 与 `seeds` 必填，`seeds` 按 Seed Hash 升序携带每个被引用文件的原始 Seed；直播封面内嵌原始字节。解码错误使用 `ProgramManifestError.code` 和 `path`；`path` 是 RFC 6901 JSON Pointer。

## 本地开发

```sh
pnpm install --frozen-lockfile
pnpm run build
pnpm run pack:check
```

生产包不提供本地私钥 signer。生产环境应实现 typed `NodeSigner` 并接入 Web Crypto、Vault、HSM 或远程签名服务；可运行 `examples/typescript-basic` 查看最小接入示例。
