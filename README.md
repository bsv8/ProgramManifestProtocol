# StreamSeed

**Publisher-Authenticated Headerless Sequential Media-Block Stream Protocol**

StreamSeed 将连续产生的媒体块组织成可独立获取和验证的节点文件。发布者通过 Channel 通知观众最新节点；观众按节目单的 Seed Hash 发现卖家，通过现有 BitFS 购买节目单和节点文件。直播、断线补齐和停播回放共用同一批文件。Go 与 TypeScript SDK 实现同一 `v1` 字节协议。

## V1 核心

- ProgramInfo 是十项确定性 CBOR，内嵌封面字节、Ed25519 节点公钥和压缩 secp256k1 Channel 公钥。
- 所有完整文件（ProgramInfo、DATA、END）使用官方 MasterSeed SDK 对完整字节计算 Seed Hash。
- DATA 的媒体容器是 `[bstr, ...]`，每项为一个非空完整媒体块；`payloadSize`/`payloadHash` 绑定容器的 exact CBOR 字节。
- NodeDocument 包含最多 64 条严格降序的紧邻前序引用；引用携带前序完整节点文件的 MasterSeed Seed Hash。
- Node 签名覆盖 Kind 和 exact NodeDocument CBOR。END 的媒体摘要仍为 `SHA-256(empty)`，但 END 完整文件有自己的 MasterSeed Seed Hash。
- 节点可独立验证；连续补齐、冲突检测和购买调度由宿主实现。

Wire 唯一真值是 [`spec/v1/wire-messages.cddl`](spec/v1/wire-messages.cddl)，点对点控制消息见 [`spec/v1/control-messages.cddl`](spec/v1/control-messages.cddl)，中文字段说明见 [`docs/protocol/wire-messages.zh.md`](docs/protocol/wire-messages.zh.md) 与 [`docs/protocol/control-messages.zh.md`](docs/protocol/control-messages.zh.md)。

## 五分钟示例（Go）

```go
signer, _ := node.NewLocalNodeSignerFromSeed(testOnlySeed)
salt, _ := protocol.GenerateReleaseSalt()
channelKeyBytes, _ := hex.DecodeString("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
channelKey, _ := protocol.NewChannelPublicKey(channelKeyBytes)
programObject, _ := program.BuildProgramObject(program.ProgramInfo{
    Name: "我的节目", PublishedAtMS: 1,
    NodePublisherKey: signer.PublicKey(), Description: "简介",
    CoverMediaType: "image/jpeg", CoverBytes: coverBytes,
    ReleaseSalt: salt, ChannelPublisherKey: channelKey,
})

builder, _ := node.NewNodeBuilder(programObject.StreamID(), signer)
node0, _ := builder.BuildNextData(context.Background(), [][]byte{[]byte("media block 0")})
node1, _ := builder.BuildNextData(context.Background(), [][]byte{[]byte("media block 1"), []byte("media block 2")})
verifiedProgram, _ := program.VerifyProgramObject(programObject.StreamID(), programObject.Bytes())
verifiedNode, _ := node.VerifyNodeObject(node1.ObjectBytes(), node1.SeedHash(), node1.Document().NodeID, verifiedProgram)
_ = verifiedNode.MediaBlocks()
_ = node0.SeedHash()
```

`testOnlySeed` 仅用于示例结构；生产代码应使用安全随机源或外部密钥托管。

## 五分钟示例（TypeScript）

```ts
import { NodeBuilder, buildProgramObject, newChannelPublicKey, newReleaseSalt, verifyNodeObject, verifyProgramObject } from "streamseed";
import type { NodeSigner } from "streamseed";

declare const signer: NodeSigner;
declare const coverBytes: Uint8Array;
declare const releaseSalt: Uint8Array;
declare const channelPublisherKey: Uint8Array;

const program = await buildProgramObject({
  name: "我的节目", publishedAtMs: 1n,
  nodePublisherKey: signer.publicKey(), description: "简介",
  coverMediaType: "image/jpeg", coverBytes, releaseSalt: newReleaseSalt(releaseSalt),
  channelPublisherKey: newChannelPublicKey(channelPublisherKey),
});
const builder = new NodeBuilder(program.streamId, signer);
await builder.buildNextData([new TextEncoder().encode("media block 0")]);
const node1 = await builder.buildNextData([
  new TextEncoder().encode("media block 1"),
  new TextEncoder().encode("media block 2"),
]);
const verifiedProgram = await verifyProgramObject(program.streamId, program.bytes);
const verifiedNode = await verifyNodeObject(node1.objectBytes, node1.seedHash, node1.document.nodeId, verifiedProgram);
console.log(verifiedNode.mediaBlocks);
```

TypeScript 的 `publishedAtMs`、`nodeId` 和 `payloadSize` 使用 `bigint`。官方 `masterseed@1.1.0` 的 `createSeed` 是异步接口，因此节目单构造/验证、节点解码/验证和 wire 路由也是异步。

## 构造状态与验证入口

- `NodeBuilder` 默认写入最近 16 条引用，并维护最多 64 条已提交引用。
- `State()` / `state()` 可持久化下一序号、近期引用、sealed、exhausted 和引用数量；重启使用 `RestoreNodeBuilder` / `NodeBuilder.restore` 恢复。
- `VerifyNodeObject` / `verifyNodeObject` 接收完整字节、期望 Seed Hash、期望序号和已验证节目单。
- 宿主已通过 BitFS 完整组装并验收 Seed Hash 时，可使用 `VerifyNodeObjectWithSeedHash` / `verifyNodeObjectWithSeedHash` 复用同一语义验证，避免重复计算 MasterSeed。

## 检查

```sh
go test ./...
go vet ./...
cd typescript
pnpm install --frozen-lockfile
pnpm run check
pnpm run pack:check
cd ..
node scripts/interop-check.mjs
```

工程仓长期交叉入口：

```sh
cd ../BSV8_Engineering
pnpm run parity:streamseed
```

API 语义见 [`docs/api.md`](docs/api.md)，安全边界见 [`docs/security.md`](docs/security.md)。
