# StreamSeed

**Publisher-Authenticated Headerless Sequential Block Stream Protocol**

StreamSeed 是 Go/TypeScript 双语言 SDK 与字节协议，用发布者签名的独立 Node 包裹连续产生的不透明
payload。一个 DATA Node 在线上只有一个 payload 字节容器，但该容器可以聚合 1～N 个原始媒体包；聚合
数量和包边界由打包者及上层媒体格式决定。`node_id` 标识 StreamSeed Node，不标识原始媒体包。消费者
可以从任意已知 Node ID 进入；数据链没有头包依赖，也不解释 payload 内部格式。

ProgramInfo 确定性 CBOR 的 SHA-256 是 `stream_id`。ProgramInfo 与 MasterSeed seed 可以复用应用提供的
`GetByHash(hash)` 获取路径；流 Node 单独按 `(stream_id, node_id)` 获取。

仓库已包含 V1 Go/TypeScript 核心 SDK 初始实现（版本 `0.1.0`）。协议仍以 CDDL 为唯一 wire 真值。

## 五分钟示例（Go）

```go
signer, _ := node.NewLocalNodeSignerFromSeed(testOnlySeed)
salt, _ := protocol.GenerateReleaseSalt()
programObject, _ := program.BuildProgramObject(program.ProgramInfo{
    Name: "我的节目", PublishedAtMS: 1,
    PublisherPublicKey: signer.PublicKey(),
    Description: "简介", CoverSeedHash: coverSeedHash, ReleaseSalt: salt,
})

builder, _ := node.NewNodeBuilder(programObject.StreamID, signer)
node0, _ := builder.BuildNextData(ctx, payload)
// node1 可以脱离 node0 独立验证；不要求先取得链首。
node1, _ := builder.BuildNextData(ctx, nextPayload)
verifiedProgram, _ := program.VerifyProgramObject(programObject.StreamID, programObject.Bytes())
verifiedNode, _ := node.VerifyNode(node1.ObjectBytes(), programObject.StreamID, verifiedProgram)
_ = verifiedNode.Payload()
```

`testOnlySeed` 仅用于示例结构；生产代码应使用安全随机源或外部密钥托管，不能把测试私钥带入生产。

## 五分钟示例（TypeScript）

```ts
import { NodeBuilder, buildProgramObject, verifyNode, verifyProgramObject } from "streamseed";
import type { NodeSigner } from "streamseed";
// 生产 signer 由应用接入 Web Crypto、Vault、HSM 或远程签名服务。
declare const signer: NodeSigner;
declare const coverSeedHash: Uint8Array;
declare const releaseSalt: Uint8Array;
declare const payload: Uint8Array;
const program = buildProgramObject({
  name: "我的节目", publishedAtMs: 1n,
  publisherPublicKey: signer.publicKey(), description: "简介",
  coverSeedHash, releaseSalt
});
const builder = new NodeBuilder(program.streamId, signer);
const node = await builder.buildNextData(payload);
const verified = verifyProgramObject(program.streamId, program.bytes);
const checked = verifyNode(node.objectBytes, program.streamId, verified);
```

TypeScript 的 `nodeId`/`publishedAtMs` 必须是 `bigint`；二进制接口使用 `Uint8Array`，核心实现不依赖
Node `Buffer`。

`VerifiedProgram`、`VerifiedNode` 和 `Artifact` 的字节字段通过只读 getter 返回副本；调用方不能用普通
对象伪造 `VerifiedProgram`。Go 对应使用 `Bytes()`、`ObjectBytes()`、`Payload()` 等副本 getter。
TypeScript 的 `Digest`、`StreamID`、`PublicKey`、`Signature`、`ReleaseSalt` 是 branded types，需通过
构造/解析函数获得。

## 检查

```text
go test ./...
go vet ./...
cd typescript && npm ci && npm run check
./scripts/check.sh
```

API 语义、复制规则和安全边界见 [API 文档](docs/api.md) 与 [安全说明](docs/security.md)。

## V1 文档

- [需求与协议边界](docs/streamseed-v1-需求文档.md)
- [Wire 格式唯一真值 CDDL](spec/v1/wire-messages.cddl)
- [Wire 协议中文说明](docs/protocol/wire-messages.zh.md)
- [协议文档入口](spec/streamseed-v1.md)
- [Go/TypeScript SDK 实施工单](施工单/20260828/001-streamseed-v1-go-typescript-sdk施工单.md)
