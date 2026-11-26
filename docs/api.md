# StreamSeed V1 SDK API

数组字段顺序和字节格式以 [`spec/v1/wire-messages.cddl`](../spec/v1/wire-messages.cddl) 为准。

## 信任层级

| API | 结果含义 |
|---|---|
| `DecodeProgramObject` / `decodeProgramObject` | 结构、字段限制和确定性 CBOR 合法；不证明文件身份 |
| `DecodeNode` / `decodeNode` | 结构、媒体容器、引用和摘要内部一致；不证明目标节目或签名 |
| `VerifyProgramObject` / `verifyProgramObject` | exact bytes 的 MasterSeed Seed Hash 等于期望 stream ID |
| `ResolveProgram` / `resolveProgram` | 通过调用方 getter 取得完整节目单字节并完成上述验证 |
| `VerifyNodeObject` / `verifyNodeObject` | 完整文件 Seed Hash、期望序号、节目公钥、媒体摘要、引用结构和签名全部通过 |
| `VerifyNodeObjectWithSeedHash` / `verifyNodeObjectWithSeedHash` | 调用方已通过 BitFS 验收完整文件 Seed Hash 时，复用同一节点语义验证 |

`VerifiedProgram` 只能由 SDK 验证流程生成。不要只验证 Node 自带公钥就把它当作目标流已认证。

## ProgramInfo

```text
[1, 1, name, publishedAtMs, nodePublisherKey, description,
 coverMediaType, coverBytes, releaseSalt, channelPublisherKey]
```

- `nodePublisherKey`：32 字节严格 Ed25519 公钥。
- `channelPublisherKey`：33 字节规范压缩 secp256k1 公钥。
- `coverMediaType`：`image/jpeg`、`image/png` 或 `image/webp`。
- `coverBytes`：最多 1 MiB；SDK 不解码图像。
- 完整 ProgramInfo 最多 1 MiB + 128 KiB。
- `streamId = MasterSeed.SeedHash(exact ProgramInfo CBOR)`，不是普通 SHA-256。

Go `ProgramObject.Info()` 和 TS `program.info` 返回深拷贝。封面、公钥和发行盐不会暴露内部可变数组。

## 媒体容器与节点

```text
Ref          = [nodeId, nodeSeedHash]
NodeDocument = [streamId, nodeId, nodePublisherKey, payloadSize, payloadHash, refs]
DATA         = [1, 2, exactNodeDocumentCbor, signature, exactMediaArrayCbor]
END          = [1, 3, exactNodeDocumentCbor, signature]
```

- DATA 媒体容器为 1–4096 个非空 `bstr`，完整容器 CBOR 最多 16 MiB。
- `payloadSize`/`payloadHash` 绑定 exact 媒体容器 CBOR；普通 SHA-256 只用于该内容摘要。
- 序号 0 的 refs 为空；序号 `i>0` 必须有 1–`min(i,64)` 条严格 `i-1, i-2, ...` 引用。
- END 的 `payloadSize=0`、`payloadHash=SHA-256(empty)`；END 完整文件仍有独立 MasterSeed Seed Hash。
- 完整 Node 最多 16 MiB + 4096 字节。

Go 使用 `MediaBlocks()` / `MediaContainer()`，TS 使用 `mediaBlocks` / `mediaContainer`。旧 `Payload()` / `payload` 仅是 exact 媒体容器 CBOR 的兼容别名。

## NodeBuilder 与恢复

Go：

```go
builder, _ := node.NewNodeBuilder(streamID, signer)
data, _ := builder.BuildNextData(ctx, [][]byte{block0, block1})
state := builder.State()
restored, _ := node.RestoreNodeBuilder(streamID, signer, state)
_, _ = restored.BuildEnd(ctx)
```

TS：

```ts
const builder = new NodeBuilder(streamId, signer);
const data = await builder.buildNextData([block0, block1]);
const restored = NodeBuilder.restore(streamId, signer, builder.state());
await restored.buildEnd();
```

状态包含 `NextNodeID`/`nextNodeId`、`RecentRefs`/`recentRefs`、`Sealed`/`sealed`、`Exhausted`/`exhausted` 和 `ReferenceCount`/`referenceCount`。只有构造、签名复验和完整文件 Seed Hash 计算成功后才提交内存状态。宿主负责先持久化不可变节点文件，再以状态前置条件提交发布状态；builder 本身不实现磁盘或 CAS。

## 点对点控制消息

`control` 包提供 `/streamseed/control/1.0.0` 上的 ProgramQuote、NodeRequest 和 ControlError。消息是确定性 CBOR，签名复用 32 字节摘要 signer 的 strict-DER/low-S secp256k1 实现。`Verify` 同时检查签名公钥与已认证连接 remote key；宿主仍负责过期、需求、报价、节目索引、价格和可售性检查。

控制消息与普通 BitFS Kind 1–13 使用不同 stream。每个节点文件仍在 `/bitfs/wire/1.0.0` 上单独建立会话。

## 取消与异步

- Go resolver 把 `context.Context` 传入 MasterSeed 验证；Node 构造在 Seed Hash 计算阶段也检查取消。
- TS `buildProgramObject`、`verifyProgramObject`、`decodeNode`、`parseArtifact`、`parseArtifactAs` 和 `verifyNodeObject` 均为异步。
- TS 在异步 MasterSeed 计算前复制不可变快照，哈希和解析始终使用同一份字节。
- `NodeBuilder.buildNextData` 在入队时复制媒体块，排队期间调用方修改输入不会改变待构造内容。
- pending signer/getter/read 取消返回 `CANCELLED`；reader 会被取消，异步迭代器会收到 `return()`。

## 复制规则

所有 exact bytes、封面、公钥、refs、媒体块和完整对象在 SDK 边界深拷贝。Go 返回对象的字节字段通过方法读取；TS 通过 getter 读取。调用方可以修改收到的副本，但不能修改认证结果内部状态。

## 稳定错误

| 语义 | Code |
|---|---|
| 完整文件 Seed Hash 不匹配 | `SEED_HASH_MISMATCH` |
| 节目单流 ID 不匹配或 Node 所属流不匹配 | `STREAM_ID_MISMATCH` |
| 期望节点序号不匹配 | `NODE_ID_MISMATCH` |
| 引用数量、顺序或结构错误 | `INVALID_REFERENCE` |
| 媒体数组、空块或数量错误 | `INVALID_MEDIA_CONTAINER` |
| 封面 MIME 不支持 | `UNSUPPORTED_MEDIA_TYPE` |
| 媒体容器摘要不匹配 | `PAYLOAD_HASH_MISMATCH` |
| 签名编码/验签失败 | `INVALID_SIGNATURE_ENCODING` / `SIGNATURE_MISMATCH` |
| 尺寸超限 | `FIELD_TOO_LARGE` |

Go 使用 `protocol.CodeOf(err)`，TS 使用 `error instanceof StreamSeedError` 后读取 `error.code`。
