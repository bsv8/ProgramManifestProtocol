# StreamSeed V1 SDK API

本文只记录实现层 API 语义；数组字段顺序和字节格式仍以
[`spec/v1/wire-messages.cddl`](../spec/v1/wire-messages.cddl) 为准。

## 信任层级

| API | 结果含义 |
|---|---|
| `DecodeProgramObject` / `decodeProgramObject` | 结构、字段限制和 deterministic CBOR 合法；不证明 hash 所属关系 |
| `DecodeNode` / `decodeNode` | 结构以及 DATA payload size/hash 内部一致；不证明目标节目或签名 |
| `VerifyProgramObject` / `verifyProgramObject` | exact bytes 的 SHA-256 等于传入 stream ID |
| `ResolveProgram` / `resolveProgram` | 通过调用方 `GetByHash` 取得对象，并完成上面的 hash 验证 |
| `VerifyNode` / `verifyNode` | 目标 stream、公钥、payload 绑定和 Node Ed25519 签名全部通过 |

不要把 Decode 结果命名为 trusted/authenticated，也不要只验证 Node 自带公钥就当作目标 stream 的公钥。
`VerifiedProgram` 是 SDK 验证流程产生的认证对象，不是可由调用方填充的结构体；`VerifyNode` 会拒绝零值、
普通对象或其他未获 SDK 认证的值。

## Go

Go module 是 `github.com/bsv8/StreamSeed`。常用类型位于 `program`、`node`、`protocol`，根包
`streamseed` 提供别名 facade。

- `program.BuildProgramObject`：输入 `ProgramInfo`，自动 NFC 规范化名称/简介，返回 CBOR、`StreamID`。
- `program.VerifyProgramObject`：先 hash 后严格解析。
- `program.ResolveProgram(ctx, streamID, getter)`：`getter` 签名是
  `func(context.Context, protocol.Digest) ([]byte, error)`。
- `program.ResolveProgramWithMaxBytes`：为 bytes getter 增加调用方上限；供应商回调已经完成的分配不受控制。
- `program.ResolveProgramReader`：接收 `io.ReadCloser`，在读取阶段最多缓存 `maxBytes+1` 字节并负责关闭 reader。
- `node.BuildDataNode` / `node.BuildEndNode`：接收 `context.Context`、`NodeFields`、payload 和
  typed `NodeSigner`，返回 `BuiltNode`。
- `node.VerifyNode`：接收任意 Node、期望 `StreamID` 和 `program.VerifiedProgram`，不读取前序 Node。
- `node.NewNodeBuilder`：省略起始 ID 时从 `0` 开始；恢复时传入持久化的下一个 `protocol.NodeID`。

Go 返回对象的 byte 字段不再公开为 slice：`ProgramObject.Bytes()`、`DecodedProgram.ObjectBytes()`、
`BuiltNode.ObjectBytes()`、`BuiltNode.Payload()`、`VerifiedNode.ObjectBytes()` 和
`VerifiedNode.Payload()` 都返回独立副本。

`NodeBuilder` 只有签名、编码和本地复验全部成功后才推进 ID；END 成功后 sealed。发布者应在对外发布
Node 前持久化 Node 和下一个 ID，builder 本身不负责持久化。

TypeScript `NodeBuilder` 将任务本身串成内部 Promise 链。排队任务即使被调用方取消，也只会立即结束该
调用方的等待，不会提前释放队列；该任务会在前序任务结束后被跳过，后续任务仍按原顺序执行。因此取消
不会让两个任务同时使用同一个 `node_id`。

一个 DATA Node 只有一个线上 payload 字节容器，但容器可以聚合 1～N 个原始媒体包。聚合数量和包边界
由打包者及上层媒体格式决定；`node_id` 标识 StreamSeed Node，不标识原始媒体包，`payload_size` 与
`payload_hash` 针对聚合后的完整容器。

## TypeScript

进入点是 `streamseed` 包。名称与 Go 对应但采用 JavaScript 命名风格：`buildProgramObject`、
`verifyNode`、`resolveProgram`、`NodeBuilder`。

- `publishedAtMs`、`nodeId`、`payloadSize` 都是 `bigint`；JSON/日志请使用十进制字符串。
- 所有输入数组在进入模型和返回结果时复制；修改调用方数组不会修改已返回对象。
- `GetByHash` 是 `async (hash: Digest, signal?: AbortSignal) => Promise<Uint8Array>`。
- `resolveProgramWithMaxBytes` 为 bytes getter 加返回值上限；`resolveProgramReader` 可在
  `AsyncIterable<Uint8Array>` 或 `ReadableStream<Uint8Array>` 消费阶段限制内存。
- `Digest`、`StreamID`、`PublicKey`、`Signature`、`ReleaseSalt` 是编译期 branded types，不能互相直接赋值。
- 根入口和发布包都不导出本地 seed signer；仓库互操作测试使用源码中的 `TestOnlyLocalNodeSigner`。
- signer 是 `publicKey()` + `signNode(fields, signal?)` 的 async typed 接口。
- 所有接收 `AbortSignal` 的等待都支持事后取消：pending signer/getter 会立即返回 `CANCELLED`；流式
  resolver 会调用 `ReadableStream` reader 的 `cancel()`，或调用异步迭代器的 `return()`。

## 尺寸与错误

ProgramInfo 完整对象最多 128 KiB；名称最多 1024 UTF-8 字节，简介最多 65535 字节；DATA payload
为 1..16 MiB。解析器在 payload 分配前检查 bstr 上限，并默认拒绝尾随字节。

两端都提供稳定错误代码，例如 `NON_CANONICAL_CBOR`、`STREAM_ID_MISMATCH`、`SIGNATURE_MISMATCH`、
`NODE_ID_OVERFLOW`、`CANCELLED`。Go 使用 `protocol.CodeOf(err)`，TypeScript 使用
`error instanceof StreamSeedError` 后读取 `error.code`。

## 编码映射

| 协议值 | Go | TypeScript |
|---|---|---|
| 32 字节摘要/ID | `[32]byte` 强类型 | branded `Uint8Array`，运行时严格检查长度 |
| Node ID / 发布时间 | `uint64` | `bigint` |
| 二进制字段 | `[]byte`，API 边界复制 | `Uint8Array`，API 边界复制 |
| hex | 小写输出，严格 64 字符输入 | 小写输出，严格 64 字符输入 |

## 流式边界

bytes API 在 getter 返回后检查大小；如果供应商在回调内部已经分配了超大对象，SDK 无法撤销这次分配。
流式 reader API 最多保留 `maxBytes+1` 字节，超限即停止读取。网络重试、缓存、供应商选择和流式 sink/
部分写入语义不属于本 API，调用方若增加这些层必须自行限制内存和记录部分写入状态。
