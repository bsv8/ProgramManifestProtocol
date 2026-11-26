# StreamSeed V1 Go/TypeScript SDK 需求与协议边界

字节唯一真值是 [`spec/v1/wire-messages.cddl`](../spec/v1/wire-messages.cddl)，中文字段说明见 [`protocol/wire-messages.zh.md`](protocol/wire-messages.zh.md)。

## 1. 目标

StreamSeed 是发布者认证、无头、顺序的媒体块节点文件协议。Go 与 TypeScript SDK 对相同输入产生逐字节相同的 ProgramInfo、DATA、END、签名和完整文件 MasterSeed Seed Hash，并提供严格解析、验证、resolver 与连续构造状态。

SDK 不实现网络、Channel 投递、供应商发现、报价、采购、钱包状态、播放器或持久化。

## 2. 内容寻址

所有对外获取引用使用对应完整文件的 MasterSeed Seed Hash：

```text
stream_id      = MasterSeed.SeedHash(exact ProgramInfo CBOR)
node_seed_hash = MasterSeed.SeedHash(exact DATA/END CBOR)
```

Go 使用 `github.com/bsv8/MasterSeed v1.1.0`，TypeScript 使用 `masterseed@1.1.0`。SDK 通过 `CreateSeed` / `createSeed` 对完整字节分块，不自行复制 MasterSeed 算法。

普通 SHA-256 只用于 DATA exact 媒体容器 CBOR 的 `payloadHash` 和 END 空输入摘要，不能冒充文件 Seed Hash。

## 3. ProgramInfo

固定十项数组：

```text
[1, 1, name, publishedAtMs, nodePublisherKey, description,
 coverMediaType, coverBytes, releaseSalt, channelPublisherKey]
```

- 名称 1–1024 UTF-8 字节，简介 0–65535 UTF-8 字节，均必须 NFC。
- 发布时间为 uint64；Go 使用 `uint64`，TypeScript 使用 `bigint`。
- 节点公钥为 32 字节严格 Ed25519 公钥。
- Channel 公钥为 33 字节规范压缩 secp256k1 公钥。
- 封面 MIME 仅允许 `image/jpeg`、`image/png`、`image/webp`，原始字节最多 1 MiB。
- 发行盐为 32 字节非全零随机数。
- 完整对象最多 1 MiB + 128 KiB。

封面字节和两把公钥随节目单一起受 Seed Hash 约束。图像解码由宿主负责。

## 4. DATA、END 与媒体边界

```text
Ref          = [nodeId, nodeSeedHash]
NodeDocument = [streamId, nodeId, nodePublisherKey, payloadSize, payloadHash, refs]
DATA         = [1, 2, exactNodeDocumentCBOR, signature, exactMediaArrayCBOR]
END          = [1, 3, exactNodeDocumentCBOR, signature]
```

DATA 的 exact 媒体数组是 1–4096 个非空 `bstr`。每项是一个完整媒体块，SDK 原样保留顺序和字节，不解释帧、关键帧或应用格式。完整容器 CBOR 最多 16 MiB，完整 Node 最多 16 MiB + 4096。

`payloadSize` 和普通 SHA-256 `payloadHash` 绑定 exact 媒体容器 CBOR，因此媒体内容或块边界变化都会改变认证文档和完整文件 Seed Hash。

END 无媒体容器，`payloadSize=0`、`payloadHash=SHA-256(empty)`。空节目可只发布序号 0 的 END。

## 5. 序号、引用与签名

- DATA 序号从 0 连续递增，END 使用下一序号并封闭节目。
- 序号 0 的 refs 为空；`i>0` 包含 1–`min(i,64)` 条引用，严格为 `i-1, i-2, ...`。
- 每条引用携带前序完整节点文件的 32 字节 MasterSeed Seed Hash。
- 构造器默认写最近 16 条，协议允许发布者选择 1–64 条。
- 签名输入固定为 `["streamseed/node-signature", 1, kind, exactNodeDocumentCBOR]`，Kind 绑定 DATA/END。
- 单个节点可独立验证；同一序号不同已认证 Seed Hash 的冲突由宿主保存并停止该段连续完成判定。

## 6. 构造、恢复与发布状态

构造器维护下一序号、最近最多 64 条已提交引用、sealed、exhausted 和引用数量。只有编码、签名复验和完整文件 Seed Hash 计算全部成功后才推进内存状态。

持久化状态必须足以恢复下次构造。宿主发布顺序为：

1. 保存不可变完整节点文件；
2. 以当前尾部序号和哈希为前置条件提交新发布状态；
3. 状态提交成功后才进入可售索引；
4. 重启按已提交状态恢复索引并补做缺失登记。

状态提交失败时不得对外宣告新节点；已经提交的对象重发时沿用同一字节和 Seed Hash。

## 7. 验证与 resolver

`control` 包定义独立点对点控制协议：ProgramQuote 绑定节目 Seed Hash、买卖双方、需求 ID/digest、过期时间、完整块单价和可选 END；NodeRequest 绑定节目报价 digest、期望序号和目标节点 Seed Hash。签名使用 `["streamseed/control-signature", 1, kind, exactBodyCBOR]` 的 SHA-256 与 strict-DER/low-S secp256k1。控制流与普通 BitFS 文件流分离。

`VerifyProgramObject` 先检查对象大小，再对完整字节计算 MasterSeed Seed Hash，与期望 stream ID 比较后严格解析。

`VerifyNodeObject` 接收完整节点字节、期望 Seed Hash、期望序号和已验证节目单，检查文件身份、所属流、节点公钥、序号、引用结构、媒体摘要和签名。宿主已通过 BitFS 完整验收文件时，可用 `VerifyNodeObjectWithSeedHash` 复用同一语义验证。

resolver 的取件参数是 Seed Hash，结果仍是完整文件字节。bytes getter 在返回后检查大小；reader getter 在读取阶段限制 `maxBytes+1` 并负责关闭。取消语义覆盖 getter、read、MasterSeed 计算和 signer。

## 8. 严格 CBOR 与复制

- 只允许 RFC 8949 core deterministic CBOR 的 definite-length fixed arrays/tstr/bstr。
- 拒绝 map、tag、float、simple value、indefinite-length、非最短整数/长度和 trailing bytes。
- 数组项数与字段长度在分配相应结构前检查。
- 解码后重编码必须逐字节相等。
- exact bytes、封面、公钥、refs、媒体块和完整对象在 API 边界深拷贝。
- TypeScript 在异步 MasterSeed 计算前复制输入快照，NodeBuilder 在入队时复制媒体块。
- 旧八元 ProgramInfo、五元 NodeDocument 和单一 payload 草案按新规则拒绝，不做兼容解析。

## 9. 公共能力

| 能力 | Go / TypeScript |
|---|---|
| 节目单构造、编码、解码、验证 | `BuildProgramObject` / `buildProgramObject` 等 |
| 节目单 resolver | `ResolveProgram*` / `resolveProgram*` |
| 节点构造、编码、解码 | `BuildDataNode` / `buildDataNode` 等 |
| 节点完整文件验证 | `VerifyNodeObject` / `verifyNodeObject` |
| 已验 Seed 的语义验证 | `VerifyNodeObjectWithSeedHash` / `verifyNodeObjectWithSeedHash` |
| 顺序构造与恢复 | `NodeBuilder.State/RestoreNodeBuilder` / `NodeBuilder.state/restore` |
| 顶层路由 | `wire.Parse` / `parseArtifact` |

## 10. 错误与验收

稳定错误至少包括 `SEED_HASH_MISMATCH`、`STREAM_ID_MISMATCH`、`NODE_ID_MISMATCH`、`INVALID_REFERENCE`、`INVALID_MEDIA_CONTAINER`、`UNSUPPORTED_MEDIA_TYPE`、`PAYLOAD_HASH_MISMATCH`、`SIGNATURE_MISMATCH`、`FIELD_TOO_LARGE`、`INVALID_VERIFIED_PROGRAM` 和 `CANCELLED`。

固定向量覆盖节目单字节与 Seed Hash、媒体块边界、节点字节与 Seed Hash、签名输入与签名、refs、错误分类、旧草案拒绝、超限和高位 uint64。工程仓长期入口为 `pnpm run parity:streamseed`。真实 Channel、发现、采购、直播补齐和归档回购由 `e2e/streamseed/` 单独验收，不由 SDK 单元或交叉测试冒充。
