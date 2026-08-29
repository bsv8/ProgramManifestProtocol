# StreamSeed Wire Protocol V1 中文说明

> 唯一 wire 真值：[`spec/v1/wire-messages.cddl`](../../spec/v1/wire-messages.cddl)。
>
> 本文负责解释字段含义、验证顺序和分层职责，不定义第二套格式。若本文与 CDDL 不一致，先停止
> 实现并同时修正文档与 CDDL，不能让代码自行选择一种解释。

## 1. 三种并列对象

```text
Kind 1  ProgramInfo  节目信息，可按 stream_id 获取
Kind 2  DATA Node    携带一个不透明 payload 字节容器（可聚合 1～N 个原始媒体包）
Kind 3  END Node     发布者签署的正常结束声明
```

所有对象都以 `[wire_version, wire_kind, ...]` 开头：

```text
[1, 1, ...]  ProgramInfo
[1, 2, ...]  DATA Node
[1, 3, ...]  END Node
```

这只是对象自描述，不是头包。DATA/END Node 可以单独获取和解析；Node 0 也没有特殊格式。

## 2. Kind 1：ProgramInfo

完整格式：

```text
[
  1,
  1,
  name,
  published_at_ms,
  publisher_public_key,
  description,
  cover_seed_hash,
  release_salt
]
```

| 字段 | 中文含义 | 约束 |
|---|---|---|
| `wire_version` | StreamSeed wire 版本 | 固定为 `1` |
| `wire_kind` | 对象种类 | ProgramInfo 固定为 `1` |
| `name` | 节目名称 | UTF-8 NFC，编码后 1..1024 字节 |
| `published_at_ms` | 发布者声明的发布时间 | Unix 毫秒，uint64；不证明真实时间 |
| `publisher_public_key` | Node 合法发布者公钥 | 严格 Ed25519，32 字节 bstr |
| `description` | 节目简介 | UTF-8 NFC，编码后 0..65535 字节 |
| `cover_seed_hash` | 封面图片 MasterSeed 的 seed hash | 32 字节 bstr，不是 hex 文本 |
| `release_salt` | 本次发行随机盐 | CSPRNG 生成的 32 字节 bstr，拒绝全零 |

### 2.1 stream ID

```text
program_info_cbor = deterministic-CBOR(上述完整八元数组)
stream_id = SHA-256(program_info_cbor)
```

`program_info_cbor` 就是 `GetByHash(stream_id)` 返回的完整对象。不在 CBOR 外再拼 DOMAIN、magic 或
其他前缀；版本与 Kind 已经在对象中完成格式隔离。

ProgramInfo 没有额外签名。平台取得有效 Node 后，使用 ProgramInfo 中的公钥验证 Node，证明私钥
持有者正在该 stream ID 下发布数据。

## 3. Node 认证子文档

DATA 与 END 共用一个五元认证文档：

```text
node_document_cbor = deterministic-CBOR([
  stream_id,
  node_id,
  publisher_public_key,
  payload_size,
  payload_hash
])
```

| 字段 | 中文含义 | 约束 |
|---|---|---|
| `stream_id` | Node 所属节目 | 32 字节，必须等于请求目标 |
| `node_id` | 流中的自增位置 | uint64，从 0 开始严格递增 |
| `publisher_public_key` | 签署本 Node 的公钥 | 必须等于 ProgramInfo 中的公钥 |
| `payload_size` | 聚合后完整 payload 字节容器的字节数 | DATA 为 1..16 MiB；END 为 0 |
| `payload_hash` | 聚合后完整 payload 字节容器的 SHA-256 | DATA 对完整容器计算；END 为 SHA-256(empty) |

一个 DATA Node 在线上只有一个 payload 字节容器，但该容器可以聚合 1～N 个原始媒体包。聚合数量和
包边界由打包者及上层媒体格式决定；`node_id` 标识 StreamSeed Node，不标识其中的原始媒体包。SDK
不解析容器内部的媒体包、帧、关键帧、文件片或应用消息。

子文档使用 `bstr .cbor` 作为 exact bytes 放入外层。签名、ID 和验收全部使用这份 exact bytes，
不能解码后用另一种编码重新生成签名对象。

## 4. Node 签名

统一签名输入：

```text
node_signature_input = deterministic-CBOR([
  "streamseed/node-signature",
  1,
  node_kind,
  node_document_cbor
])

publisher_node_signature = Ed25519.Sign(
  publisher_private_key,
  node_signature_input
)
```

`node_kind` 是 2 或 3，因此同一份子文档签名不能在 DATA 与 END 之间换壳。

## 5. Kind 2：DATA Node

```text
[
  1,
  2,
  node_document_cbor,
  publisher_node_signature,
  payload
]
```

`payload` 是 Shell 不解释的 bstr 字节容器。一个 DATA Node 只有一个这样的容器，但容器可以聚合 1～N
个原始媒体包；它不直接进入签名输入，但认证文档中的 `payload_size` 和 `payload_hash` 对聚合后的完整
容器逐字节绑定。

验证顺序：

1. 在深度解析前检查完整对象最大尺寸；
2. 严格读取 `[1, 2]` 与固定五元数组；
3. 严格解析并重编码 `node_document_cbor`；
4. 比对 expected stream ID；
5. 比对 ProgramInfo 与 Node 的发布者公钥；
6. 检查 payload 实际长度与 SHA-256；
7. 验证 Node 签名；
8. 全部成功后才向应用返回 VerifiedNode/payload。

## 6. Kind 3：END Node

```text
[
  1,
  3,
  node_document_cbor,
  publisher_node_signature
]
```

END 没有 payload attachment。认证文档必须声明：

```text
payload_size = 0
payload_hash = SHA-256(empty bytes)
```

拿不到下一 Node 不等于 END；只有取得并验证 Kind 3 才表示发布者正式结束。

## 7. 自增索引与无头链

```text
next_node_id = current_node_id + 1
```

- 新 stream 从 0 开始；
- `MaxUint64` 后禁止回绕；
- DATA 与 END 共用同一递增空间；
- 不编码 `next_node_id`；
- 不要求先取得 Node 0；
- 供应商可以通告自己拥有的最大 Node ID，但通告协议不属于 StreamSeed V1。

## 8. 按 hash 共用获取接口

```text
GetByHash(hash32) -> exact object bytes
```

```text
seed_hash -> MasterSeed seed bytes
stream_id -> StreamSeed ProgramInfo CBOR
```

调用方必须按自己请求的对象类型选择严格 decoder，并在解析前或同时验证 exact bytes 的 SHA-256。
`cover_seed_hash` 得到的是封面 Seed，封面原始图片仍由应用的 MasterSeed 内容路径取得。

Node 使用另一种键：

```text
GetNode(stream_id, node_id) -> DATA Node 或 END Node exact CBOR
```

网络、供应商发现、缓存和重试不属于 SDK wire 层。

## 9. 分层实现纪律

```text
spec/v1/wire-messages.cddl     唯一 wire 真值
docs/protocol/...zh.md         中文语义说明
cborcodec                      只提供严格 CBOR 模式和通用小工具
program                       ProgramInfo 类型、codec、stream ID、resolver
node                          Node 文档、DATA/END codec、签名与验证
wire                          Artifact、读取 version/kind、顶层路由
```

公共 CBOR 层不得知道 `name`、`node_id` 或 `payload_hash`。业务字段和约束必须留在 program/node
层。wire 层不得复制具体字段解析，只根据 version/kind 分派到唯一 typed decoder。

## 10. 确定性编码纪律

- 只使用 RFC 8949 core deterministic CBOR；
- 只允许 definite-length array/tstr/bstr；
- 禁止 map、tag、float、未声明 simple value 和 trailing bytes；
- 固定数组长度，不按字段是否存在猜测版本；
- decode 后用该类型唯一 encoder 重编码，必须与输入逐字节相等；
- 输入和返回的 exact bytes 必须深拷贝；
- 未知版本或 Kind 立即拒绝。
