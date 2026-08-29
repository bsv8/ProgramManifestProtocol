# StreamSeed V1 Go/TypeScript SDK 需求与协议边界

> 状态：V1 设计基线，待实现。
>
> 本文是 StreamSeed V1 的长期需求真值。字节级唯一真值见
> [V1 CDDL](../spec/v1/wire-messages.cddl)，中文字段说明见
> [Wire Protocol 中文说明](protocol/wire-messages.zh.md)，施工顺序见
> [V1 SDK 施工单](../施工单/20260828/001-streamseed-v1-go-typescript-sdk施工单.md)。

## 1. 背景

多个应用需要传播连续产生的不透明数据块，并允许接收者从任意已知位置加入。若各应用自行定义
节目哈希、节点编号、签名输入、CBOR 编码和错误语义，即使都使用 SHA-256 与 Ed25519，也会因
字段顺序、确定性编码、整数端序或签名上下文不同而不能互通。

StreamSeed 冻结一套小而严格的线上格式，并提供 Go 与 TypeScript 双语言 SDK。第三方应用只负责
决定何时形成 payload、如何寻找供应商以及如何消费 payload；SDK 负责节目对象、stream ID、节点
构造、解析与验证。

## 2. 核心模型

StreamSeed 是无头顺序块流外壳，不是媒体容器或传输协议。

```text
ProgramInfo
  │ deterministic CBOR
  ▼
program_info_bytes
  │ SHA-256
  ▼
stream_id

(stream_id, node_id=0) signed payload
(stream_id, node_id=1) signed payload
(stream_id, node_id=2) signed payload
...
```

`program_info_bytes` 是直接存储在 `stream_id` 下的不可变对象。客户端通过统一的按 hash 获取接口
取得它，先验证 SHA-256，再解析节目名称、封面 seed hash 和发布者公钥。

每个节点独立携带 `stream_id`、自增 `node_id`、发布者公钥、payload 摘要和签名。消费者不必取得
第 0 个节点或验证此前历史；知道某个 node ID 后即可从该位置开始，下一节点恒为 `node_id + 1`。

ProgramInfo 不是链头包。节点不引用前序节点，客户端可以先从市场获得 ProgramInfo，也可以在拿到
任意节点前后独立取得它。

## 3. V1 冻结决策

1. `stream_id`、payload hash 和封面 `seed_hash` 均为 32 字节 SHA-256 原始摘要。
2. ProgramInfo、DATA Node、END Node 都使用 RFC 8949 核心确定性规则的固定 CBOR 数组。
3. 所有完整对象以 `[wire_version, wire_kind, ...]` 开头；V1 Kind 固定为 ProgramInfo=1、DATA=2、END=3。
4. `stream_id = SHA256(program_info_bytes)`；hash 的精确输入就是按该 ID 获取到的完整 CBOR 对象。
5. ProgramInfo 不使用额外节目签名；发布者持有私钥由持续发布的有效 Node 签名证明。
6. Node 签名固定使用纯 Ed25519，公钥 32 字节，签名 64 字节。
7. node ID 是无符号 64 位整数，从 0 开始严格加 1，不允许回绕。
8. 多次发行相同节目使用 32 字节密码学随机 `release_salt` 产生不同 `stream_id`。
9. 所有整数使用确定性 CBOR 最短编码；Go 使用 uint64，TypeScript 使用 bigint。
10. 节目名称和简介使用 UTF-8，并在构造前规范化为 Unicode NFC。
11. 一个 DATA Node 在线上只有一个不透明 payload 字节容器；该容器可以聚合 1～N 个原始媒体包。聚合数量和包边界由打包者及上层媒体格式决定。`node_id` 标识 StreamSeed Node，不标识原始媒体包；`payload_size` 和 `payload_hash` 针对聚合后的完整容器。SDK 不解释媒体帧、关键帧、文件片或应用消息。
12. V1 数据链没有首节点引用、前后哈希指针、`next_node_id` 或头包。
13. 同一 stream 不支持发布者密钥轮换；更换密钥必须产生新的 `stream_id`。
14. CDDL 是 wire 唯一权威定义；中文说明、代码和测试不得各自维护另一套字段表。
15. V1 规范字节一经发布不得兼容性修改；新增字段必须定义新 wire 版本或 Kind。

Ed25519 验证采用严格、跨语言一致的 profile：拒绝非规范点编码、小阶公钥、小阶或非规范 `R` 和
`S >= L` 的签名。Go/TypeScript 必须共享非法向量，不能依赖底层库碰巧采用相同宽松度。

## 4. 产品目标

- 提供 Go 与 TypeScript 语义一致、字节完全兼容的 SDK。
- 让第三方无需手写确定性 CBOR、hash 拼接或 Node 签名输入。
- 支持 ProgramInfo 构造、规范编码、严格解析和 stream ID raw/hex 转换。
- 支持从已知 stream ID 验证并解析按 hash 取得的 ProgramInfo 对象。
- 支持 DATA/END Node 构造、编码、解析和验证。
- 支持从任意 Node 独立验证，不依赖第一个节点或此前链历史。
- 提供可注入的 `GetByHash` resolver helper，与 MasterSeed 共用内容获取抽象。
- 提供状态式顺序构建器，安全地产生连续 node ID 并检查溢出。
- 提供固定跨语言测试向量和稳定错误分类。
- 核心 TypeScript SDK 同时适用于 Node.js 与现代浏览器。

## 5. 明确不做

V1 不负责：

- 实现市场、DHT、pubsub、供应商发现和 `latest_node_id` 通告协议；
- 实现 `GetByHash` 的网络、缓存、重试或供应商选择；
- HTTP、QUIC、WebRTC、libp2p 或其他网络传输；
- 缓存、持久化、重传、拥塞控制、纠删码和可用性；
- payload 的分块策略、解码、播放、关键帧、初始化段或应用语义；
- 判断供应商声明是否诚实；调用方以实际取得并验证的 Node 为准；
- 防止发布者主动对同一 `(stream_id, node_id)` 签署不同内容；
- 证明实时性、阻止历史流重放或判断距离直播头的时间；
- 加密、访问控制、DRM 和流量隐私；
- 发布者账户、证书、撤销、密钥托管或恢复；
- 判断节目内容是否真实、合法或与标题相符；
- 下载封面图片原始数据；只解析并返回其 MasterSeed `seed_hash`；
- 自动修改或理解任意上层块流格式。

## 6. 术语

| 术语 | 定义 |
|---|---|
| ProgramInfo | 参与 stream ID 计算的不可变节目发行信息 |
| program object | ProgramInfo 的完整确定性 CBOR 字节 |
| stream ID | program object 的 SHA-256 摘要 |
| release salt | 区分同信息不同发行实例的 32 字节安全随机数 |
| node ID | 一条 stream 内从 0 开始严格递增的 uint64 节点编号 |
| DATA Node | 承载一个非空不透明 payload 字节容器的签名节点；容器可聚合 1～N 个原始媒体包 |
| END Node | 可选的、payload 为空的签名正常结束节点 |
| publisher key | ProgramInfo 中固定的 Ed25519 公钥，也是 Node 验证键 |
| structural decode | 只验证结构与规范编码，不建立信任 |
| authenticated verify | 校验目标 stream、ProgramInfo、公钥、payload hash 与 Node 签名 |
| GetByHash | 调用方提供的、以 32 字节摘要取得精确对象字节的抽象 |

## 7. ProgramInfo 与 stream ID

### 7.1 固定 CBOR 数组

ProgramInfo 使用八项固定数组：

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

| 字段 | 语义 |
|---|---|
| `wire_version` | 固定为 `1` |
| `wire_kind` | ProgramInfo 固定为 `1` |
| `name` | 非空节目名称，UTF-8 NFC，最多 1024 字节 |
| `published_at_ms` | 发行人声明的 Unix Epoch 毫秒，uint64 |
| `publisher_public_key` | 32 字节 Ed25519 公钥，CBOR byte string |
| `description` | 节目简介，UTF-8 NFC，可为空，最多 65535 字节 |
| `cover_seed_hash` | 封面 MasterSeed 的 32 字节 raw seed hash，CBOR byte string |
| `release_salt` | 32 字节密码学安全随机数，不得全零，CBOR byte string |

这些字段发布后不可变。标题、简介、时间、公钥、封面或 salt 的改变都会产生新的 stream ID。
供应商、最新 Node、在线状态、播放统计等可变信息不得加入 ProgramInfo。

### 7.2 确定性 CBOR

- 顶层必须是确定长度、恰好八项的数组；
- 禁止 map、tag、float、simple value 和所有 indefinite-length 编码；
- 整数和长度必须使用最短 CBOR 编码；
- bytes 字段不得写成 hex text；
- 独立对象必须消费全部输入并拒绝尾随字节；
- 构造器必须 NFC 规范化；解析器必须拒绝非 NFC 输入。

SDK 可以使用满足规范的 CBOR 依赖，但必须通过共享逐字节向量约束，不能只断言解码后的对象相等。

### 7.3 stream ID

```text
program_info_bytes = DeterministicCBOR(ProgramInfo)
stream_id = SHA256(program_info_bytes)
```

SDK 必须提供：

- 构造规范 ProgramInfo CBOR 与 stream ID；
- 从 32 字节 raw 构造强类型 StreamID；
- 严格解析恰好 64 个 hex 字符并输出小写 hex；
- 从已知 stream ID 验证 exact object bytes 后解析 ProgramInfo；
- 使用系统密码学随机源生成 release salt。

## 8. 共用内容寻址接口

语言无关抽象：

```text
GetByHash(hash_32) -> exact object bytes
```

同一接口可以按调用上下文返回：

```text
seed_hash -> MasterSeed seed bytes
stream_id -> StreamSeed ProgramInfo CBOR bytes
```

StreamSeed SDK 提供 resolver helper，但不实现网络：

```text
ResolveProgram(expected_stream_id, getter) -> VerifiedProgram
```

helper 必须限制最大对象大小，hash exact bytes，与 expected stream ID 比较，然后严格解析 CBOR。
不得先信任或展示未经 hash 验证的字段。

ProgramInfo 返回 `cover_seed_hash` 后，应用可复用同一个 GetByHash 获取 MasterSeed seed。Seed 只是
块摘要清单；取得和绘制封面原始图片仍由应用的 MasterSeed/content 路径完成。

## 9. 平台发布与激活语义

本节只冻结验证流程，不定义平台 API。

```text
发布者提交 program_info_bytes + claimed_stream_id
        ↓
平台 SHA256(program_info_bytes)
        ↓
匹配后进入 PENDING
        ↓
平台取得该 stream_id 下任意 Node
        ↓
使用 ProgramInfo.publisher_public_key 验证 Node
        ↓
成功后进入 ACTIVE
```

包含他人公钥的假 ProgramInfo 会产生另一个 stream ID，且攻击者无法为其产生有效 Node；平台可以
关闭长期不能提供有效 Node 的条目。使用自己公钥发布误导内容属于内容审核问题，密码协议无法判断，
增加 ProgramInfo 签名也不能解决。

V1 因此不定义 ProgramInfo 发布签名。

## 10. Node 模型

### 10.1 Node 认证子文档

DATA 与 END 共用 exact CBOR 五元子文档：

```text
node_document_cbor = deterministic-CBOR([
    stream_id,
    node_id,
    publisher_public_key,
    payload_size,
    payload_hash
])
```

签名对象统一为：

```text
node_signature_input = deterministic-CBOR([
    "streamseed/node-signature",
    1,
    node_kind,
    node_document_cbor
])
```

签名中包含 Kind，因此 DATA 与 END 不能互相换壳。

### 10.2 DATA Node

DATA Node 是固定五元数组：

```text
[1, 2, node_document_cbor, publisher_node_signature, payload]
```

payload 是一个不透明 CBOR bstr 字节容器；该容器可以聚合 1～N 个原始媒体包，认证子文档中的 size/hash
对聚合后的完整容器逐字节绑定。

### 10.3 END Node

```text
[1, 3, node_document_cbor, publisher_node_signature]
```

END 不携带 payload attachment。子文档中 size 为 0、hash 为 SHA-256 空输入。未取得 END 只能说明
当前没有更多已验证 Node，不能证明正常结束。空 stream 可以只包含 ID 0 的 END Node。

### 10.4 node ID

- 新 stream 的第一个 Node ID 为 0；
- 每次成功构造下一 Node 后加 1；
- `MaxUint64` 后不得回绕；
- 新发行不得复用旧 stream ID 并从 0 重新开始；
- TypeScript 公开 API 使用 `bigint`，JSON/日志使用十进制字符串。

SDK 不在无状态 BuildNode 中假装发现重复签发。状态式 NodeBuilder 必须单调推进，只有构造和签名
复验完整成功后才提交下一个 ID。

## 11. SDK 公共能力

| 操作 | 说明 |
|---|---|
| `ParseStreamID` | 严格解析 32 字节或 64 字符 hex |
| `BuildProgramObject` | 规范化 ProgramInfo，生成确定性 CBOR 与 stream ID |
| `DecodeProgramObject` | 仅严格解析规范 CBOR，不建立目标 hash 信任 |
| `VerifyProgramObject` | exact bytes 对比预期 stream ID 后返回 VerifiedProgram |
| `ResolveProgram` | 使用调用方 GetByHash 获取并验证 ProgramInfo |
| `BuildDataNode` | 构造并签署一个 DATA Node |
| `BuildEndNode` | 构造并签署一个 END Node |
| `DecodeNode` | 严格解析单个 Node，不声称可信 |
| `VerifyNode` | 使用 expected stream ID 与 VerifiedProgram 验证 Node |
| `NextNodeID` | 检查溢出后返回 ID + 1 |
| `NodeBuilder` | 连续构造 Node 并只在成功后推进 ID |
| `ParseArtifact` | 顶层读取 version/kind 并路由到唯一严格 decoder |

便利接口可以接受内存 bytes。大 payload 接口必须保持固定额外内存或明确要求可重读输入，不能暗中
缓存无界输入。流式 sink 的部分写入语义必须记录。

### 11.1 CBOR 实现分层

Go 与 TypeScript 必须采用对等分层，不能把全部 CBOR 业务集中到一个 codec：

| 层 | 职责 |
|---|---|
| `spec/v1/wire-messages.cddl` | ProgramInfo、Node 子文档、DATA/END 外壳的唯一格式真值 |
| 公共 CBOR 层 | 创建严格 encoder/decoder、读取固定数组、深拷贝；不知道任何业务字段 |
| Program 层 | ProgramInfo 类型、校验、codec、stream ID、GetByHash resolver |
| Node 层 | NodeDocument、DATA/END codec、签名输入、构造与验证 |
| Wire 层 | Artifact exact bytes、读取 version/kind、顶层显式路由 |

每个业务对象只允许一个 encoder。严格 decoder 必须完成尺寸限制、固定数组、字段校验和重编码逐字节
比较。Wire 层不得复制 Program/Node 的字段解析，公共 CBOR 层不得出现业务字段名称。

## 12. Node Signer 边界

SDK 必须允许本地私钥、Worker、Vault、HSM 或远程服务实现 Node 签名，但公共 SDK 不应把任意
`Sign(bytes)` 作为业务能力暴露。

建议 typed signer：

```text
PublicKey() -> 32 bytes
SignNode(structured node signing fields) -> 64-byte Ed25519 signature
```

SDK 收到签名后必须使用绑定公钥本地复验。Go 使用 `context.Context`，TypeScript 使用
`AbortSignal`；取消、超时和 signer 失败不得被包装成签名不匹配。

SDK 可以提供明确标注的本地 Ed25519 signer 便利实现，但不得输出、记录或序列化私钥。

## 13. 解析与资源安全

- ProgramInfo 对象在解析前限制为最多 128 KiB；语义字段再按更小限制检查。
- Node 解析器在分配 payload 前检查 V1 的 16 MiB 上限。
- 解析单个对象默认拒绝尾随字节；连续解析器必须显式返回已消费字节数。
- version、Kind 和固定数组长度必须严格检查；未知值不得猜测解析。
- 非法 UTF-8、非 NFC、非确定性 CBOR、错误 key/signature 长度必须明确失败。
- Decode 结果不得命名或描述为 authenticated、trusted 或 verified。
- Verify Node 必须比较 expected stream ID、VerifiedProgram ID、公钥、payload hash 与签名。
- 不可信长度不得导致整数溢出、无限分配或运行时 panic。
- SDK 返回 byte array 时复制或保持不可变。

## 14. 稳定错误分类

两种语言至少共享以下错误代码语义：

```text
UNSUPPORTED_VERSION
UNSUPPORTED_KIND
INVALID_LENGTH
FIELD_TOO_LARGE
INVALID_CBOR
NON_CANONICAL_CBOR
INVALID_UTF8
NON_CANONICAL_TEXT
INVALID_HASH_ENCODING
INVALID_PUBLIC_KEY
INVALID_SIGNATURE_ENCODING
STREAM_ID_MISMATCH
PUBLISHER_KEY_MISMATCH
PAYLOAD_HASH_MISMATCH
SIGNATURE_MISMATCH
INVALID_NODE_SEQUENCE
NODE_ID_OVERFLOW
TRAILING_DATA
RANDOM_SOURCE_FAILURE
READ_FAILURE
WRITE_FAILURE
SIGNER_FAILURE
CANCELLED
```

调用方必须按代码或类型判断错误，不得解析自然语言消息。

## 15. 跨语言与测试向量

仓库必须保存 Go/TypeScript 共用 JSON 向量；二进制使用小写 hex，uint64 使用十进制字符串。至少覆盖：

- ASCII、中文、组合 Unicode 经 NFC 后的 ProgramInfo；
- 固定 ProgramInfo deterministic-CBOR bytes 与 stream ID；
- node_document_cbor、签名输入、DATA/END 完整 CBOR、payload hash 与签名；
- GetByHash 返回正确对象、错误对象、超限对象和 hash mismatch；
- 空简介、最大合法字段和最大合法 payload 边界；
- 大小写 hex 输入及规范小写输出；
- 非 NFC、非法 UTF-8、非最短 CBOR、indefinite-length、额外数组项、map、tag、尾随数据；
- 截断、未知版本/Kind、错误 stream ID、公钥、payload hash、签名和 Node Kind；
- 非规范 Ed25519 点、小阶公钥、小阶或非规范 R、`S >= L`；
- node ID 为 0、`MaxUint64-1`、`MaxUint64` 及溢出；
- Go 生成并由 TypeScript 验证，TypeScript 生成并由 Go 验证。

固定私钥只能使用公开测试材料并标注 TEST-ONLY。期望字节必须提交，测试不得运行时由一个 SDK
生成真值再让另一个 SDK 照抄。

## 16. 非功能需求

- **确定性**：相同结构化 ProgramInfo 在两种语言产生相同 CBOR 和 stream ID。
- **易用性**：常见内存块场景一到两个 API 调用即可构造或验证。
- **浏览器兼容**：TypeScript 核心不依赖 `Buffer`、文件系统或 Node crypto 专属类型。
- **取消**：可能等待 I/O 或远程 signer 的操作支持取消。
- **隐私**：错误、日志和示例不得输出私钥；payload 日志仅记录长度和摘要。
- **依赖克制**：CBOR/密码依赖锁版本并由跨语言固定向量约束。
- **文档一致**：README、规范、API 注释和示例不得出现第二套 ProgramInfo 或 Node 布局。

## 17. V1 完成定义

1. 需求、字节规范和 SDK API 文档一致；
2. Go 与 TypeScript 对全部固定向量产生逐字节相同结果；
3. 两端可以互相构造、解析并验证 ProgramInfo、DATA Node 和 END Node；
4. 任意 Node 不读取此前 Node 即可验证；
5. stream ID raw/hex、ProgramInfo CBOR 和 Node 编解码均有易用公开 API；
6. GetByHash resolver 可与 MasterSeed 内容获取实现复用，但 SDK 不绑定网络；
7. Decode 与 Verify 信任语义严格分离；
8. node ID 使用 Go `uint64`/TypeScript `bigint`，不存在精度丢失和回绕；
9. 默认单元测试不访问公网、不依赖市场或 P2P 节点；
10. README 含 Go/TypeScript 最小节目发布、任意 Node 验证示例。
