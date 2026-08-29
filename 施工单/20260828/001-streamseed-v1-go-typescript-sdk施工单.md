# StreamSeed V1 Go/TypeScript SDK 一次性施工单

> 状态：初次实现与本轮发布阻断修复已落地，待持续补充完整 V1 密码学验收覆盖。
>
> 需求真值：[StreamSeed V1 需求与协议边界](../../docs/streamseed-v1-需求文档.md)
>
> 字节真值：[StreamSeed V1 CDDL](../../spec/v1/wire-messages.cddl)
>
> 中文说明：[StreamSeed Wire Protocol V1](../../docs/protocol/wire-messages.zh.md)

## 0. 施工目标

在本仓库一次性落地 Go 与 TypeScript SDK，使第三方应用不必自行实现确定性 CBOR、stream ID、
节点字节布局和签名验证顺序。

最终必须证明：

1. 两种语言对相同输入生成逐字节相同的 ProgramInfo CBOR、stream ID 和 Node；
2. `GetByHash(stream_id)` 返回的 exact bytes 能被两端一致验证和解析；
3. Go 产生的 Node 能由 TypeScript 验证，反向亦然；
4. 任意 Node 可以脱离链首独立解析和认证；
5. stream ID、node ID 和 CBOR uint 不存在 JavaScript 精度或规范编码差异；
6. Decode 与 Verify 的信任语义不会被第三方误用；
7. SDK 不实现市场、网络、播放器或上层 payload 格式。

## 1. 硬性边界

### 1.1 必须做

- SHA-256 固定摘要类型和严格 raw/hex 转换；
- Ed25519 32 字节公钥、64 字节签名严格校验；
- Ed25519 非规范点、小阶公钥、小阶或非规范 `R` 与 `S >= L` 跨语言一致拒绝；
- ProgramInfo 八项数组、Node 子文档、DATA/END 外壳的确定性 CBOR 编解码；
- UTF-8 NFC 文本规范化和严格解析；
- release salt 安全生成；
- stream ID 构造、解析与 expected-hash 验证；
- 可注入 `GetByHash` 的 ProgramInfo resolver；
- DATA/END Node 编解码和签名验证；
- Go `uint64` 与 TypeScript `bigint` 的 node ID 一致语义；
- typed Node signer、测试专用本地 signer 与取消；生产 signer 必须由外部 Web Crypto/Vault/HSM 接入；
- TypeScript 所有外部 Promise 等待必须使用统一 `awaitWithAbort`；取消 pending signer/getter/read 时立即返回 `CANCELLED`，并关闭 reader 或 return 异步迭代器；NodeBuilder 取消不得跳号；
- TypeScript `NodeBuilder` 内部必须串接任务 Promise 本身；调用方取消不能提前释放队列，后续任务不得越过仍在执行的前序任务；
- 稳定跨语言错误代码；
- 共用固定向量、非法向量和跨语言交叉测试；
- Go/TypeScript 最小使用示例和完整 API 文档。

### 1.2 不能做

- 不得加入 ProgramInfo 发布签名或 PublishRecord；
- 不得加入头包、首节点依赖、`next_node_id` 或前序链验证要求；
- 不得把普通 CBOR 解码成功等同于确定性 CBOR 合法；
- 不得使用 JSON、map 属性顺序或字符串拼接计算 stream ID；
- 不得接受未限定长度的摘要、公钥、签名或 salt；
- 不得用 JavaScript `number` 表达 node ID 或 `published_at_ms`；
- 不得让 Decode API 暗示对象已经通过目标 hash 或签名验证；
- 不得只验证 Node 自带公钥而声称它属于目标 stream；
- 不得在 SDK 内决定关键帧、媒体边界、文件分片或 payload 内容；
- 一个 DATA Node 在线上只有一个 payload 字节容器，但容器可聚合 1～N 个原始媒体包；`node_id` 只标识 StreamSeed Node，`payload_size`/`payload_hash` 针对聚合后的完整容器；
- 不得实现 DHT、市场 RPC、供应商排名、`latest_node_id` 广播或网络传输；
- 不得以兼容名义接受未知版本/Kind 或非规范 Unicode/CBOR；
- 不得建立一个同时知道 ProgramInfo、NodeDocument、DATA、END 全部字段的集中式业务 codec；
- 不得先实现单语言私有 wire 再迁移另一语言。

## 2. 目录与模块定稿

```text
StreamSeed/
  README.md
  LICENSE
  go.mod

  protocol/
    constants.go            # 版本、Kind、尺寸常量
    ids.go                  # Digest、StreamID、NodeID 强类型
    errors.go               # 跨层稳定错误
  internal/cborcodec/
    cbor.go                 # 严格 mode、固定数组、重编码比较；无业务字段
  program/
    types.go                # ProgramInfo / VerifiedProgram 中文字段注释
    codec.go                # Kind 1 唯一 encoder/strict decoder
    resolver.go             # GetByHash callback、stream ID、ResolveProgram
  node/
    types.go                # NodeDocument / DATA / END / VerifiedNode
    document.go             # Node 认证子文档与签名输入
    codec.go                # Kind 2/3 唯一 encoder/strict decoder
    signer.go               # typed Node signer 与本地 signer
    sequence.go             # NodeBuilder 与 node ID
  wire/
    artifact.go             # exact bytes + version/kind，只表示结构合法
    codec.go                # 顶层显式路由到 program/node typed codec
  streamseed.go             # 易用 facade，不复制 codec

  docs/
    streamseed-v1-需求文档.md
    api.md
    security.md

  spec/
    streamseed-v1.md

  testdata/v1/
    vectors.json
    invalid-vectors.json
    README.md

  typescript/
    package.json
    package-lock.json
    tsconfig.json
    src/
      protocol/
      internal/cbor-codec.ts
      program/types.ts
      program/codec.ts
      program/resolver.ts
      node/types.ts
      node/document.ts
      node/codec.ts
      node/signer.ts
      node/sequence.ts
      wire/artifact.ts
      wire/codec.ts
      index.ts
    test/

  examples/
    go-basic/
    typescript-basic/

  scripts/
    check.sh
```

Go module 固定为：

```text
github.com/bsv8/StreamSeed
```

Go package 固定为 `streamseed`。TypeScript 包名固定为 `streamseed`。不增加同义模块、`v1` 子包
或兼容别名。

## 3. 第一阶段：先落 CDDL、中文说明和共享向量

### 3.0 协议真值

先提交并逐行对齐：

- `spec/v1/wire-messages.cddl`：唯一 wire 字节真值；
- `docs/protocol/wire-messages.zh.md`：每个英文字段的中文含义和验证顺序；
- 需求文档：产品边界；
- 测试向量：CDDL 的可执行实例。

代码注释不得重新发明字段顺序。任何格式争议先改 CDDL 与中文说明，再改两端实现。

### 3.1 常量

两端分别定义并测试：

- `[wire_version=1, wire_kind=1]` 的最短 CBOR 编码；
- wire version、Kind 1/2/3 和 Node 签名 domain；
- digest/key/signature/salt 长度；
- ProgramInfo、name、description 和 payload 上限；
- SHA-256 空输入摘要；
- ProgramInfo、NodeDocument、DATA/END 固定数组长度。

### 3.2 CBOR profile

施工前先选择或实现能严格满足以下条件的两端编码路径：

- ProgramInfo definite-length 八项 array；
- NodeDocument 五项、DATA 五项、END 四项 fixed array；
- 整数、text/byte string 长度采用最短编码；
- 禁止 indefinite length、map、tag、float、simple value 和尾随数据；
- byte fields 保持 raw bytes；
- uint64 在 TypeScript 中不经过 number；
- decode 后按 V1 encoder 重编码并逐字节比较，或使用等价的严格 canonical parser。

若使用第三方 CBOR 依赖，必须锁版本、限制导入面并验证浏览器 bundle。不得因某库默认接受
非规范 CBOR 而放宽 V1。

### 3.3 共享模型

```text
Digest / StreamID       fixed 32 bytes
PublisherPublicKey      strict Ed25519 32 bytes
Ed25519Signature        strict 64 bytes
ReleaseSalt             fixed non-zero 32 bytes
ProgramInfo             immutable semantic value
DecodedProgram          canonical structure, target hash not yet trusted
VerifiedProgram         expected stream ID + ProgramInfo + publisher key
DecodedNode             parsed but untrusted
VerifiedNode            authenticated Node
NodeID                  uint64 / bigint
```

返回 bytes 时复制，禁止调用者修改 SDK 内部固定值。

### 3.4 固定合法向量

使用公开、TEST-ONLY 的 Ed25519 测试私钥，提交：

- ProgramInfo 结构值与完整 deterministic-CBOR bytes；
- CBOR 每个数组项的类型、长度和边界实例；
- stream ID raw/hex；
- 至少两个连续 DATA Node 和一个 END Node；
- Node signing message、payload hash、signature 与完整 Node bytes；
- 中文与组合 Unicode NFC 用例；
- node ID 高于 `Number.MAX_SAFE_INTEGER` 的用例；
- 最大 uint64 边界。

`vectors.json` 中 uint64 全部使用十进制字符串，二进制全部使用小写 hex。两端独立读取固定真值。

### 3.5 非法向量

至少覆盖：

- ProgramInfo 顶层 map、错误数组长度、错误 version/Kind；
- indefinite-length array/string、非最短整数/长度、tag、float、尾随数据；
- name/description 长度越界；
- 非法 UTF-8、合法但非 NFC；
- 全零 salt；
- ProgramInfo 单字节篡改导致 stream ID mismatch；
- `GetByHash` 返回错误对象或超过 128 KiB；
- NodeDocument 与 DATA/END 每个数组项截断或缺失；
- Node version/Kind、外壳数组长度错误；
- stream ID、公钥、hash、signature 单字节篡改；
- 非规范 Ed25519 点、小阶公钥、小阶或非规范 `R`、`S = L` 与 `S > L`；
- DATA 空 payload、END 非空 payload、END hash 错误；
- payload length 与实际不一致、尾随字节；
- node ID 溢出。

### 3.6 本阶段验收

- 规范中的全部字段和限制都有合法/非法向量；
- Go/TypeScript 可以独立加载相同 JSON；
- 测试 key 明确标注无生产权限；
- CDDL、中文说明、常量和向量没有 CBOR、Kind、签名域或大小写差异。

## 4. 第二阶段：Go SDK

### 4.0 分层纪律

- `internal/cborcodec` 只创建 RFC 8949 core deterministic encoder、严格 decoder、固定数组读取和
  exact-byte 比较，不 import `program`、`node` 或 `wire`；
- `program` 只拥有 Kind 1；
- `node` 只拥有 NodeDocument、Kind 2 和 Kind 3；
- `wire` 先轻量读取 `[version, kind]`，再显式 switch 调用唯一 typed decoder；
- `wire.Artifact` 通过副本 getter 暴露 exact bytes，只表示规范结构已解析，不表示 Program hash 或 Node 签名可信；
- 根包 facade 只组合 typed API，不得拥有第二份 encode/decode 实现。

### 4.1 Digest 与 StreamID

实现固定 32 字节不可变值、严格 bytes/hex 构造、安全比较、小写输出和明确 JSON helper。不得
暴露可修改内部数组的 slice。

### 4.2 ProgramInfo

实现：

- Go 结构化模型；
- 字符串 NFC 规范化；
- UTF-8 字节限制；
- `published_at_ms` 全 uint64 支持；
- 32 字节安全随机 salt helper；
- fixed-array deterministic CBOR encoder；
- strict decoder 与 re-encode byte equality；
- `BuildProgramObject` 返回 exact CBOR 与 stream ID；
- `DecodeProgramObject` 只做规范结构解析；
- `VerifyProgramObject(expectedID, bytes)` 先 hash 后解析。

若 NFC 或 CBOR 使用外部包，锁定版本并以共享非法向量覆盖其默认宽松行为。

### 4.3 Resolver

定义窄接口：

```text
GetByHash(ctx, Digest) -> bytes
```

实现 `ResolveProgram(ctx, streamID, getter)`：

1. 传入 exact 32-byte stream ID；
2. 普通 bytes getter 返回后执行 128 KiB 上限；流式 reader 在读取过程中执行 `maxBytes+1` 上限；
3. 对 exact bytes 计算 SHA-256；
4. mismatch 立即失败；
5. 严格解析并返回 VerifiedProgram。

接口不规定 URL、供应商、重试、缓存或 MasterSeed 类型。调用方可以把同一 getter 传给两个 SDK。

### 4.4 Node

实现：

- `EncodeNodeDocument` / `DecodeNodeDocument`；
- `BuildNodeSignatureInput(kind, exactDocumentCBOR)`；
- `BuildDataNode(ctx, fields, payload, signer)`；
- `BuildEndNode(ctx, fields, signer)`；
- `DecodeNode(bytes)`；
- `VerifyNode(bytes, expectedStreamID, verifiedProgram)`；
- DATA/END 外层固定数组与 exact child CBOR；
- payload 分配前检查 16 MiB；
- hash/signature 全部通过后返回 VerifiedNode。

DATA wire 固定为 `[1, 2, node_document_cbor, signature, payload]`；END 固定为
`[1, 3, node_document_cbor, signature]`。两者不得通过可选 payload 或 presence guessing 合并解析。

解析器默认消费恰好一个对象并拒绝尾随数据。若增加 Reader 版本，另命名 `ReadNode` 并明确只消费
一个 Node。

### 4.5 NodeBuilder

```text
NewNodeBuilder(stream_id, signer, start_node_id)
BuildNextData(payload)
BuildEnd()
CurrentNodeID()
```

约束：

- 默认 start ID 为 0，恢复时允许显式传入持久化的下一个 ID；
- 只有完整构造和签名复验成功后才推进；
- signer、取消或编码失败不得跳号；
- END 成功后 sealed；
- MaxUint64 后返回 `NODE_ID_OVERFLOW`。

NodeBuilder 不负责磁盘持久化；文档提醒发布者在对外发布 Node 前持久化 Node 与下一个 ID。

### 4.6 Go signer

定义窄 typed Node signer，支持 context 取消。Go local signer 和 TypeScript 测试 signer 仅用于测试/便利流程；
生产环境必须接入外部 Web Crypto、Vault、HSM 或远程签名服务。
远端 signer 接收结构化 Node 字段并自行重建域分离消息。SDK 收到签名后使用绑定公钥本地复验。

### 4.7 Go 单元测试

覆盖所有共享向量、非法向量、CBOR 严格度、GetByHash 错误、短读、取消、signer 错误、错误公钥
签名、数组不可变性和并发只读安全。

### 4.8 顶层 wire

实现 `wire.Parse` 与 `wire.ParseAs`：

- 解析前执行全局对象上限；
- 从完整 CBOR 只读取 version/kind 用于选择 decoder；
- 未知 version/Kind 返回稳定错误；
- Kind 1 路由 `program.DecodeProgramObject`；
- Kind 2/3 路由对应 `node` strict decoder；
- Artifact 保存深拷贝 exact bytes 与 Kind；
- typed decode 再复核 Artifact Kind，不能只相信 transport 路由声明。

```text
go test ./...
go vet ./...
```

## 5. 第三阶段：TypeScript SDK

### 5.1 运行时边界

- 核心使用 `Uint8Array`，不要求 Node `Buffer`；
- node ID 和 `publishedAtMs` 使用 `bigint`；
- 长度使用安全 number；
- 随机源使用 Web Crypto 兼容入口；
- hash/signature/CBOR 在 Node 与浏览器结果一致；
- 输入 byte arrays 进入不可变模型时复制。

### 5.2 对等 API

实现与 Go 同义的：

- digest/stream ID raw 与 hex；
- ProgramInfo fixed-array deterministic CBOR；
- program object build/decode/verify；
- release salt；
- injected GetByHash 与 ResolveProgram；
- DATA/END Node build/decode/verify；
- NodeBuilder；
- typed async Node signer 与 AbortSignal；
- Artifact 与显式 version/kind 顶层路由；
- 稳定 `StreamSeedError.code`。

### 5.3 bigint 规则

- 公开 API 不接受 node ID 或 `publishedAtMs` number；
- JSON helper 只接受/输出无符号十进制字符串；
- CBOR uint64 必须直接从 bigint 编码和解码；
- 编码前检查 `0..2^64-1`；
- `nextNodeId(MaxUint64)` 抛 `NODE_ID_OVERFLOW`。

### 5.4 TypeScript 测试

除共享向量外增加：

- Node.js 与浏览器风格 Uint8Array；
- 输入数组修改不影响返回模型；
- 高于安全 number 的 CBOR uint64 精确往返；
- CBOR 依赖的默认宽松输入被 V1 wrapper 拒绝；
- GetByHash Promise 失败和 Abort；
- signer pending 时 Abort；
- package build 不把测试 key 或 Node-only polyfill 打入 runtime。

```text
cd typescript
npm ci
npm run check
```

## 6. 第四阶段：跨语言互操作

显式 runner 不依赖公网或市场：

1. Go 编码 ProgramInfo CBOR，TypeScript 按 expected stream ID 验证；
2. TypeScript 编码同一 ProgramInfo，Go 验证并逐字节比较；
3. Go 编码 DATA/END，TypeScript 验证；
4. TypeScript 编码 DATA/END，Go 验证；
5. 双方分别篡改 CBOR/Node，另一端返回相同错误代码；
6. 使用高位 uint64、中文和组合字符验证互通；
7. 两端 resolver 使用同一个测试 GetByHash fixture。
8. 两端 wire router 对同一 Artifact 识别相同 Kind，并一致拒绝未知 version/Kind。

runner 通过 stdin/stdout 交换 JSON 行和 hex 字段，必须有超时、清理临时目录且不输出私钥。

```text
./scripts/check.sh
```

该入口运行 Go、TypeScript 与互操作检查。普通语言单元测试仍可独立运行。

## 7. 第五阶段：易用 API 与示例

### 7.1 Go 示例

必须展示：

1. 创建 ProgramInfo 与随机 salt；
2. 构造 deterministic-CBOR object 并取得 stream ID hex；
3. 用内存 GetByHash 模拟市场返回并 ResolveProgram；
4. 连续构造两个 DATA Node；
5. 从 Node 1 独立验证，不读取 Node 0；
6. 构造 END；
7. 读取 cover seed hash，但明确不由 StreamSeed 绘制图片。

### 7.2 TypeScript 示例

与 Go 展示同一流程，node ID 使用 `0n`/`1n`，不得把 bigint 转 number。

### 7.3 README

README 先说明：

```text
StreamSeed is a publisher-authenticated, headerless sequential block-stream shell.
```

随后给出安装、五分钟示例、ProgramInfo CBOR、共用 GetByHash、Node 验证、格式稳定性、支持/不支持
范围和测试命令。不得暗示 SDK 实现供应商发现或 ProgramInfo 发布签名。

### 7.4 API 与安全文档

`docs/api.md` 记录：

- 输入所有权与返回数组复制语义；
- Decode/Verify/Resolve 区别；
- deterministic CBOR 边界；
- GetByHash 大小、取消和错误；
- signer 取消和错误；
- NodeBuilder 恢复与持久化；
- bytes、hex、decimal string、uint64/bigint 映射；
- 内存与流式接口的部分写入边界。

`docs/security.md` 记录已知 stream ID、ProgramInfo hash、公钥和 Node 签名的信任链，不把 Node
自带公钥描述为目标 stream 已认证。

## 8. 第六阶段：打包与发布检查

### 8.1 Go

- 公共类型与函数有 GoDoc；
- module path 与 README 一致；
- 不引入网络、日志框架或应用层依赖；
- `go test ./...` 在干净环境通过。

### 8.2 TypeScript

- package 只发布 dist、README、LICENSE 和必要类型声明；
- exports 适合 Node ESM 与浏览器 bundler；
- CBOR 依赖不引入 Node-only runtime；
- `npm pack --dry-run` 不包含测试、coverage、临时文件或测试私钥；
- package-lock 与依赖版本提交。

### 8.3 版本规则

- 初始实现版本使用 `0.1.0`，wire 名称仍为 V1；
- 达到全部验收条件后才发布 `1.0.0`；
- 改变 ProgramInfo CBOR 或 Node wire 必须定义新格式/版本；
- 只增加不影响 wire 的便利 API 可按语义版本升级 SDK。

## 9. 推荐提交顺序

1. CDDL、中文协议说明、需求、施工单与 README；
2. testdata 合法/非法 CBOR 与 Node 向量；
3. Go digest、ProgramInfo CBOR 与 stream ID；
4. TypeScript 对等实现；
5. 两端 resolver/GetByHash；
6. 两端 DATA/END Node；
7. 两端 typed signer 与 NodeBuilder；
8. 跨语言互操作 runner；
9. examples、API 与 security 文档；
10. 打包检查与最终验收记录。

发现规范歧义时，先补规范、向量和失败语义，再同时修改两种语言。

## 10. 最终验收清单

### 协议

- [ ] `spec/v1/wire-messages.cddl` 是唯一 wire 真值；
- [ ] 中文协议说明为每个英文字段解释含义；
- [ ] ProgramInfo 八项数组与 `[1, 1]` 精确字节已测试；
- [ ] NodeDocument 五项、DATA 五项、END 四项数组已测试；
- [ ] deterministic CBOR 唯一且跨语言一致；
- [ ] stream ID 为 exact CBOR 的 32-byte SHA-256；
- [ ] 不存在 ProgramInfo 发布签名或 PublishRecord；
- [ ] DATA/END Node wire 符合规范；
- [ ] 未知版本、Kind 和非规范 CBOR fail closed；
- [ ] 任意 Node 无需前序 Node 即可验证。

### Go

- [ ] Protocol、CBOR utility、Program、Resolver、Node、Wire、Signer、NodeBuilder 分层完成；
- [ ] 公共 CBOR 层不包含业务字段，wire 层不复制 typed codec；
- [ ] 合法/非法向量通过；
- [ ] Context 取消和错误分类通过；
- [ ] `go test ./...`、`go vet ./...` 通过。

### TypeScript

- [ ] 与 Go 同义 API 完成；
- [ ] bigint/Uint8Array/AbortSignal 边界正确；
- [ ] deterministic CBOR 在 Node/浏览器一致；
- [ ] TypeScript 分层与 Go 对等，不存在单一巨型 codec；
- [ ] `npm run check` 与 pack dry-run 通过。

### 互操作

- [ ] Go ProgramInfo CBOR ↔ TypeScript 逐字节一致；
- [ ] Go Node → TypeScript 验证；
- [ ] TypeScript Node → Go 验证；
- [ ] 高位 uint64、Unicode NFC、非规范 CBOR、错误向量一致；
- [ ] `scripts/check.sh` 全部通过。

### 文档与第三方体验

- [ ] README 五分钟示例可运行；
- [ ] API 与 security 文档完整；
- [ ] 示例明确无头、任意 Node 进入；
- [ ] GetByHash 与 MasterSeed 复用边界清楚；
- [ ] 示例不包含市场、播放器或 payload 私有格式；
- [ ] Decode/Verify 与 ProgramInfo 公钥信任边界一致；
- [ ] 发布包不包含测试和施工资产。
