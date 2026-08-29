# StreamSeed V1 安全边界

## 验证链

```text
exact ProgramInfo CBOR
        │ SHA-256
        ▼
known stream_id ──► VerifyProgramObject
        │
        └─ publisher_public_key
                 │ 绑定 NodeDocument / Ed25519 Node 签名
                 ▼
        VerifyNode(expected stream_id, verified program)
```

ProgramInfo 没有额外节目签名。已知 `stream_id` 首先认证的是不可变 ProgramInfo bytes；其中的公钥再
用于认证 Node。Node 自带公钥本身不能证明它属于目标 stream，必须同时比较 expected stream ID、
`VerifiedProgram` 公钥、payload size/hash 和签名。

`VerifiedProgram` 在 Go 中带有 SDK 内部验证令牌，在 TypeScript 中同时使用模块私有 token 和 `WeakSet`；
调用方可以复制 getter 返回值，但不能用普通字段对象绕过 `VerifyProgramObject`。`VerifiedNode` 与
`Artifact` 的二进制 getter 同样返回副本。

## 严格 profile

- 只接受 RFC 8949 core deterministic CBOR 的 definite-length fixed arrays。
- 拒绝 map、tag、float、simple value、indefinite-length、非最短整数/长度和 trailing bytes。
- 名称/简介构造时 NFC 规范化，解析时拒绝非 NFC；文本按 UTF-8 严格处理。
- Ed25519 公钥为严格 32 字节点编码；拒绝非规范点和小阶公钥。TypeScript 使用锁定版本的
  `@noble/curves`，Go 使用标准库签名和独立严格编码检查。
- 签名为严格 64 字节；拒绝非规范/小阶 `R` 以及 `S >= L`。
- Node 签名消息包含固定 domain、版本、Kind 和 exact 子文档 bytes，DATA/END 不能换壳。

## 资源与密钥

ProgramInfo 解析上限为 128 KiB，Node 完整对象有 V1 上限，DATA payload 上限为 16 MiB；子字段在分配
前还有更小上限。SDK 不实现网络重试、缓存、DHT、供应商排名或持久化，调用方必须为这些层设置自己的
超时和资源策略。

TypeScript 的本地 seed signer 已移至仓库测试入口，只用于测试和互操作 fixture，且不随发布包导出；它在 JavaScript
进程内执行私钥操作，不提供生产级恒定时间或密钥隔离保证。生产环境必须实现 typed signer 对接平台
Web Crypto、Vault、HSM 或远程签名服务。Go 本地 signer 同样只应视为便利实现。SDK 收到签名后仍会用绑定公钥本地复验。
错误、日志和示例不应输出私钥；payload 日志应只记录长度和摘要。

TypeScript 的 SHA-256/SHA-512 和 Ed25519 验证不再使用仓库自研实现；适配层依赖锁定的成熟密码库。
Node runner、测试 signer 和固定 seed 不属于发布者密钥保护方案。

对 ProgramInfo 使用普通 bytes getter 时，大小检查发生在 getter 返回之后；如需防止供应商在返回前分配
超大对象，使用 `ResolveProgramReader` / `resolveProgramReader` 的受限流式读取接口。

固定测试 seed 是公开 RFC 8032 TEST-ONLY 材料，绝不能用于生产发行。
