# StreamSeed V1 安全边界

## 验证链

```text
exact ProgramInfo CBOR
        │ MasterSeed.CreateSeed
        ▼
known stream_id ──► VerifyProgramObject
        │
        ├─ nodePublisherKey (Ed25519)
        └─ channelPublisherKey (compressed secp256k1)
                 │
                 ▼
exact Node CBOR ──► MasterSeed Seed Hash + VerifyNodeObject
                 │
                 ├─ stream_id / node_id / refs
                 ├─ media container size + SHA-256
                 └─ Ed25519 signature over Kind + exact NodeDocument
```

ProgramInfo 没有额外节目签名。已知 stream ID 首先认证不可变 ProgramInfo 字节；其中的节点公钥用于认证 Node，Channel 公钥用于认证接入层公共消息。Node 自带公钥不能单独证明它属于目标流。

## 两种摘要不能混用

- **文件身份**：ProgramInfo、DATA、END 的完整 exact CBOR 字节经官方 MasterSeed SDK 分块后取 Seed Hash。
- **媒体内容摘要**：DATA 的 exact `[bstr, ...]` 容器 CBOR 使用普通 SHA-256。
- **END 空摘要**：NodeDocument 的 `payloadHash=SHA-256(empty)`；END 完整文件的 MasterSeed Seed Hash 不是空摘要。

MasterSeed 固定按 256 KiB 对完整文件分块。`HashSeed`/`hashSeed` 只对 seed 字节求 SHA-256，不能替代完整文件 Seed Hash。

## 严格 profile

- 只接受 RFC 8949 core deterministic CBOR 的 definite-length fixed arrays。
- 拒绝 map、tag、float、simple value、indefinite-length、非最短整数/长度和 trailing bytes。
- 名称/简介构造时 NFC 规范化，解析时拒绝非 NFC；文本按 UTF-8 严格处理。
- Ed25519 公钥拒绝非规范点和小阶公钥；签名拒绝非规范/小阶 `R` 和 `S >= L`。
- Channel 公钥必须是 33 字节规范压缩 secp256k1 点，前缀仅允许 `02`/`03`，`x < p` 且满足曲线方程。
- 节点签名消息包含固定 domain、版本、Kind 和 exact NodeDocument CBOR，DATA/END 不能换壳。
- 引用必须严格为 `i-1, i-2, ...`，最多 64 条；发现同一序号不同已认证 Seed Hash 的冲突由宿主记录并停止该段连续完成判定。

## 控制消息身份

`/streamseed/control/1.0.0` 上的 ProgramQuote、NodeRequest、ControlError 使用独立 `streamseed/control-signature` 域和 strict-DER/low-S secp256k1 签名。报价/错误由卖方签署，节点请求由买方签署；签名公钥必须等于已认证连接 remote key。body 内双方公钥、需求 ID/digest、节目报价 digest、序号和节点 Seed Hash 还必须由宿主交叉核对。控制流与普通 BitFS 文件流分离，控制失败不改变已建立文件会话。

## 资源与不可变输入

ProgramInfo 上限为 1 MiB + 128 KiB；DATA 完整媒体容器上限为 16 MiB、最多 4096 项；完整 Node 上限为 16 MiB + 4096。数组项数和字段长度在分配相应结构前检查。

TypeScript 在异步 MasterSeed 计算前复制输入快照，确保“被哈希的字节”和“被解析的字节”一致。`NodeBuilder` 在入队时复制媒体块，避免排队期间输入被修改。Go/TS 的封面、公钥、refs、媒体块和 exact bytes getter 均返回深拷贝。

bytes getter 只能在回调返回后检查大小；需要限制供应商读取阶段内存时使用 `ResolveProgramReader` / `resolveProgramReader`。

## 宿主验收复用

`VerifyNodeObjectWithSeedHash` / `verifyNodeObjectWithSeedHash` 仅用于宿主已经通过 BitFS 完成完整文件组装、Seed Hash、块和长度验收的场景。调用方必须保证传入不可变字节；其他场景必须使用会重新计算 MasterSeed 的 `VerifyNodeObject` / `verifyNodeObject`。

## 密钥与测试材料

TypeScript 本地 seed signer 只存在于仓库测试入口，不随生产包导出。Go 本地 signer 同样只应视为便利实现。生产环境必须实现 typed signer 并接入平台 Web Crypto、Vault、HSM 或远程签名服务。SDK 收到签名后仍会用绑定公钥本地复验。

固定测试 seed 是公开 RFC 8032 TEST-ONLY 材料，绝不能用于生产发行。错误、日志和示例不得输出私钥；媒体日志只记录长度和摘要。
