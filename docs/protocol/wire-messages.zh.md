# StreamSeed Wire Protocol V1 中文说明

唯一 wire 真值是 [`spec/v1/wire-messages.cddl`](../../spec/v1/wire-messages.cddl)。本文解释字段、验证顺序和信任边界，不定义第二套格式。

## 1. 对象与文件身份

```text
Kind 1  ProgramInfo
Kind 2  DATA Node
Kind 3  END Node
```

三种对象都是确定性 CBOR 固定数组，以 `[1, kind, ...]` 开头。ProgramInfo 不是链头包；DATA/END 可独立获取和验证。

所有完整文件使用官方 MasterSeed SDK 计算 Seed Hash：

```text
stream_id       = MasterSeed.SeedHash(exact ProgramInfo CBOR)
node_seed_hash  = MasterSeed.SeedHash(exact DATA/END CBOR)
```

MasterSeed 对完整文件顺序按 256 KiB 分块，组织块摘要为 Seed，再取 Seed 字节的 SHA-256。媒体内容摘要仍使用普通 SHA-256，二者不能混用。

## 2. Kind 1：ProgramInfo

```text
[
  1, 1, name, publishedAtMs, nodePublisherKey, description,
  coverMediaType, coverBytes, releaseSalt, channelPublisherKey
]
```

| 字段 | 约束 |
|---|---|
| `name` | UTF-8 NFC，1–1024 字节 |
| `publishedAtMs` | uint64 Unix 毫秒，不证明真实时间 |
| `nodePublisherKey` | 32 字节严格 Ed25519 公钥 |
| `description` | UTF-8 NFC，0–65535 字节 |
| `coverMediaType` | `image/jpeg`、`image/png` 或 `image/webp` |
| `coverBytes` | 内嵌封面原始字节，最多 1 MiB；SDK 不解码图像 |
| `releaseSalt` | 32 字节非全零发行盐 |
| `channelPublisherKey` | 33 字节规范压缩 secp256k1 公钥 |

完整 ProgramInfo 最多 1 MiB + 128 KiB。验证顺序为：对象大小、完整字节 MasterSeed Seed Hash、期望 stream ID、严格解析、NFC 与字段约束、重编码逐字节比较。

## 3. NodeDocument 与引用

```text
Ref          = [nodeId, nodeSeedHash]
NodeDocument = [
  streamId, nodeId, nodePublisherKey, payloadSize, payloadHash, refs
]
```

- `streamId` 必须等于已验证节目单的流 ID。
- `nodeId` 是 uint64；Go 使用 `uint64`，TypeScript 使用 `bigint`。
- `nodePublisherKey` 必须等于节目单节点公钥。
- `payloadSize`/`payloadHash` 绑定 DATA 的 exact 媒体容器 CBOR；END 分别为 0 和 `SHA-256(empty)`。
- 序号 0 的 `refs` 为空。
- 序号 `i>0` 包含 1–`min(i,64)` 条引用，序号严格为 `i-1, i-2, ...`。
- 每条 `nodeSeedHash` 是对应前序完整节点文件的 32 字节 MasterSeed Seed Hash。

引用结构在签名验证前检查。跨节点的哈希冲突和连续完成判定由宿主索引负责。

## 4. 签名

```text
signature = Ed25519.sign(
  deterministicCBOR([
    "streamseed/node-signature", 1, kind, exactNodeDocumentCBOR
  ])
)
```

`kind` 为 2 或 3，DATA 与 END 不能互换。`exactNodeDocumentCBOR` 是外层 `bstr` 内的原始规范字节，签名不能使用解码后重新生成的另一种表示。

## 5. Kind 2：DATA

```text
[1, 2, exactNodeDocumentCBOR, signature, exactMediaArrayCBOR]
```

`exactMediaArrayCBOR` 内部是：

```text
[bstr, bstr, ...]
```

每项是一个非空完整媒体块，原样保留顺序和字节。容器 1–4096 项，完整容器 CBOR 最多 16 MiB。BitFS 的 256 KiB 块可能落在媒体块中间，媒体层只能从完整组装节点文件中提取各项。

验证顺序：

1. 完整对象大小与期望文件 Seed Hash；
2. 固定外壳、版本、Kind 和 exact NodeDocument；
3. 引用结构、节目流 ID、节点公钥和期望序号；
4. 媒体数组项数、空块、完整容器大小与普通 SHA-256；
5. Ed25519 签名；
6. EOF 和重编码逐字节比较；
7. 全部成功后交付媒体块与扩展引用。

## 6. Kind 3：END

```text
[1, 3, exactNodeDocumentCBOR, signature]
```

END 没有媒体容器。NodeDocument 必须声明 `payloadSize=0` 和 `payloadHash=SHA-256(empty)`。END 完整文件仍有自己的 MasterSeed Seed Hash。空节目可以直接发布序号 0 的 END。

## 7. 构造、恢复与验证入口

构造器按以下顺序生成节点：

1. 从已提交引用生成本次 refs；
2. 编码 exact 媒体容器并计算普通 SHA-256；
3. 编码 NodeDocument、签名并封装完整节点；
4. 对完整节点计算 MasterSeed Seed Hash；
5. 提交后把新节点引用放入近期历史。

恢复状态必须包含下一序号、近期引用、sealed、exhausted 和引用数量。只有状态提交成功的节点才能进入宿主可售索引；文件落盘与 CAS 由宿主实现。

`VerifyNodeObject` 接收完整字节、期望 Seed Hash、期望序号和已验证节目单。宿主已由 BitFS 验收完整文件时，可用 `VerifyNodeObjectWithSeedHash` 复用同一语义验证。

## 8. 确定性编码纪律

- 只允许 definite-length array/tstr/bstr；
- 禁止 map、tag、float、simple value、indefinite-length 和 trailing bytes；
- 所有整数和长度使用最短 CBOR 表示；
- 固定数组长度，不按字段存在性猜测版本；
- 解码后重编码必须逐字节相等；
- 完整对象与子字段在分配前检查上限；
- exact bytes、封面、公钥、refs 和媒体块在 API 边界深拷贝；
- 未知版本/Kind 立即拒绝；
- 旧八元 ProgramInfo、五元 NodeDocument 和单一 payload 草案按新版严格规则拒绝，不做兼容解析。
