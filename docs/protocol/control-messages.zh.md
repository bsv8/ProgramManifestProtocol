# StreamSeed V1 点对点控制协议

字节真值是 [`spec/v1/control-messages.cddl`](../../spec/v1/control-messages.cddl)。控制消息只在已认证的 libp2p/WebRTC connection 上传递，不替换 Channel 公共消息，也不进入普通 BitFS Artifact 流。

## 1. 传输与身份

```text
protocol ID = /streamseed/control/1.0.0
frame       = uvarint(len(exact CBOR)) || exact CBOR
maximum     = 64 KiB
```

同一 connection 可承载一条控制流和多条 `/bitfs/wire/1.0.0` 文件流。控制流解析或签名失败只关闭控制流，不改变已建立的文件会话。

- 节目报价和错误由卖方签署，签名公钥必须等于连接认证 remote key。
- 节点请求由买方签署，签名公钥必须等于连接认证 remote key。
- body 内买卖双方公钥还必须与本地身份及报价/请求关系交叉核对。
- Channel Publisher Key 只用于节目公共通知；Node Publisher Key 只用于 Ed25519 节点签名；二者不能替代 BitFS/控制传输身份。

## 2. 消息外壳与签名

```text
ControlMessage = [1, kind, exactBodyCBOR, signature]
kind           = 1 ProgramQuote / 2 NodeRequest / 3 ControlError
signature      = strict DER, low-S secp256k1 ECDSA
```

签名输入：

```text
signatureInput = deterministic-CBOR([
  "streamseed/control-signature", 1, kind, exactBodyCBOR
])
digest         = SHA-256(signatureInput)
signature      = secp256k1-ECDSA-strict-DER-low-S(digest)
```

签名复用现有接受 32 字节摘要的 Vault/BitFS signer。所有整数使用最短 CBOR；Go 使用 `uint64`，TypeScript 使用 `bigint`。消息重编码必须逐字节相等。

## 3. ProgramQuote

```text
[
  "streamseed/program-quote", 2,
  programSeedHash, buyerPublicKey, sellerPublicKey,
  demandID, demandDigest, expiresAtMs,
  fullBlockPriceSatoshis, hasEnd, endNodeID, endNodeSeedHash
]
```

- `2` 表示 `stream` 类型；普通单文件报价继续是 BitFS Kind 1。
- `programSeedHash` 是完整 ProgramInfo 的 MasterSeed Seed Hash，也是唯一公开节目需求哈希。
- `demandID` 是 Channel HashRequest 的 32 字节 message ID；`demandDigest` 是该已验签需求的 digest。
- `fullBlockPriceSatoshis` 是节目内每个完整 256 KiB 块的绝对聪数，不是 sat/KB。
- `hasEnd=0` 时，`endNodeID` 和 `endNodeSeedHash` 必须为零值。
- `hasEnd=1` 时，END 序号 0 合法；两个字段必须来自卖家已验证的连续链，且对应文件当前可售。

买家依次核对 remote key、签名、买方身份、需求 ID/digest、节目 Seed Hash、过期时间、类型和块单价。归档字段还须与后续购买到的 END 文件一致。

## 4. NodeRequest

```text
[
  "streamseed/node-request",
  programSeedHash, buyerPublicKey, sellerPublicKey,
  demandID, requestID, expiresAtMs,
  programQuoteDigest, nodeID, nodeSeedHash
]
```

- `programQuoteDigest = SHA-256(exact ProgramQuote CBOR)`，绑定卖方签名及全部节目条款。
- `nodeID` 是期望序号，`nodeSeedHash` 是目标完整节点文件的 MasterSeed Seed Hash。
- `requestID` 是每个节点请求独立的 32 字节 ID，用于错误关联、去重和重放保护。

卖家核对控制连接身份、请求签名、节目报价、需求绑定、节目索引、目标序号/Seed Hash、当前可售状态和节目块单价后，为节点创建普通 BitFS Kind 1，并在同一 connection 上另开文件流。Kind 1 的 Seed Hash 是节点文件 Seed Hash，不是节目单 Seed Hash。

## 5. ControlError

```text
[
  "streamseed/control-error",
  buyerPublicKey, sellerPublicKey, requestID, code
]
```

错误由卖方签署，`requestID` 关联原始需求或节点请求。稳定代码：

```text
UNSUPPORTED_VERSION
MALFORMED_CONTROL
UNSUPPORTED_MESSAGE_KIND
INVALID_SIGNATURE
IDENTITY_MISMATCH
INVALID_BODY
QUOTE_EXPIRED
REQUEST_BINDING_MISMATCH
PROGRAM_NOT_FOUND
PROGRAM_UNVERIFIED
NODE_NOT_IN_PROGRAM
CONTENT_UNAVAILABLE
PRICE_MISMATCH
ARCHIVE_INCOMPLETE
SEQUENCE_CONFLICT
RATE_LIMITED
INTERNAL
```

错误只返回安全分类，不携带原始异常文本、完整对象、私钥或签名 preimage。

## 6. 校验顺序

1. 帧长度与完整 CBOR 大小；
2. 固定外壳、版本、Kind、exact body 和 DER 长度；
3. body 固定数组、domain、字段长度、双公钥、引用/归档结构；
4. EOF 与重编码逐字节比较；
5. 签名公钥与认证 remote key；
6. DER/low-S 与 ECDSA 验签；
7. 宿主检查过期、需求、报价、节目索引、价格和可售性。

旧版本、未知 Kind、非规范 CBOR 和任何猜测性兼容解析均拒绝。
