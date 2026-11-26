# StreamSeed V1 Protocol Index

StreamSeed V1 的协议资料分层如下：

| 层 | 权威文件 | 职责 |
|---|---|---|
| Wire 字节格式 | [`v1/wire-messages.cddl`](v1/wire-messages.cddl) | 唯一规范性格式、字段顺序和 Kind 真值 |
| 中文协议说明 | [`../docs/protocol/wire-messages.zh.md`](../docs/protocol/wire-messages.zh.md) | 字段含义、验证顺序、信任边界 |
| 点对点控制 | [`v1/control-messages.cddl`](v1/control-messages.cddl) · [`../docs/protocol/control-messages.zh.md`](../docs/protocol/control-messages.zh.md) | 节目报价、节点请求、错误、身份与签名 |
| 产品需求 | [`../docs/streamseed-v1-需求文档.md`](../docs/streamseed-v1-需求文档.md) | SDK 目标、非目标和验收标准 |

本文只作为入口，不重复定义第四套字段布局。

## 协议对象

```text
Kind 1  ProgramInfo
Kind 2  DATA Node
Kind 3  END Node
```

三种对象均为 RFC 8949 core deterministic CBOR 固定数组。ProgramInfo 是可按 hash 获取的节目对象；
DATA/END Node 是可按 `(stream_id, node_id)` 获取的并列流对象。Kind 1 不是 Node 链头包，Node 验证
也不需要从 Node 0 开始。

## 核心公式

```text
stream_id = MasterSeed.SeedHash(exact program_info_cbor)
node_seed_hash = MasterSeed.SeedHash(exact node_cbor)
payload_hash = SHA-256(exact media_container_cbor)

node_signature_input = deterministic-CBOR([
  "streamseed/node-signature",
  1,
  node_kind,
  exact node_document_cbor
])
```

任何影响 CDDL、签名对象、stream ID 输入或确定性验收规则的改变，都必须发布新协议版本并新增跨语言
固定向量。
