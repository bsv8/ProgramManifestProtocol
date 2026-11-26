# V1 测试向量

`vectors.json` 是 Go/TypeScript 共同读取的静态合法向量：二进制字段使用小写 hex，uint64 使用十进制字符串。节目单包含十项字段、内嵌封面和双公钥；节点包含六项认证文档、媒体块数组、前序引用、签名和完整文件 MasterSeed Seed Hash。`control-vectors.json` 固定 ProgramQuote、NodeRequest、ControlError 的 body、签名输入、DER 签名和完整消息字节。

`invalid-vectors.json` 保存顶层非法 CBOR/路由样例。各语言测试和工程仓 `parity/StreamSeed/` 还覆盖普通 SHA-256 冒充文件 Seed Hash、媒体字节与边界篡改、引用乱序、跨节目节点、错误序号、END 结构、超限和旧草案拒绝。

私钥 seed 是 RFC 8032 公开 TEST-ONLY 材料，不能用于生产发布。
