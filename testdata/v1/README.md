# V1 测试向量

`vectors.json` 是两端共同读取的静态合法向量：二进制字段使用小写 hex，`uint64` 使用十进制字符串。
私钥 seed 是 RFC 8032 公开测试材料，只能用于测试，不能用于生产发布。

`invalid-vectors.json` 保存最小的顶层非法 CBOR/路由样例；各语言测试还会对字段截断、hash、签名、
Unicode、长度和 Node 语义错误进行本地变体测试。
