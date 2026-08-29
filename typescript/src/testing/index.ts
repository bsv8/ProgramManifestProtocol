/**
 * 测试辅助入口，不属于生产 signer API。
 * 生产环境应实现 NodeSigner 并连接 Web Crypto、Vault、HSM 或远程签名服务。
 */
export { TestOnlyLocalNodeSigner, generateTestOnlyLocalNodeSigner } from "../node/signer.js";
export { publicKeyFromSeed, signEd25519 } from "./ed25519.js";
