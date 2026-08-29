import { ed25519 } from "@noble/curves/ed25519.js";

const ED25519_POINT_SIZE = 32;
const ED25519_SIGNATURE_SIZE = 64;

/**
 * 严格检查 Ed25519 公钥编码。
 *
 * `zip215=false` 对齐 RFC 8032 / FIPS 186-5 风格的规范编码；另外拒绝小阶点，
 * 使 ProgramInfo 和 NodeDocument 的发布者身份不能使用模糊的低阶点表示。
 */
export function isValidPublicKey(value: Uint8Array): boolean {
  if (value.length !== ED25519_POINT_SIZE) return false;
  try {
    const point = ed25519.Point.fromBytes(value, false);
    return !point.isSmallOrder();
  } catch {
    return false;
  }
}

/** 严格检查 R 点编码、小阶 R 以及 S < L。 */
export function isValidSignatureEncoding(value: Uint8Array): boolean {
  if (value.length !== ED25519_SIGNATURE_SIZE) return false;
  try {
    const r = ed25519.Point.fromBytes(value.subarray(0, ED25519_POINT_SIZE), false);
    const s = littleEndianToBigInt(value.subarray(ED25519_POINT_SIZE));
    return !r.isSmallOrder() && s < ed25519.Point.Fn.ORDER;
  } catch {
    return false;
  }
}

/**
 * 使用成熟密码库验证严格 Ed25519 签名。
 * 此发布模块不执行私钥运算；调用方仍应先通过 isValidSignatureEncoding。
 */
export function verifyEd25519(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (!isValidPublicKey(publicKey) || !isValidSignatureEncoding(signature)) return false;
  try {
    return ed25519.verify(signature, message, publicKey, { zip215: false });
  } catch {
    return false;
  }
}

function littleEndianToBigInt(value: Uint8Array): bigint {
  let result = 0n;
  for (let index = value.length - 1; index >= 0; index -= 1) {
    result = (result << 8n) | BigInt(value[index] ?? 0);
  }
  return result;
}
