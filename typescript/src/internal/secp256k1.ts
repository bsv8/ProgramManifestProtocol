import { secp256k1 } from "@noble/curves/secp256k1.js";

/** Validate a canonical compressed secp256k1 public-key encoding. */
export function isValidCompressedPublicKey(value: Uint8Array): boolean {
  if (value.length !== 33 || (value[0] !== 0x02 && value[0] !== 0x03)) return false;
  try {
    const hex = Array.from(value, (byte) => byte.toString(16).padStart(2, "0")).join("");
    secp256k1.Point.fromHex(hex).assertValidity();
    return true;
  } catch {
    return false;
  }
}
