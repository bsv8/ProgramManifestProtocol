import { streamSeedError, ERROR_CODES } from "../protocol/errors.js";

/** 只提供 V1 所需的 RFC 8949 core deterministic CBOR 原子操作。 */
export class CBOREncoder {
  private readonly data: number[] = [];

  array(length: number): void {
    if (!Number.isSafeInteger(length) || length < 0) throw streamSeedError(ERROR_CODES.INVALID_LENGTH, "invalid array length");
    this.head(4, BigInt(length));
  }

  uint(value: bigint): void {
    if (value < 0n || value > 0xffff_ffff_ffff_ffffn) throw streamSeedError(ERROR_CODES.INVALID_LENGTH, "uint is outside uint64");
    this.head(0, value);
  }

  bytes(value: Uint8Array): void {
    this.head(2, BigInt(value.length));
    for (const byte of value) this.data.push(byte);
  }

  text(value: string): void {
    const encoded = new TextEncoder().encode(value);
    this.head(3, BigInt(encoded.length));
    for (const byte of encoded) this.data.push(byte);
  }

  raw(value: Uint8Array): void {
    for (const byte of value) this.data.push(byte);
  }

  finish(): Uint8Array { return new Uint8Array(this.data); }

  private head(major: number, value: bigint): void {
    if (value < 24n) {
      this.data.push((major << 5) | Number(value));
    } else if (value <= 0xffn) {
      this.data.push((major << 5) | 24, Number(value));
    } else if (value <= 0xffffn) {
      this.data.push((major << 5) | 25, Number(value >> 8n), Number(value & 0xffn));
    } else if (value <= 0xffff_ffffn) {
      this.data.push((major << 5) | 26);
      for (let shift = 24n; shift >= 0n; shift -= 8n) this.data.push(Number((value >> shift) & 0xffn));
    } else {
      this.data.push((major << 5) | 27);
      for (let shift = 56n; shift >= 0n; shift -= 8n) this.data.push(Number((value >> shift) & 0xffn));
    }
  }
}

export class CBORDecoder {
  private offset = 0;

  constructor(private readonly data: Uint8Array, private readonly maxItem: bigint) {}

  array(): number {
    const { major, value } = this.head();
    if (major !== 4) throw streamSeedError(ERROR_CODES.INVALID_CBOR, `expected array, got major type ${major}`);
    if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw streamSeedError(ERROR_CODES.INVALID_LENGTH, "array length is not safe");
    return Number(value);
  }

  uint(): bigint {
    const { major, value } = this.head();
    if (major !== 0) throw streamSeedError(ERROR_CODES.INVALID_CBOR, `expected uint, got major type ${major}`);
    return value;
  }

  bytes(requestedMax = 0): Uint8Array {
    const { major, value } = this.head();
    if (major !== 2) throw streamSeedError(ERROR_CODES.INVALID_CBOR, `expected byte string, got major type ${major}`);
    return this.stringBytes(value, requestedMax);
  }

  text(requestedMax = 0): string {
    const { major, value } = this.head();
    if (major !== 3) throw streamSeedError(ERROR_CODES.INVALID_CBOR, `expected text string, got major type ${major}`);
    const bytes = this.stringBytes(value, requestedMax);
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch (error) {
      throw streamSeedError(ERROR_CODES.INVALID_UTF8, "text string is not valid UTF-8", error);
    }
  }

  requireEOF(): void {
    if (this.offset !== this.data.length) throw streamSeedError(ERROR_CODES.TRAILING_DATA, `${this.data.length - this.offset} trailing bytes`);
  }

  private head(): { major: number; value: bigint } {
    const first = this.data[this.offset++];
    if (first === undefined) throw streamSeedError(ERROR_CODES.INVALID_CBOR, "unexpected end of input");
    const major = first >> 5;
    const additional = first & 0x1f;
    if (additional < 24) return { major, value: BigInt(additional) };
    if (additional === 31) throw streamSeedError(ERROR_CODES.NON_CANONICAL_CBOR, "indefinite-length item is forbidden");
    if (additional !== 24 && additional !== 25 && additional !== 26 && additional !== 27) {
      throw streamSeedError(ERROR_CODES.INVALID_CBOR, "reserved CBOR additional information");
    }
    const count = 1 << (additional - 24);
    if (this.offset + count > this.data.length) throw streamSeedError(ERROR_CODES.INVALID_CBOR, "truncated CBOR argument");
    let value = 0n;
    for (let index = 0; index < count; index += 1) value = (value << 8n) | BigInt(this.data[this.offset++]!);
    const shortest = additional === 24 ? 24n : additional === 25 ? 0x100n : additional === 26 ? 0x1_0000n : 0x1_0000_0000n;
    if (value < shortest) throw streamSeedError(ERROR_CODES.NON_CANONICAL_CBOR, "non-shortest CBOR argument");
    return { major, value };
  }

  private stringBytes(length: bigint, requestedMax: number): Uint8Array {
    const requested = requestedMax > 0 ? BigInt(requestedMax) : 0n;
    const limit = this.maxItem === 0n ? requested : requested === 0n || this.maxItem < requested ? this.maxItem : requested;
    if (limit !== 0n && length > limit) throw streamSeedError(ERROR_CODES.FIELD_TOO_LARGE, `item length ${length} exceeds ${limit}`);
    if (length > BigInt(this.data.length - this.offset)) throw streamSeedError(ERROR_CODES.INVALID_CBOR, "truncated string or byte string");
    const size = Number(length);
    const output = this.data.slice(this.offset, this.offset + size);
    this.offset += size;
    return output;
  }
}
