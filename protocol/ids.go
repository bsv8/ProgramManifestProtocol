package protocol

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strconv"

	"github.com/bsv8/StreamSeed/internal/secp256k1strict"
)

// Digest 是不可变语义上的 32 字节 SHA-256 原始摘要。
type Digest [DigestSize]byte

// StreamID 是由完整 ProgramInfo CBOR 的 MasterSeed Seed Hash 得到的 32 字节 ID。
type StreamID [DigestSize]byte

// PublicKey 是严格 Ed25519 公钥的 32 字节编码。
type PublicKey [PublicKeySize]byte

// ChannelPublicKey 是严格压缩 secp256k1 公钥的 33 字节编码。
type ChannelPublicKey [ChannelPublicKeySize]byte

// Signature 是严格 Ed25519 签名的 64 字节编码。
type Signature [SignatureSize]byte

// ReleaseSalt 是非全零的 32 字节发行随机盐。
type ReleaseSalt [DigestSize]byte

// NodeID 是不发生 JavaScript 精度损失的 uint64 节点编号。
type NodeID uint64

// NewDigest 从 raw bytes 构造固定长度摘要，并复制输入。
func NewDigest(raw []byte) (Digest, error) {
	var out Digest
	if len(raw) != DigestSize {
		return out, NewError(ErrorInvalidLength, fmt.Errorf("digest length %d", len(raw)))
	}
	copy(out[:], raw)
	return out, nil
}

// NewStreamID 从 raw bytes 构造 StreamID，并复制输入。
func NewStreamID(raw []byte) (StreamID, error) {
	var out StreamID
	if len(raw) != DigestSize {
		return out, NewError(ErrorInvalidLength, fmt.Errorf("stream ID length %d", len(raw)))
	}
	copy(out[:], raw)
	return out, nil
}

// NewPublicKey 从 raw bytes 构造公钥值，并复制输入。曲线合法性由 Ed25519 层检查。
func NewPublicKey(raw []byte) (PublicKey, error) {
	var out PublicKey
	if len(raw) != DigestSize {
		return out, NewError(ErrorInvalidLength, fmt.Errorf("public key length %d", len(raw)))
	}
	copy(out[:], raw)
	return out, nil
}

// NewChannelPublicKey 从 raw bytes 构造压缩 secp256k1 公钥值，并复制输入。
func NewChannelPublicKey(raw []byte) (ChannelPublicKey, error) {
	var out ChannelPublicKey
	if len(raw) != ChannelPublicKeySize {
		return out, NewError(ErrorInvalidLength, fmt.Errorf("channel public key length %d", len(raw)))
	}
	if !secp256k1strict.IsValidCompressedPublicKey(raw) {
		return out, NewError(ErrorInvalidPublicKey, fmt.Errorf("channel public key is not a canonical compressed secp256k1 point"))
	}
	copy(out[:], raw)
	return out, nil
}

// NewSignature 从 raw bytes 构造签名值，并复制输入。
func NewSignature(raw []byte) (Signature, error) {
	var out Signature
	if len(raw) != SignatureSize {
		return out, NewError(ErrorInvalidLength, fmt.Errorf("signature length %d", len(raw)))
	}
	copy(out[:], raw)
	return out, nil
}

// NewReleaseSalt 从 raw bytes 构造非全零发行盐，并复制输入。
func NewReleaseSalt(raw []byte) (ReleaseSalt, error) {
	var out ReleaseSalt
	if len(raw) != DigestSize {
		return out, NewError(ErrorInvalidLength, fmt.Errorf("release salt length %d", len(raw)))
	}
	copy(out[:], raw)
	if out.IsZero() {
		return ReleaseSalt{}, NewError(ErrorInvalidLength, fmt.Errorf("release salt must not be all zero"))
	}
	return out, nil
}

// GenerateReleaseSalt 使用系统密码学随机源生成发行盐。
func GenerateReleaseSalt() (ReleaseSalt, error) {
	return GenerateReleaseSaltFrom(rand.Reader)
}

// GenerateReleaseSaltFrom 从指定随机源读取发行盐，便于测试注入失败或固定输入。
func GenerateReleaseSaltFrom(random io.Reader) (ReleaseSalt, error) {
	var out ReleaseSalt
	if random == nil {
		return out, NewError(ErrorRandomSourceFailure, fmt.Errorf("nil random source"))
	}
	if _, err := io.ReadFull(random, out[:]); err != nil {
		return ReleaseSalt{}, NewError(ErrorRandomSourceFailure, err)
	}
	if out.IsZero() {
		// 重新读取一次不是必要的安全要求；明确拒绝，避免把全零值当作合法盐。
		return ReleaseSalt{}, NewError(ErrorRandomSourceFailure, fmt.Errorf("random source returned all zero salt"))
	}
	return out, nil
}

// Bytes 返回摘要的独立副本。
func (d Digest) Bytes() []byte { return cloneBytes(d[:]) }

// Bytes 返回 StreamID 的独立副本。
func (id StreamID) Bytes() []byte { return cloneBytes(id[:]) }

// Bytes 返回公钥的独立副本。
func (key PublicKey) Bytes() []byte { return cloneBytes(key[:]) }

// Bytes 返回 Channel 公钥的独立副本。
func (key ChannelPublicKey) Bytes() []byte { return cloneBytes(key[:]) }

// Bytes 返回签名的独立副本。
func (sig Signature) Bytes() []byte { return cloneBytes(sig[:]) }

// Bytes 返回发行盐的独立副本。
func (salt ReleaseSalt) Bytes() []byte { return cloneBytes(salt[:]) }

// Hex 返回小写 hex 表示。
func (d Digest) Hex() string { return hex.EncodeToString(d[:]) }

// Hex 返回小写 stream ID hex 表示。
func (id StreamID) Hex() string { return hex.EncodeToString(id[:]) }

// Hex 返回小写公钥 hex 表示。
func (key PublicKey) Hex() string { return hex.EncodeToString(key[:]) }

// Hex 返回小写 Channel 公钥 hex 表示。
func (key ChannelPublicKey) Hex() string { return hex.EncodeToString(key[:]) }

// Hex 返回小写签名 hex 表示。
func (sig Signature) Hex() string { return hex.EncodeToString(sig[:]) }

// Hex 返回小写发行盐 hex 表示。
func (salt ReleaseSalt) Hex() string { return hex.EncodeToString(salt[:]) }

// ParseDigestHex 严格解析恰好 64 个 hex 字符。
func ParseDigestHex(value string) (Digest, error) {
	var out Digest
	if len(value) != DigestSize*2 {
		return out, NewError(ErrorInvalidHashEncoding, fmt.Errorf("hex length %d", len(value)))
	}
	decoded, err := hex.DecodeString(value)
	if err != nil {
		return out, NewError(ErrorInvalidHashEncoding, err)
	}
	copy(out[:], decoded)
	return out, nil
}

// ParseStreamIDHex 严格解析恰好 64 个 hex 字符。
func ParseStreamIDHex(value string) (StreamID, error) {
	var out StreamID
	digest, err := ParseDigestHex(value)
	if err != nil {
		return out, err
	}
	copy(out[:], digest[:])
	return out, nil
}

// ParseStreamID 接受恰好 32 字节 raw 或 64 字符 hex，其他形式全部拒绝。
func ParseStreamID(value []byte) (StreamID, error) {
	if len(value) == DigestSize {
		return NewStreamID(value)
	}
	if len(value) == DigestSize*2 {
		return ParseStreamIDHex(string(value))
	}
	return StreamID{}, NewError(ErrorInvalidHashEncoding, fmt.Errorf("stream ID must be 32 raw bytes or 64 hex characters"))
}

// Equal 使用常量时间比较固定摘要。
func (d Digest) Equal(other Digest) bool { return subtle.ConstantTimeCompare(d[:], other[:]) == 1 }

// Equal 使用常量时间比较 StreamID。
func (id StreamID) Equal(other StreamID) bool {
	return subtle.ConstantTimeCompare(id[:], other[:]) == 1
}

// Equal 使用常量时间比较固定公钥。
func (key PublicKey) Equal(other PublicKey) bool {
	return subtle.ConstantTimeCompare(key[:], other[:]) == 1
}

// Equal 使用常量时间比较 Channel 公钥。
func (key ChannelPublicKey) Equal(other ChannelPublicKey) bool {
	return subtle.ConstantTimeCompare(key[:], other[:]) == 1
}

// Equal 使用常量时间比较签名。
func (sig Signature) Equal(other Signature) bool {
	return subtle.ConstantTimeCompare(sig[:], other[:]) == 1
}

// IsZero 判断发行盐是否全零。
func (salt ReleaseSalt) IsZero() bool {
	var zero ReleaseSalt
	return salt == zero
}

// NextNodeID 返回下一个节点编号；MaxUint64 后返回 NODE_ID_OVERFLOW。
func NextNodeID(current NodeID) (NodeID, error) {
	if uint64(current) == math.MaxUint64 {
		return 0, NewError(ErrorNodeIDOverflow, fmt.Errorf("node ID %d cannot advance", current))
	}
	return current + 1, nil
}

// MarshalJSON 将固定值编码为小写 hex 字符串，避免暴露可变字节数组。
func (d Digest) MarshalJSON() ([]byte, error) { return json.Marshal(d.Hex()) }

// MarshalJSON 将 StreamID 编码为小写 hex 字符串。
func (id StreamID) MarshalJSON() ([]byte, error) { return json.Marshal(id.Hex()) }

// UnmarshalJSON 严格解析 hex 字符串。
func (d *Digest) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return NewError(ErrorInvalidHashEncoding, err)
	}
	parsed, err := ParseDigestHex(value)
	if err != nil {
		return err
	}
	*d = parsed
	return nil
}

// UnmarshalJSON 严格解析 StreamID hex 字符串。
func (id *StreamID) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return NewError(ErrorInvalidHashEncoding, err)
	}
	parsed, err := ParseStreamIDHex(value)
	if err != nil {
		return err
	}
	*id = parsed
	return nil
}

// MarshalJSON 将 NodeID 编码为十进制字符串，避免 JavaScript number 精度损失。
func (id NodeID) MarshalJSON() ([]byte, error) {
	return json.Marshal(strconv.FormatUint(uint64(id), 10))
}

// UnmarshalJSON 只接受无前导零的无符号十进制字符串。
func (id *NodeID) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return NewError(ErrorInvalidLength, err)
	}
	if value == "" || (len(value) > 1 && value[0] == '0') {
		return NewError(ErrorInvalidLength, fmt.Errorf("invalid node ID decimal string"))
	}
	parsed, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return NewError(ErrorInvalidLength, err)
	}
	*id = NodeID(parsed)
	return nil
}

func cloneBytes(value []byte) []byte {
	return append([]byte(nil), value...)
}
