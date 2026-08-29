package program

import "github.com/bsv8/StreamSeed/protocol"

// ProgramInfo 是参与 stream ID 计算的不可变节目发行信息。
type ProgramInfo struct {
	// Name 是 NFC 规范化后的节目名称。
	Name string
	// PublishedAtMS 是发布者声明的 Unix Epoch 毫秒（完整 uint64，不证明真实时间）。
	PublishedAtMS uint64
	// PublisherPublicKey 是签署 Node 的严格 Ed25519 公钥。
	PublisherPublicKey protocol.PublicKey
	// Description 是 NFC 规范化后的节目简介，可以为空。
	Description string
	// CoverSeedHash 是封面 MasterSeed 的 32 字节 raw seed hash。
	CoverSeedHash protocol.Digest
	// ReleaseSalt 是本次发行的非全零随机盐。
	ReleaseSalt protocol.ReleaseSalt
}

// ProgramObject 是构造成功的完整 ProgramInfo CBOR 及其 stream ID。
type ProgramObject struct {
	ProgramInfo
	// StreamID 等于 Bytes 的 SHA-256。
	StreamID protocol.StreamID
	// bytes 是完整 deterministic-CBOR 对象的内部副本；通过 Bytes 方法读取副本。
	bytes []byte
}

// DecodedProgram 是严格解析但尚未通过目标 hash 验证的 ProgramInfo。
type DecodedProgram struct {
	ProgramInfo
	// objectBytes 是输入对象的内部副本；通过 ObjectBytes 方法读取副本。
	objectBytes []byte
}

// VerifiedProgram 是已与 expected stream ID 做 exact SHA-256 校验的 ProgramInfo。
//
// 该类型故意不暴露字段。零值或调用方自行创建的值没有 SDK 验证令牌，
// VerifyNode 会拒绝它们；只有 VerifyProgramObject 能生成可认证实例。
type VerifiedProgram struct {
	info        ProgramInfo
	streamID    protocol.StreamID
	objectBytes []byte
	token       *verifiedProgramToken
}

type verifiedProgramToken struct{}

var verifiedProgramTokenInstance = &verifiedProgramToken{}

func newVerifiedProgram(info ProgramInfo, streamID protocol.StreamID, objectBytes []byte) VerifiedProgram {
	return VerifiedProgram{
		info:        info,
		streamID:    streamID,
		objectBytes: append([]byte(nil), objectBytes...),
		token:       verifiedProgramTokenInstance,
	}
}

// IsAuthenticated 判断此值是否由 SDK 的 VerifyProgramObject 生成。
func (p VerifiedProgram) IsAuthenticated() bool { return p.token == verifiedProgramTokenInstance }

// ProgramInfo 返回已验证节目发行信息的值副本。
func (p VerifiedProgram) ProgramInfo() ProgramInfo { return p.info }

// StreamID 返回验证时绑定的 stream ID。
func (p VerifiedProgram) StreamID() protocol.StreamID { return p.streamID }

// PublisherPublicKey 返回已验证发布者公钥。
func (p VerifiedProgram) PublisherPublicKey() protocol.PublicKey { return p.info.PublisherPublicKey }

// ObjectBytes 返回完整 ProgramInfo CBOR 的独立副本。
func (p VerifiedProgram) ObjectBytes() []byte { return append([]byte(nil), p.objectBytes...) }

// Bytes 返回 ProgramObject CBOR 的独立副本。
func (p ProgramObject) Bytes() []byte { return append([]byte(nil), p.bytes...) }

// BytesCopy 返回 ProgramObject CBOR 的独立副本；保留该名称便于调用方表达复制语义。
func (p ProgramObject) BytesCopy() []byte { return p.Bytes() }

// ObjectBytes 返回 DecodedProgram CBOR 的独立副本。
func (p DecodedProgram) ObjectBytes() []byte { return append([]byte(nil), p.objectBytes...) }

// BytesCopy 返回 DecodedProgram CBOR 的独立副本。
func (p DecodedProgram) BytesCopy() []byte { return p.ObjectBytes() }

// BytesCopy 返回 VerifiedProgram CBOR 的独立副本。
func (p VerifiedProgram) BytesCopy() []byte { return p.ObjectBytes() }
