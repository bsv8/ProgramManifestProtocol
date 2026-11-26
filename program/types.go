package program

import "github.com/bsv8/StreamSeed/protocol"

// ProgramInfo 是参与 stream ID 计算的不可变节目发行信息。
type ProgramInfo struct {
	// Name 是 NFC 规范化后的节目名称。
	Name string
	// PublishedAtMS 是发布者声明的 Unix Epoch 毫秒（完整 uint64，不证明真实时间）。
	PublishedAtMS uint64
	// NodePublisherKey 是签署 Node 的严格 Ed25519 公钥。
	NodePublisherKey protocol.PublicKey
	// Description 是 NFC 规范化后的节目简介，可以为空。
	Description string
	// CoverMediaType 是 image/jpeg、image/png 或 image/webp。
	CoverMediaType string
	// CoverBytes 是内嵌封面原始字节，最多 1 MiB。
	CoverBytes []byte
	// ReleaseSalt 是本次发行的非全零随机盐。
	ReleaseSalt protocol.ReleaseSalt
	// ChannelPublisherKey 是签署 Channel 公共消息的压缩 secp256k1 公钥。
	ChannelPublisherKey protocol.ChannelPublicKey
}

// ProgramObject 是构造成功的完整 ProgramInfo CBOR 及其 MasterSeed stream ID。
type ProgramObject struct {
	info     ProgramInfo
	streamID protocol.StreamID
	bytes    []byte
}

// DecodedProgram 是严格解析但尚未通过目标 Seed Hash 验证的 ProgramInfo。
type DecodedProgram struct {
	info        ProgramInfo
	objectBytes []byte
}

// VerifiedProgram 是已与 expected stream ID 做 MasterSeed Seed Hash 校验的 ProgramInfo。
//
// 该类型故意不暴露字段。零值或调用方自行创建的值没有 SDK 验证令牌，
// VerifyNodeObject 会拒绝它们；只有 VerifyProgramObject 能生成可认证实例。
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
		info:        cloneProgramInfo(info),
		streamID:    streamID,
		objectBytes: append([]byte(nil), objectBytes...),
		token:       verifiedProgramTokenInstance,
	}
}

// IsAuthenticated 判断此值是否由 SDK 的 VerifyProgramObject 生成。
func (p VerifiedProgram) IsAuthenticated() bool { return p.token == verifiedProgramTokenInstance }

// ProgramInfo 返回已验证节目发行信息的深拷贝。
func (p VerifiedProgram) ProgramInfo() ProgramInfo { return cloneProgramInfo(p.info) }

// StreamID 返回验证时绑定的 MasterSeed stream ID。
func (p VerifiedProgram) StreamID() protocol.StreamID { return p.streamID }

// NodePublisherKey 返回已验证的 Ed25519 节点公钥。
func (p VerifiedProgram) NodePublisherKey() protocol.PublicKey { return p.info.NodePublisherKey }

// ChannelPublisherKey 返回已验证的压缩 secp256k1 Channel 公钥。
func (p VerifiedProgram) ChannelPublisherKey() protocol.ChannelPublicKey {
	return p.info.ChannelPublisherKey
}

// ObjectBytes 返回完整 ProgramInfo CBOR 的独立副本。
func (p VerifiedProgram) ObjectBytes() []byte { return append([]byte(nil), p.objectBytes...) }

// Info 返回 ProgramObject 的节目信息深拷贝。
func (p ProgramObject) Info() ProgramInfo { return cloneProgramInfo(p.info) }

// StreamID 返回完整 ProgramInfo 的 MasterSeed Seed Hash。
func (p ProgramObject) StreamID() protocol.StreamID { return p.streamID }

// Bytes 返回 ProgramObject CBOR 的独立副本。
func (p ProgramObject) Bytes() []byte { return append([]byte(nil), p.bytes...) }

// BytesCopy 返回 ProgramObject CBOR 的独立副本；保留该名称便于调用方表达复制语义。
func (p ProgramObject) BytesCopy() []byte { return p.Bytes() }

// Info 返回 DecodedProgram 的节目信息深拷贝。
func (p DecodedProgram) Info() ProgramInfo { return cloneProgramInfo(p.info) }

// ObjectBytes 返回 DecodedProgram CBOR 的独立副本。
func (p DecodedProgram) ObjectBytes() []byte { return append([]byte(nil), p.objectBytes...) }

// BytesCopy 返回 DecodedProgram CBOR 的独立副本。
func (p DecodedProgram) BytesCopy() []byte { return p.ObjectBytes() }

// BytesCopy 返回 VerifiedProgram CBOR 的独立副本。
func (p VerifiedProgram) BytesCopy() []byte { return p.ObjectBytes() }

func cloneProgramInfo(info ProgramInfo) ProgramInfo {
	info.CoverBytes = append([]byte(nil), info.CoverBytes...)
	return info
}
