package node

import "github.com/bsv8/StreamSeed/protocol"

// NodeFields 是构造 Node 时由调用方提供的公共定位字段。
type NodeFields struct {
	// StreamID 是 Node 所属的节目 ID。
	StreamID protocol.StreamID
	// NodeID 是本 Node 在 stream 中的 uint64 位置。
	NodeID protocol.NodeID
	// PublisherPublicKey 必须与 signer.PublicKey() 相同。
	PublisherPublicKey protocol.PublicKey
}

// NodeDocument 是 DATA/END 共用的五元认证子文档。
type NodeDocument struct {
	// StreamID 是 Node 所属的节目 ID。
	StreamID protocol.StreamID
	// NodeID 是从 0 开始递增的节点编号。
	NodeID protocol.NodeID
	// PublisherPublicKey 是签署此 Node 的 Ed25519 公钥。
	PublisherPublicKey protocol.PublicKey
	// PayloadSize 是聚合后完整 payload 字节容器的字节数；END 必须为 0。
	PayloadSize uint64
	// PayloadHash 是聚合后完整 payload 字节容器的 SHA-256；END 必须为 SHA-256(empty)。
	PayloadHash protocol.Digest
}

// NodeSigningFields 是 typed signer 收到的结构化签名字段。
type NodeSigningFields struct {
	// Kind 用于绑定 DATA/END，防止跨 Kind 换壳。
	Kind protocol.Kind
	// Document 是待签名的认证子文档。
	Document NodeDocument
}

// DecodedNode 是严格解析但尚未绑定目标 ProgramInfo 或签名信任的 Node。
type DecodedNode struct {
	// Kind 是 DATA 或 END。
	Kind protocol.Kind
	// Document 是解码后的认证子文档。
	Document NodeDocument
	// documentBytes 是外层携带的 exact canonical 子文档内部副本。
	documentBytes []byte
	// Signature 是发布者 Node 签名。
	Signature protocol.Signature
	// payload 是 DATA 的不透明内部字节；END 为 nil。
	payload []byte
	// objectBytes 是完整 Node CBOR 内部副本。
	objectBytes []byte
}

// BuiltNode 是构造成功且已对 signer 返回签名做本地复验的 Node。
type BuiltNode = DecodedNode

// VerifiedNode 是已绑定 expected stream ID、VerifiedProgram 公钥并通过签名验证的 Node。
type VerifiedNode struct {
	// Kind 是 DATA 或 END。
	Kind protocol.Kind
	// Document 是已认证的 Node 子文档。
	Document NodeDocument
	// Signature 是已验证的 Ed25519 签名。
	Signature protocol.Signature
	// payload 是 DATA 的不透明内部字节；END 为空 nil。
	payload []byte
	// objectBytes 是通过验证的完整 Node CBOR 内部副本。
	objectBytes []byte
}

// DocumentBytes 返回外层携带的 exact canonical 子文档独立副本。
func (n DecodedNode) DocumentBytes() []byte { return append([]byte(nil), n.documentBytes...) }

// Payload 返回 DATA payload 的独立副本；END 返回 nil。
func (n DecodedNode) Payload() []byte { return append([]byte(nil), n.payload...) }

// ObjectBytes 返回完整 Node CBOR 的独立副本。
func (n DecodedNode) ObjectBytes() []byte { return append([]byte(nil), n.objectBytes...) }

// BytesCopy 返回完整 Node bytes 的独立副本。
func (n DecodedNode) BytesCopy() []byte { return n.ObjectBytes() }

// Payload 返回已验证 DATA payload 的独立副本；END 返回 nil。
func (n VerifiedNode) Payload() []byte { return append([]byte(nil), n.payload...) }

// ObjectBytes 返回通过验证的完整 Node CBOR 独立副本。
func (n VerifiedNode) ObjectBytes() []byte { return append([]byte(nil), n.objectBytes...) }

// BytesCopy 返回完整已验证 Node bytes 的独立副本。
func (n VerifiedNode) BytesCopy() []byte { return n.ObjectBytes() }
