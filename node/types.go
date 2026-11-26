package node

import "github.com/bsv8/StreamSeed/protocol"

// NodeRef 指向同一节目中一个已提交节点的完整文件 MasterSeed Seed Hash。
type NodeRef struct {
	// NodeID 是被引用节点的序号。
	NodeID protocol.NodeID
	// SeedHash 是被引用完整节点文件的 32 字节 MasterSeed Seed Hash。
	SeedHash protocol.Digest
}

// NodeFields 是构造 Node 时由调用方提供的公共定位字段。
type NodeFields struct {
	// StreamID 是 Node 所属的节目 ID。
	StreamID protocol.StreamID
	// NodeID 是本 Node 在 stream 中的 uint64 位置。
	NodeID protocol.NodeID
	// PublisherPublicKey 必须与 signer.PublicKey() 相同。
	PublisherPublicKey protocol.PublicKey
	// Refs 是严格降序的紧邻前序引用；序号 0 必须为空。
	Refs []NodeRef
}

// NodeDocument 是 DATA/END 共用的六元认证子文档。
type NodeDocument struct {
	// StreamID 是 Node 所属的节目 ID。
	StreamID protocol.StreamID
	// NodeID 是从 0 开始递增的节点编号。
	NodeID protocol.NodeID
	// PublisherPublicKey 是签署此 Node 的 Ed25519 公钥。
	PublisherPublicKey protocol.PublicKey
	// PayloadSize 是 exact media-container CBOR 的完整字节数；END 必须为 0。
	PayloadSize uint64
	// PayloadHash 是 exact media-container CBOR 的 SHA-256；END 必须为 SHA-256(empty)。
	PayloadHash protocol.Digest
	// Refs 是最多 64 条严格降序的紧邻前序引用。
	Refs []NodeRef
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
	kind           protocol.Kind
	document       NodeDocument
	documentBytes  []byte
	signature      protocol.Signature
	seedHash       protocol.Digest
	mediaContainer []byte
	mediaBlocks    [][]byte
	objectBytes    []byte
}

// BuiltNode 是构造成功且已对 signer 返回签名做本地复验的 Node。
type BuiltNode = DecodedNode

// VerifiedNode 是已绑定期望 Seed Hash、序号、VerifiedProgram 公钥并通过签名验证的 Node。
type VerifiedNode struct {
	kind           protocol.Kind
	document       NodeDocument
	documentBytes  []byte
	signature      protocol.Signature
	seedHash       protocol.Digest
	mediaContainer []byte
	mediaBlocks    [][]byte
	objectBytes    []byte
}

// Kind 返回 DATA 或 END。
func (n DecodedNode) Kind() protocol.Kind { return n.kind }

// Document 返回认证子文档的深拷贝。
func (n DecodedNode) Document() NodeDocument { return cloneDocument(n.document) }

// DocumentBytes 返回外层携带的 exact canonical 子文档独立副本。
func (n DecodedNode) DocumentBytes() []byte { return append([]byte(nil), n.documentBytes...) }

// Signature 返回发布者 Node 签名值。
func (n DecodedNode) Signature() protocol.Signature { return n.signature }

// SeedHash 返回完整节点文件的 MasterSeed Seed Hash。
func (n DecodedNode) SeedHash() protocol.Digest { return n.seedHash }

// MediaContainer 返回 DATA 的 exact 媒体数组 CBOR；END 返回 nil。
func (n DecodedNode) MediaContainer() []byte { return append([]byte(nil), n.mediaContainer...) }

// MediaBlocks 返回 DATA 的媒体块深拷贝；END 返回 nil。
func (n DecodedNode) MediaBlocks() [][]byte { return cloneMediaBlocks(n.mediaBlocks) }

// Payload 保留为 MediaContainer 的兼容名称，返回 exact 媒体数组 CBOR。
func (n DecodedNode) Payload() []byte { return n.MediaContainer() }

// ObjectBytes 返回完整 Node CBOR 的独立副本。
func (n DecodedNode) ObjectBytes() []byte { return append([]byte(nil), n.objectBytes...) }

// BytesCopy 返回完整 Node bytes 的独立副本。
func (n DecodedNode) BytesCopy() []byte { return n.ObjectBytes() }

// Kind 返回 DATA 或 END。
func (n VerifiedNode) Kind() protocol.Kind { return n.kind }

// Document 返回已认证子文档的深拷贝。
func (n VerifiedNode) Document() NodeDocument { return cloneDocument(n.document) }

// DocumentBytes 返回已认证的 exact canonical 子文档副本。
func (n VerifiedNode) DocumentBytes() []byte { return append([]byte(nil), n.documentBytes...) }

// Signature 返回已验证的 Ed25519 签名值。
func (n VerifiedNode) Signature() protocol.Signature { return n.signature }

// SeedHash 返回已验证完整节点文件的 MasterSeed Seed Hash。
func (n VerifiedNode) SeedHash() protocol.Digest { return n.seedHash }

// MediaContainer 返回已验证 DATA 的 exact 媒体数组 CBOR；END 返回 nil。
func (n VerifiedNode) MediaContainer() []byte { return append([]byte(nil), n.mediaContainer...) }

// MediaBlocks 返回已验证 DATA 的媒体块深拷贝；END 返回 nil。
func (n VerifiedNode) MediaBlocks() [][]byte { return cloneMediaBlocks(n.mediaBlocks) }

// Payload 保留为 MediaContainer 的兼容名称。
func (n VerifiedNode) Payload() []byte { return n.MediaContainer() }

// ObjectBytes 返回通过验证的完整 Node CBOR 独立副本。
func (n VerifiedNode) ObjectBytes() []byte { return append([]byte(nil), n.objectBytes...) }

// BytesCopy 返回完整已验证 Node bytes 的独立副本。
func (n VerifiedNode) BytesCopy() []byte { return n.ObjectBytes() }

func cloneDocument(document NodeDocument) NodeDocument {
	document.Refs = cloneNodeRefs(document.Refs)
	return document
}

func cloneNodeRefs(refs []NodeRef) []NodeRef {
	if refs == nil {
		return nil
	}
	return append([]NodeRef(nil), refs...)
}
