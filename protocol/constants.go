package protocol

// WireVersion 是线上格式版本。V1 的所有对象都固定使用版本 1。
const WireVersion uint64 = 1

// Kind 是 StreamSeed 对象的线上种类。
type Kind uint64

const (
	// KindProgramInfo 表示节目发行信息对象。
	KindProgramInfo Kind = 1
	// KindDataNode 表示携带非空媒体块数组的数据节点。
	KindDataNode Kind = 2
	// KindEndNode 表示发布者签署的正常结束节点。
	KindEndNode Kind = 3
)

const (
	// DigestSize 是 SHA-256 原始摘要和 release salt 的字节数。
	DigestSize = 32
	// PublicKeySize 是严格 Ed25519 公钥的字节数。
	PublicKeySize = 32
	// ChannelPublicKeySize 是压缩 secp256k1 公钥的字节数。
	ChannelPublicKeySize = 33
	// SignatureSize 是纯 Ed25519 签名的字节数。
	SignatureSize = 64
	// MaxCoverBytes 是内嵌封面字节的上限。
	MaxCoverBytes = 1024 * 1024
	// MaxProgramObjectSize 是 ProgramInfo 完整对象的解析上限。
	MaxProgramObjectSize = MaxCoverBytes + 128*1024
	// MaxNameBytes 是 NFC 规范化后节目名称的 UTF-8 字节上限。
	MaxNameBytes = 1024
	// MaxDescriptionBytes 是 NFC 规范化后节目简介的 UTF-8 字节上限。
	MaxDescriptionBytes = 65535
	// MaxMediaContainerBytes 是 DATA 确定性 CBOR 媒体块数组的字节上限。
	MaxMediaContainerBytes = 16 * 1024 * 1024
	// MaxPayloadBytes 保留为媒体容器上限的兼容名称。
	MaxPayloadBytes = MaxMediaContainerBytes
	// MaxMediaBlocks 是单个 DATA 节点允许的媒体块数量。
	MaxMediaBlocks = 4096
	// MaxReferences 是单个节点允许的前序引用数量。
	MaxReferences = 64
	// DefaultReferenceCount 是构造器默认写入的最近引用数量。
	DefaultReferenceCount = 16
	// MaxNodeDocumentSize 是含最多 64 条引用的节点认证子文档上限。
	MaxNodeDocumentSize = 4096
	// MaxNodeObjectSize 是 Node 完整 CBOR 对象的保守解析上限。
	MaxNodeObjectSize = MaxMediaContainerBytes + 4096
	// NodeDocumentArrayLength 是 Node 认证子文档的固定数组长度。
	NodeDocumentArrayLength = 6
	// NodeRefArrayLength 是单条前序引用的固定数组长度。
	NodeRefArrayLength = 2
	// ProgramInfoArrayLength 是 ProgramInfo 的固定数组长度。
	ProgramInfoArrayLength = 10
	// DataNodeArrayLength 是 DATA Node 外壳的固定数组长度。
	DataNodeArrayLength = 5
	// EndNodeArrayLength 是 END Node 外壳的固定数组长度。
	EndNodeArrayLength = 4
)

// NodeSignatureDomain 是 Node 签名输入中的固定域分离字符串。
const NodeSignatureDomain = "streamseed/node-signature"

// EmptyPayloadHash 返回 SHA-256(empty bytes)，用于 END Node。
//
// 每次按值返回，调用方无法修改 SDK 后续使用的全局数组。
func EmptyPayloadHash() [DigestSize]byte {
	return [DigestSize]byte{
		0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
		0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
		0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
		0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
	}
}
