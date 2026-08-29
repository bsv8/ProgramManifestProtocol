package wire

import "github.com/bsv8/StreamSeed/protocol"

// Artifact 是顶层路由后的规范对象。
// Raw 仅表示 exact CBOR 已被严格 typed decoder 接受，不表示目标 hash 或签名已认证。
type Artifact struct {
	// Version 是线上版本。
	Version uint64
	// Kind 是 ProgramInfo、DATA Node 或 END Node。
	Kind protocol.Kind
	// raw 是完整 exact CBOR 的内部副本；通过 Raw 方法读取副本。
	raw []byte
	// value 是对应的未信任 typed decode 值：program.DecodedProgram 或 node.DecodedNode。
	value any
}

func newArtifact(version uint64, kind protocol.Kind, raw []byte, value any) Artifact {
	return Artifact{Version: version, Kind: kind, raw: append([]byte(nil), raw...), value: value}
}

// Raw 返回 Artifact exact bytes 的独立副本。
func (a Artifact) Raw() []byte { return append([]byte(nil), a.raw...) }

// Value 返回对应的未信任 typed decode 值。
// 值类型本身也遵循各自的复制规则，不代表 hash 或签名认证。
func (a Artifact) Value() any { return a.value }

// BytesCopy 返回 Artifact exact bytes 的独立副本。
func (a Artifact) BytesCopy() []byte { return a.Raw() }
