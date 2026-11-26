package wire

import (
	"fmt"

	"github.com/bsv8/StreamSeed/internal/cborcodec"
	"github.com/bsv8/StreamSeed/node"
	"github.com/bsv8/StreamSeed/program"
	"github.com/bsv8/StreamSeed/protocol"
)

// Parse 读取 version/kind 并路由到唯一的 typed decoder。
func Parse(data []byte) (Artifact, error) {
	if len(data) > protocol.MaxNodeObjectSize {
		return Artifact{}, protocol.NewError(protocol.ErrorFieldTooLarge, fmt.Errorf("wire object size %d exceeds %d", len(data), protocol.MaxNodeObjectSize))
	}
	version, kind, err := readVersionKind(data)
	if err != nil {
		return Artifact{}, err
	}
	if version != protocol.WireVersion {
		return Artifact{}, protocol.NewError(protocol.ErrorUnsupportedVersion, fmt.Errorf("wire version %d", version))
	}
	var value any
	switch kind {
	case protocol.KindProgramInfo:
		decoded, err := program.DecodeProgramObject(data)
		if err != nil {
			return Artifact{}, err
		}
		value = decoded
	case protocol.KindDataNode, protocol.KindEndNode:
		decoded, err := node.DecodeNode(data)
		if err != nil {
			return Artifact{}, err
		}
		if decoded.Kind() != kind {
			return Artifact{}, protocol.NewError(protocol.ErrorUnsupportedKind, fmt.Errorf("typed decoder kind %d differs from route kind %d", decoded.Kind(), kind))
		}
		value = decoded
	default:
		return Artifact{}, protocol.NewError(protocol.ErrorUnsupportedKind, fmt.Errorf("wire kind %d", kind))
	}
	return newArtifact(version, kind, data, value), nil
}

// ParseAs 与 Parse 相同，但额外要求对象 Kind 等于 expectedKind。
func ParseAs(data []byte, expectedKind protocol.Kind) (Artifact, error) {
	artifact, err := Parse(data)
	if err != nil {
		return Artifact{}, err
	}
	if artifact.Kind != expectedKind {
		return Artifact{}, protocol.NewError(protocol.ErrorUnsupportedKind, fmt.Errorf("expected kind %d, got %d", expectedKind, artifact.Kind))
	}
	return artifact, nil
}

// ReadVersionKind 只读取顶层固定前缀，供需要先路由的调用方使用。
func ReadVersionKind(data []byte) (uint64, protocol.Kind, error) {
	version, kind, err := readVersionKind(data)
	return version, kind, err
}

func readVersionKind(data []byte) (uint64, protocol.Kind, error) {
	decoder := cborcodec.NewDecoder(data, protocol.MaxNodeObjectSize)
	length, err := decoder.ReadArray()
	if err != nil {
		return 0, 0, err
	}
	if length < 2 {
		return 0, 0, protocol.NewError(protocol.ErrorInvalidLength, fmt.Errorf("top-level array length %d", length))
	}
	version, err := decoder.ReadUint()
	if err != nil {
		return 0, 0, err
	}
	kind, err := decoder.ReadUint()
	if err != nil {
		return 0, 0, err
	}
	return version, protocol.Kind(kind), nil
}
