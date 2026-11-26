package node

import (
	"bytes"
	"fmt"

	"github.com/bsv8/StreamSeed/internal/cborcodec"
	"github.com/bsv8/StreamSeed/protocol"
)

// encodeMediaContainer encodes the exact deterministic-CBOR byte string that
// DATA nodes authenticate. The complete container, including array and byte
// string headers, is limited to MaxMediaContainerBytes.
func encodeMediaContainer(blocks [][]byte) ([]byte, error) {
	if len(blocks) == 0 || len(blocks) > protocol.MaxMediaBlocks {
		return nil, protocol.NewError(protocol.ErrorInvalidMediaContainer, fmt.Errorf("media block count %d outside 1..%d", len(blocks), protocol.MaxMediaBlocks))
	}
	total := cborHeadSize(4, uint64(len(blocks)))
	for index, block := range blocks {
		if len(block) == 0 {
			return nil, protocol.NewError(protocol.ErrorInvalidMediaContainer, fmt.Errorf("media block %d is empty", index))
		}
		if len(block) > protocol.MaxMediaContainerBytes {
			return nil, protocol.NewError(protocol.ErrorFieldTooLarge, fmt.Errorf("media block %d exceeds %d", index, protocol.MaxMediaContainerBytes))
		}
		total += cborHeadSize(2, uint64(len(block))) + len(block)
		if total > protocol.MaxMediaContainerBytes {
			return nil, protocol.NewError(protocol.ErrorFieldTooLarge, fmt.Errorf("media container exceeds %d bytes", protocol.MaxMediaContainerBytes))
		}
	}
	encoder := cborcodec.NewEncoder(total)
	encoder.Array(len(blocks))
	for _, block := range blocks {
		encoder.Bytes(block)
	}
	return encoder.BytesCopy(), nil
}

// decodeMediaContainer strictly decodes the exact media array bytes carried by
// a DATA node. Item count is checked before allocating the outer slice.
func decodeMediaContainer(data []byte) ([][]byte, error) {
	if len(data) == 0 {
		return nil, protocol.NewError(protocol.ErrorInvalidMediaContainer, fmt.Errorf("media container is empty"))
	}
	if len(data) > protocol.MaxMediaContainerBytes {
		return nil, protocol.NewError(protocol.ErrorFieldTooLarge, fmt.Errorf("media container size %d exceeds %d", len(data), protocol.MaxMediaContainerBytes))
	}
	decoder := cborcodec.NewDecoder(data, protocol.MaxMediaContainerBytes)
	count, err := decoder.ReadArray()
	if err != nil {
		return nil, err
	}
	if count == 0 || count > protocol.MaxMediaBlocks {
		return nil, protocol.NewError(protocol.ErrorInvalidMediaContainer, fmt.Errorf("media block count %d outside 1..%d", count, protocol.MaxMediaBlocks))
	}
	blocks := make([][]byte, 0, count)
	for index := 0; index < count; index++ {
		block, err := decoder.ReadBytesMax(protocol.MaxMediaContainerBytes)
		if err != nil {
			return nil, err
		}
		if len(block) == 0 {
			return nil, protocol.NewError(protocol.ErrorInvalidMediaContainer, fmt.Errorf("media block %d is empty", index))
		}
		blocks = append(blocks, block)
	}
	if err := decoder.RequireEOF(); err != nil {
		return nil, err
	}
	canonical, err := encodeMediaContainer(blocks)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canonical, data) {
		return nil, protocol.NewError(protocol.ErrorNonCanonicalCBOR, fmt.Errorf("media container does not re-encode byte-for-byte"))
	}
	return blocks, nil
}

func cloneMediaBlocks(blocks [][]byte) [][]byte {
	if blocks == nil {
		return nil
	}
	cloned := make([][]byte, len(blocks))
	for index, block := range blocks {
		cloned[index] = append([]byte(nil), block...)
	}
	return cloned
}

func cborHeadSize(major byte, value uint64) int {
	switch {
	case value < 24:
		return 1
	case value <= 0xff:
		return 2
	case value <= 0xffff:
		return 3
	case value <= 0xffffffff:
		return 5
	default:
		return 9
	}
}
