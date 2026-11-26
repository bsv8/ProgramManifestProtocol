package node

import (
	"bytes"
	"testing"

	"github.com/bsv8/StreamSeed/internal/cborcodec"
	"github.com/bsv8/StreamSeed/protocol"
)

func TestMediaContainerPreservesBlockBoundaries(t *testing.T) {
	blocks := [][]byte{
		{0x00, 0x01, 0x02},
		[]byte("payload\x00🙂"),
		{0x82, 0x41, 0xff, 0x9f},
		{0x7f},
	}
	container, err := encodeMediaContainer(blocks)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeMediaContainer(container)
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded) != len(blocks) {
		t.Fatalf("got %d blocks, want %d", len(decoded), len(blocks))
	}
	for index := range blocks {
		if !bytes.Equal(decoded[index], blocks[index]) {
			t.Fatalf("block %d boundary changed: got %x want %x", index, decoded[index], blocks[index])
		}
	}

	decoded[0][0] ^= 0xff
	again, err := decodeMediaContainer(container)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again[0], blocks[0]) {
		t.Fatal("decoded media block aliases container storage")
	}
}

func TestMediaContainerBlockCountBoundaries(t *testing.T) {
	minimum := [][]byte{{0x01}}
	if _, err := encodeMediaContainer(minimum); err != nil {
		t.Fatalf("single non-empty block rejected: %v", err)
	}
	maximum := make([][]byte, protocol.MaxMediaBlocks)
	for index := range maximum {
		maximum[index] = []byte{byte(index)}
	}
	container, err := encodeMediaContainer(maximum)
	if err != nil {
		t.Fatalf("maximum block count rejected: %v", err)
	}
	decoded, err := decodeMediaContainer(container)
	if err != nil || len(decoded) != protocol.MaxMediaBlocks {
		t.Fatalf("maximum block count round trip: count=%d err=%v", len(decoded), err)
	}

	tooMany := make([][]byte, protocol.MaxMediaBlocks+1)
	for index := range tooMany {
		tooMany[index] = []byte{0x01}
	}
	if _, err := encodeMediaContainer(tooMany); !protocol.IsCode(err, protocol.ErrorInvalidMediaContainer) {
		t.Fatalf("too many blocks: expected invalid media container, got %v", err)
	}
	if _, err := encodeMediaContainer(nil); !protocol.IsCode(err, protocol.ErrorInvalidMediaContainer) {
		t.Fatalf("zero blocks: expected invalid media container, got %v", err)
	}
	if _, err := encodeMediaContainer([][]byte{nil}); !protocol.IsCode(err, protocol.ErrorInvalidMediaContainer) {
		t.Fatalf("empty block: expected invalid media container, got %v", err)
	}
}

func TestMediaContainerTotalSizeIncludesCBORHeaders(t *testing.T) {
	// A one-item array has a one-byte header and this large block has a five-byte
	// byte-string header. The protocol limit covers both headers and block bytes.
	largestBlockSize := protocol.MaxMediaContainerBytes - 1 - 5
	container, err := encodeMediaContainer([][]byte{make([]byte, largestBlockSize)})
	if err != nil {
		t.Fatalf("exact maximum container rejected: %v", err)
	}
	if len(container) != protocol.MaxMediaContainerBytes {
		t.Fatalf("container size %d, want %d", len(container), protocol.MaxMediaContainerBytes)
	}
	decoded, err := decodeMediaContainer(container)
	if err != nil || len(decoded) != 1 || len(decoded[0]) != largestBlockSize {
		t.Fatalf("maximum container round trip failed: blocks=%d err=%v", len(decoded), err)
	}
	if _, err := encodeMediaContainer([][]byte{make([]byte, largestBlockSize+1)}); !protocol.IsCode(err, protocol.ErrorFieldTooLarge) {
		t.Fatalf("container one byte over limit: expected field too large, got %v", err)
	}
}

func TestMediaContainerDecoderRejectsMalformedArrays(t *testing.T) {
	tooMany := cborcodec.NewEncoder(8)
	tooMany.Array(protocol.MaxMediaBlocks + 1)
	tooMany.Bytes([]byte{0x01})
	tests := []struct {
		name string
		data []byte
		code protocol.ErrorCode
	}{
		{name: "empty", data: nil, code: protocol.ErrorInvalidMediaContainer},
		{name: "zero blocks", data: []byte{0x80}, code: protocol.ErrorInvalidMediaContainer},
		{name: "too many blocks", data: tooMany.BytesCopy(), code: protocol.ErrorInvalidMediaContainer},
		{name: "empty block", data: []byte{0x81, 0x40}, code: protocol.ErrorInvalidMediaContainer},
		{name: "trailing item", data: []byte{0x81, 0x41, 0xaa, 0x00}, code: protocol.ErrorTrailingData},
		{name: "non-shortest block length", data: []byte{0x81, 0x58, 0x01, 0xaa}, code: protocol.ErrorNonCanonicalCBOR},
		{name: "text instead of bytes", data: []byte{0x81, 0x61, 0x61}, code: protocol.ErrorInvalidCBOR},
		{name: "indefinite array", data: []byte{0x9f, 0x41, 0xaa, 0xff}, code: protocol.ErrorNonCanonicalCBOR},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := decodeMediaContainer(test.data); !protocol.IsCode(err, test.code) {
				t.Fatalf("expected %s, got %v", test.code, err)
			}
		})
	}
}
