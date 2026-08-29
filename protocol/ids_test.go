package protocol

import (
	"bytes"
	"encoding/json"
	"math"
	"testing"
)

func TestIDsCopyAndHex(t *testing.T) {
	input := bytes.Repeat([]byte{0xab}, DigestSize)
	digest, err := NewDigest(input)
	if err != nil {
		t.Fatal(err)
	}
	input[0] = 0
	if digest.Bytes()[0] != 0xab {
		t.Fatal("digest retained caller mutation")
	}
	parsed, err := ParseDigestHex(digest.Hex())
	if err != nil || !digest.Equal(parsed) {
		t.Fatalf("hex round trip failed: %v", err)
	}
	if _, err := ParseDigestHex(digest.Hex()[:63]); !IsCode(err, ErrorInvalidHashEncoding) {
		t.Fatalf("expected invalid hash encoding, got %v", err)
	}
}

func TestNextNodeIDOverflow(t *testing.T) {
	if next, err := NextNodeID(NodeID(math.MaxUint64 - 1)); err != nil || uint64(next) != math.MaxUint64 {
		t.Fatalf("next max ID: %d, %v", next, err)
	}
	if _, err := NextNodeID(NodeID(math.MaxUint64)); !IsCode(err, ErrorNodeIDOverflow) {
		t.Fatalf("expected overflow, got %v", err)
	}
}

func TestNodeIDJSONIsDecimalString(t *testing.T) {
	encoded, err := json.Marshal(NodeID(math.MaxUint64))
	if err != nil || string(encoded) != `"18446744073709551615"` {
		t.Fatalf("unexpected node ID JSON: %s, %v", encoded, err)
	}
	var parsed NodeID
	if err := json.Unmarshal(encoded, &parsed); err != nil || parsed != NodeID(math.MaxUint64) {
		t.Fatalf("node ID JSON round trip failed: %v", err)
	}
	if err := json.Unmarshal([]byte(`18446744073709551615`), &parsed); !IsCode(err, ErrorInvalidLength) {
		t.Fatalf("numeric node ID should be rejected, got %v", err)
	}
}

func TestEmptyPayloadHashCannotBeMutatedThroughCallerValue(t *testing.T) {
	hash := EmptyPayloadHash()
	hash[0] ^= 0xff
	if EmptyPayloadHash()[0] != 0xe3 {
		t.Fatal("empty payload hash retained caller mutation")
	}
}
