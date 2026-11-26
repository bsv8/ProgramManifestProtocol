package protocol

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math"
	"strings"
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
	digestBytes := digest.Bytes()
	digestBytes[0] = 0
	if digest.Bytes()[0] != 0xab {
		t.Fatal("Digest.Bytes returned aliased storage")
	}
	parsed, err := ParseDigestHex(digest.Hex())
	if err != nil || !digest.Equal(parsed) {
		t.Fatalf("hex round trip failed: %v", err)
	}
	upper, err := ParseDigestHex(strings.ToUpper(digest.Hex()))
	if err != nil || !digest.Equal(upper) || upper.Hex() != digest.Hex() {
		t.Fatalf("uppercase hex was not canonicalized: %v", err)
	}
	if _, err := ParseDigestHex(digest.Hex()[:63]); !IsCode(err, ErrorInvalidHashEncoding) {
		t.Fatalf("expected invalid hash encoding, got %v", err)
	}
	if _, err := ParseDigestHex(strings.Repeat("z", DigestSize*2)); !IsCode(err, ErrorInvalidHashEncoding) {
		t.Fatalf("expected invalid hex character rejection, got %v", err)
	}

	streamInput := append([]byte(nil), input...)
	streamInput[0] = 0xab
	streamID, err := NewStreamID(streamInput)
	if err != nil {
		t.Fatal(err)
	}
	streamInput[0] = 0
	parsedStreamID, err := ParseStreamID(streamID.Bytes())
	if err != nil || !streamID.Equal(parsedStreamID) {
		t.Fatalf("raw stream ID round trip failed: %v", err)
	}
	parsedStreamID, err = ParseStreamID([]byte(strings.ToUpper(streamID.Hex())))
	if err != nil || !streamID.Equal(parsedStreamID) {
		t.Fatalf("hex stream ID round trip failed: %v", err)
	}
	streamBytes := streamID.Bytes()
	streamBytes[0] ^= 0xff
	if !streamID.Equal(parsedStreamID) {
		t.Fatal("StreamID.Bytes returned aliased storage")
	}
}

func TestChannelPublicKeyCopyAndValidation(t *testing.T) {
	raw, err := hex.DecodeString("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
	if err != nil {
		t.Fatal(err)
	}
	key, err := NewChannelPublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	raw[0] = 0x04
	if key.Hex() != "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" {
		t.Fatal("channel key retained caller mutation")
	}
	keyBytes := key.Bytes()
	keyBytes[0] = 0x04
	if key.Bytes()[0] != 0x02 {
		t.Fatal("ChannelPublicKey.Bytes returned aliased storage")
	}
	roundTrip, err := NewChannelPublicKey(key.Bytes())
	if err != nil || !key.Equal(roundTrip) {
		t.Fatalf("channel key round trip failed: %v", err)
	}

	fieldPrime, err := hex.DecodeString("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f")
	if err != nil {
		t.Fatal(err)
	}
	nonResidue := append([]byte{0x02}, bytes.Repeat([]byte{0xff}, 32)...)
	tests := []struct {
		name string
		raw  []byte
		code ErrorCode
	}{
		{name: "short", raw: make([]byte, ChannelPublicKeySize-1), code: ErrorInvalidLength},
		{name: "long", raw: make([]byte, ChannelPublicKeySize+1), code: ErrorInvalidLength},
		{name: "uncompressed prefix", raw: append([]byte{0x04}, make([]byte, 32)...), code: ErrorInvalidPublicKey},
		{name: "zero prefix", raw: make([]byte, ChannelPublicKeySize), code: ErrorInvalidPublicKey},
		{name: "x outside field", raw: append([]byte{0x02}, fieldPrime...), code: ErrorInvalidPublicKey},
		{name: "x not on curve", raw: nonResidue, code: ErrorInvalidPublicKey},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := NewChannelPublicKey(test.raw); !IsCode(err, test.code) {
				t.Fatalf("expected %s, got %v", test.code, err)
			}
		})
	}
}

func TestPublicKeySignatureAndSaltCopyInputs(t *testing.T) {
	publicInput := bytes.Repeat([]byte{0x11}, PublicKeySize)
	publicKey, err := NewPublicKey(publicInput)
	if err != nil {
		t.Fatal(err)
	}
	publicInput[0] = 0
	if publicKey.Bytes()[0] != 0x11 {
		t.Fatal("public key retained caller mutation")
	}

	signatureInput := bytes.Repeat([]byte{0x22}, SignatureSize)
	signature, err := NewSignature(signatureInput)
	if err != nil {
		t.Fatal(err)
	}
	signatureInput[0] = 0
	if signature.Bytes()[0] != 0x22 {
		t.Fatal("signature retained caller mutation")
	}

	saltInput := bytes.Repeat([]byte{0x33}, DigestSize)
	salt, err := NewReleaseSalt(saltInput)
	if err != nil {
		t.Fatal(err)
	}
	saltInput[0] = 0
	if salt.Bytes()[0] != 0x33 || salt.IsZero() {
		t.Fatal("release salt retained caller mutation or became zero")
	}
	if _, err := NewReleaseSalt(make([]byte, DigestSize)); !IsCode(err, ErrorInvalidLength) {
		t.Fatalf("expected all-zero salt rejection, got %v", err)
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
	for _, invalid := range []string{
		`18446744073709551615`,
		`""`,
		`"01"`,
		`"-1"`,
		`"18446744073709551616"`,
		`"0x10"`,
		`null`,
	} {
		if err := json.Unmarshal([]byte(invalid), &parsed); !IsCode(err, ErrorInvalidLength) {
			t.Errorf("invalid node ID JSON %s: expected invalid length, got %v", invalid, err)
		}
	}
}

func TestEmptyPayloadHashCannotBeMutatedThroughCallerValue(t *testing.T) {
	hash := EmptyPayloadHash()
	hash[0] ^= 0xff
	if EmptyPayloadHash()[0] != 0xe3 {
		t.Fatal("empty payload hash retained caller mutation")
	}
}
