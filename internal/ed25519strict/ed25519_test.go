package ed25519strict

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"testing"
)

func TestStrictProfileRejectsSmallOrderAndNonCanonicalValues(t *testing.T) {
	publicKey, _ := hex.DecodeString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	if !IsValidPublicKey(publicKey) {
		t.Fatal("RFC public key was rejected")
	}
	identity := make([]byte, 32)
	identity[0] = 1 // Edwards identity, order one.
	if IsValidPublicKey(identity) {
		t.Fatal("small-order identity public key was accepted")
	}
	nonCanonicalY := make([]byte, 32)
	nonCanonicalY[0] = 0xed
	for index := 1; index < 31; index++ {
		nonCanonicalY[index] = 0xff
	}
	nonCanonicalY[31] = 0x7f // field prime p in little-endian encoding.
	if IsValidPublicKey(nonCanonicalY) {
		t.Fatal("non-canonical y encoding was accepted")
	}

	seed, _ := hex.DecodeString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	privateKey := ed25519.NewKeyFromSeed(seed)
	signature := ed25519.Sign(privateKey, nil)
	badR := append([]byte(nil), signature...)
	copy(badR[:32], identity)
	if IsValidSignatureEncoding(badR) {
		t.Fatal("small-order R was accepted")
	}
	order, _ := hex.DecodeString("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
	badS := append([]byte(nil), signature...)
	copy(badS[32:], order)
	if IsValidSignatureEncoding(badS) {
		t.Fatal("S == L was accepted")
	}
	if bytes.Equal(publicKey, identity) {
		t.Fatal("test vectors unexpectedly equal")
	}
}
