// Package secp256k1strict validates compressed secp256k1 public keys without
// accepting alternate curve points or non-canonical field encodings.
package secp256k1strict

import "math/big"

var fieldPrime, _ = new(big.Int).SetString("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f", 16)

// IsValidCompressedPublicKey reports whether raw is a canonical compressed
// secp256k1 point with prefix 0x02 or 0x03.
func IsValidCompressedPublicKey(raw []byte) bool {
	if len(raw) != 33 || (raw[0] != 0x02 && raw[0] != 0x03) {
		return false
	}
	x := new(big.Int).SetBytes(raw[1:])
	if x.Cmp(fieldPrime) >= 0 {
		return false
	}
	// The field prime is 3 mod 4, so a quadratic residue has
	// y = (rhs)^((p+1)/4) as one square root.
	ySquared := new(big.Int).Mul(x, x)
	ySquared.Mul(ySquared, x)
	ySquared.Add(ySquared, big.NewInt(7))
	ySquared.Mod(ySquared, fieldPrime)
	y := new(big.Int).Exp(ySquared, new(big.Int).Rsh(new(big.Int).Add(new(big.Int).Set(fieldPrime), big.NewInt(1)), 2), fieldPrime)
	check := new(big.Int).Mul(y, y)
	check.Mod(check, fieldPrime)
	if check.Cmp(ySquared) != 0 {
		return false
	}
	parity := byte(y.Bit(0))
	if parity != raw[0]&1 {
		y.Sub(fieldPrime, y)
	}
	return uint(y.Bit(0)) == uint(raw[0]&1)
}
