// Package ed25519strict implements the wire profile's inexpensive Ed25519
// encoding checks before delegating the actual signature equation to the Go
// standard library.
package ed25519strict

import (
	"crypto/ed25519"
	"math/big"
)

var (
	fieldP = func() *big.Int {
		p := new(big.Int).Lsh(big.NewInt(1), 255)
		return p.Sub(p, big.NewInt(19))
	}()
	groupL, _ = new(big.Int).SetString("1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED", 16)
	curveD    = func() *big.Int {
		n := new(big.Int).Mul(big.NewInt(-121665), new(big.Int).ModInverse(big.NewInt(121666), fieldP))
		return n.Mod(n, fieldP)
	}()
	curveI = new(big.Int)
)

// Derive the square-root-of-minus-one constant once at startup instead of
// maintaining a second hand-written decimal/hex source of truth.
func init() {
	// 2^((p-1)/4) mod p is sqrt(-1) in this field.
	exponent := new(big.Int).Sub(fieldP, big.NewInt(1))
	exponent.Rsh(exponent, 2)
	curveI.Exp(big.NewInt(2), exponent, fieldP)
}

type point struct {
	x *big.Int
	y *big.Int
}

var identity = point{big.NewInt(0), big.NewInt(1)}

// IsValidPublicKey checks the fixed length, canonical point encoding and
// rejects every small-order public key required by the V1 profile.
func IsValidPublicKey(value []byte) bool {
	if len(value) != ed25519.PublicKeySize {
		return false
	}
	p, ok := decodePoint(value)
	return ok && !isSmallOrder(p)
}

// IsValidSignatureEncoding checks R's point encoding and S < group order.
func IsValidSignatureEncoding(value []byte) bool {
	if len(value) != ed25519.SignatureSize {
		return false
	}
	r, ok := decodePoint(value[:32])
	if !ok || isSmallOrder(r) {
		return false
	}
	s := littleToInt(value[32:])
	return s.Cmp(groupL) < 0
}

// Verify first enforces the strict wire profile, then verifies pure Ed25519.
func Verify(publicKey, message, signature []byte) bool {
	if !IsValidPublicKey(publicKey) || !IsValidSignatureEncoding(signature) {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(publicKey), message, signature)
}

func decodePoint(encoded []byte) (point, bool) {
	if len(encoded) != 32 {
		return point{}, false
	}
	copyOfY := append([]byte(nil), encoded...)
	sign := (copyOfY[31] >> 7) & 1
	copyOfY[31] &= 0x7f
	y := littleToInt(copyOfY)
	if y.Cmp(fieldP) >= 0 {
		return point{}, false
	}

	y2 := new(big.Int).Mul(y, y)
	y2.Mod(y2, fieldP)
	numerator := new(big.Int).Sub(y2, big.NewInt(1))
	numerator.Mod(numerator, fieldP)
	denominator := new(big.Int).Mul(curveD, y2)
	denominator.Add(denominator, big.NewInt(1))
	denominator.Mod(denominator, fieldP)
	denominatorInv := new(big.Int).ModInverse(denominator, fieldP)
	if denominatorInv == nil {
		return point{}, false
	}
	x2 := new(big.Int).Mul(numerator, denominatorInv)
	x2.Mod(x2, fieldP)

	// p = 5 mod 8, so this is the RFC 8032 square-root procedure.
	exponent := new(big.Int).Add(fieldP, big.NewInt(3))
	exponent.Rsh(exponent, 3)
	x := new(big.Int).Exp(x2, exponent, fieldP)
	check := new(big.Int).Mul(x, x)
	check.Mod(check, fieldP)
	if check.Cmp(x2) != 0 {
		x.Mul(x, curveI)
		x.Mod(x, fieldP)
		check.Mul(x, x)
		check.Mod(check, fieldP)
		if check.Cmp(x2) != 0 {
			return point{}, false
		}
	}
	if x.Sign() == 0 && sign == 1 {
		return point{}, false
	}
	if byte(x.Bit(0)) != sign {
		x.Sub(fieldP, x)
	}
	return point{x: x, y: y}, true
}

func isSmallOrder(p point) bool {
	current := p
	for i := 0; i < 3; i++ {
		current = addPoints(current, current)
	}
	return current.x.Sign() == 0 && current.y.Cmp(identity.y) == 0
}

// addPoints is affine Edwards addition. It is used only for public encoding
// validation, where simplicity is preferable to making protocol code depend
// on an internal crypto implementation.
func addPoints(first, second point) point {
	x1x2 := new(big.Int).Mul(first.x, second.x)
	x1x2.Mod(x1x2, fieldP)
	y1y2 := new(big.Int).Mul(first.y, second.y)
	y1y2.Mod(y1y2, fieldP)
	x1x2y1y2 := new(big.Int).Mul(x1x2, y1y2)
	x1x2y1y2.Mod(x1x2y1y2, fieldP)

	denominatorX := new(big.Int).Mul(curveD, x1x2y1y2)
	denominatorX.Add(denominatorX, big.NewInt(1))
	denominatorX.Mod(denominatorX, fieldP)
	denominatorY := new(big.Int).Mul(curveD, x1x2y1y2)
	denominatorY.Neg(denominatorY)
	denominatorY.Add(denominatorY, big.NewInt(1))
	denominatorY.Mod(denominatorY, fieldP)

	numeratorX := new(big.Int).Mul(first.x, second.y)
	term := new(big.Int).Mul(first.y, second.x)
	numeratorX.Add(numeratorX, term)
	numeratorX.Mod(numeratorX, fieldP)
	numeratorY := new(big.Int).Add(y1y2, x1x2)
	numeratorY.Mod(numeratorY, fieldP)

	invX := new(big.Int).ModInverse(denominatorX, fieldP)
	invY := new(big.Int).ModInverse(denominatorY, fieldP)
	if invX == nil || invY == nil {
		// Edwards addition is complete for these parameters. This branch is a
		// defensive fallback for malformed arithmetic rather than a valid point.
		return point{}
	}
	x := new(big.Int).Mul(numeratorX, invX)
	x.Mod(x, fieldP)
	y := new(big.Int).Mul(numeratorY, invY)
	y.Mod(y, fieldP)
	return point{x: x, y: y}
}

func littleToInt(value []byte) *big.Int {
	reversed := make([]byte, len(value))
	for i := range value {
		reversed[len(value)-1-i] = value[i]
	}
	return new(big.Int).SetBytes(reversed)
}
