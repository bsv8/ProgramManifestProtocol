package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"testing"

	"github.com/bsv8/StreamSeed/internal/cborcodec"
	"github.com/bsv8/StreamSeed/protocol"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

type controlVectorFile struct {
	Version          int             `json:"version"`
	SellerPrivateKey string          `json:"seller_private_key"`
	BuyerPrivateKey  string          `json:"buyer_private_key"`
	Messages         []controlVector `json:"messages"`
}

type controlVector struct {
	Kind           Kind   `json:"kind"`
	BodyCBOR       string `json:"body_cbor"`
	SignatureInput string `json:"signature_input"`
	Signature      string `json:"signature"`
	CBOR           string `json:"cbor"`
}

type controlTestSigner struct {
	privateKey *secp256k1.PrivateKey
	key        protocol.ChannelPublicKey
	calls      int
	digests    [][]byte
	sign       func(context.Context, []byte) ([]byte, error)
}

func newControlTestSigner(t *testing.T, privateKeyHex string) *controlTestSigner {
	t.Helper()
	privateKeyBytes, err := hex.DecodeString(privateKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	privateKey := secp256k1.PrivKeyFromBytes(privateKeyBytes)
	key, err := protocol.NewChannelPublicKey(privateKey.PubKey().SerializeCompressed())
	if err != nil {
		t.Fatal(err)
	}
	return &controlTestSigner{privateKey: privateKey, key: key}
}

func (s *controlTestSigner) PublicKey() protocol.ChannelPublicKey { return s.key }

func (s *controlTestSigner) SignDigest(ctx context.Context, digest []byte) ([]byte, error) {
	s.calls++
	s.digests = append(s.digests, append([]byte(nil), digest...))
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.sign != nil {
		return s.sign(ctx, digest)
	}
	if len(digest) != sha256.Size {
		return nil, fmt.Errorf("test signer received %d-byte digest", len(digest))
	}
	return ecdsa.Sign(s.privateKey, digest).Serialize(), nil
}

func loadControlVectors(t *testing.T) controlVectorFile {
	t.Helper()
	data, err := os.ReadFile("../testdata/v1/control-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors controlVectorFile
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if vectors.Version != 1 || len(vectors.Messages) != 3 {
		t.Fatalf("unexpected control vector file: version=%d messages=%d", vectors.Version, len(vectors.Messages))
	}
	return vectors
}

func controlVectorHex(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func vectorSigner(t *testing.T, vectors controlVectorFile, kind Kind) *controlTestSigner {
	t.Helper()
	if kind == KindNodeRequest {
		return newControlTestSigner(t, vectors.BuyerPrivateKey)
	}
	return newControlTestSigner(t, vectors.SellerPrivateKey)
}

func requireControlCode(t *testing.T, err error, code ErrorCode) {
	t.Helper()
	if CodeOf(err) != code {
		t.Fatalf("expected control code %q, got %v", code, err)
	}
}

func buildVectorBody(t *testing.T, ctx context.Context, kind Kind, message Message, signer Signer) (Message, error) {
	t.Helper()
	switch kind {
	case KindProgramQuote:
		return BuildProgramQuote(ctx, message.Quote(), signer)
	case KindNodeRequest:
		return BuildNodeRequest(ctx, message.Request(), signer)
	case KindControlError:
		return BuildControlError(ctx, message.ErrorBody(), signer)
	default:
		t.Fatalf("unexpected vector kind %d", kind)
		return Message{}, nil
	}
}

func splitControlEnvelope(t *testing.T, data []byte) (Kind, []byte, []byte) {
	t.Helper()
	decoder := cborcodec.NewDecoder(data, MaxMessageBytes)
	length, err := decoder.ReadArray()
	if err != nil || length != 4 {
		t.Fatalf("read control envelope array: length=%d err=%v", length, err)
	}
	version, err := decoder.ReadUint()
	if err != nil || version != 1 {
		t.Fatalf("read control version: version=%d err=%v", version, err)
	}
	kindValue, err := decoder.ReadUint()
	if err != nil {
		t.Fatal(err)
	}
	body, err := decoder.ReadBytesMax(MaxMessageBytes)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := decoder.ReadBytesMax(72)
	if err != nil {
		t.Fatal(err)
	}
	if err := decoder.RequireEOF(); err != nil {
		t.Fatal(err)
	}
	return Kind(kindValue), body, signature
}

func marshalControlTestDER(r, s *secp256k1.ModNScalar) []byte {
	integer := func(value *secp256k1.ModNScalar) []byte {
		rawBytes := value.Bytes()
		raw := rawBytes[:]
		for len(raw) > 1 && raw[0] == 0 {
			raw = raw[1:]
		}
		if raw[0]&0x80 != 0 {
			raw = append([]byte{0}, raw...)
		}
		return append([]byte{0x02, byte(len(raw))}, raw...)
	}
	body := append(integer(r), integer(s)...)
	return append([]byte{0x30, byte(len(body))}, body...)
}

func replaceControlBytes(t *testing.T, data []byte, old, replacement []byte) []byte {
	t.Helper()
	index := bytes.Index(data, old)
	if index < 0 {
		t.Fatalf("test replacement %x not found in %x", old, data)
	}
	output := append([]byte(nil), data...)
	copy(output[index:], replacement)
	return output
}

func TestControlSharedVectors(t *testing.T) {
	vectors := loadControlVectors(t)
	for _, vector := range vectors.Messages {
		t.Run(fmt.Sprintf("kind-%d", vector.Kind), func(t *testing.T) {
			expectedCBOR := controlVectorHex(t, vector.CBOR)
			expectedBody := controlVectorHex(t, vector.BodyCBOR)
			expectedInput := controlVectorHex(t, vector.SignatureInput)
			expectedSignature := controlVectorHex(t, vector.Signature)
			signer := vectorSigner(t, vectors, vector.Kind)

			decoded, err := Decode(expectedCBOR)
			if err != nil {
				t.Fatal(err)
			}
			if decoded.Kind() != vector.Kind || decoded.IsVerified() {
				t.Fatalf("unexpected decoded state: kind=%d verified=%v", decoded.Kind(), decoded.IsVerified())
			}
			if !bytes.Equal(decoded.BodyBytes(), expectedBody) || !bytes.Equal(decoded.Signature(), expectedSignature) {
				t.Fatal("decoded body or signature differs from fixed vector")
			}
			if !bytes.Equal(signatureInput(vector.Kind, expectedBody), expectedInput) {
				t.Fatal("signature input differs from fixed vector")
			}
			exportedInput, err := SignatureInput(vector.Kind, expectedBody)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(exportedInput, expectedInput) {
				t.Fatal("exported signature input differs from fixed vector")
			}

			digest := sha256.Sum256(expectedInput)
			directSignature := ecdsa.Sign(signer.privateKey, digest[:]).Serialize()
			if !bytes.Equal(directSignature, expectedSignature) {
				t.Fatal("btcec deterministic signature differs from fixed vector")
			}
			parsedSignature, err := ecdsa.ParseDERSignature(expectedSignature)
			if err != nil {
				t.Fatalf("fixed vector signature is not strict DER: %v", err)
			}
			s := parsedSignature.S()
			if s.IsZero() || s.IsOverHalfOrder() {
				t.Fatal("fixed vector signature is not non-zero low-S")
			}
			if !bytes.Equal(parsedSignature.Serialize(), expectedSignature) {
				t.Fatal("fixed vector signature is not canonical DER")
			}

			built, err := buildVectorBody(t, context.Background(), vector.Kind, decoded, signer)
			if err != nil {
				t.Fatal(err)
			}
			if !built.IsVerified() || !bytes.Equal(built.Bytes(), expectedCBOR) ||
				!bytes.Equal(built.BodyBytes(), expectedBody) || !bytes.Equal(built.Signature(), expectedSignature) {
				t.Fatal("rebuilt message is not byte-identical to fixed vector")
			}
			if signer.calls != 1 || !bytes.Equal(signer.digests[0], digest[:]) {
				t.Fatal("builder did not sign SHA-256(signature input) exactly once")
			}

			verified, err := Verify(expectedCBOR, vector.Kind, signer.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			if !verified.IsVerified() || !bytes.Equal(verified.Bytes(), expectedCBOR) {
				t.Fatal("fixed vector did not verify")
			}
			switch vector.Kind {
			case KindProgramQuote:
				if !reflect.DeepEqual(built.Quote(), decoded.Quote()) || !reflect.DeepEqual(verified.Quote(), decoded.Quote()) {
					t.Fatal("quote body changed across build/decode/verify")
				}
			case KindNodeRequest:
				if !reflect.DeepEqual(built.Request(), decoded.Request()) || !reflect.DeepEqual(verified.Request(), decoded.Request()) {
					t.Fatal("request body changed across build/decode/verify")
				}
			case KindControlError:
				if !reflect.DeepEqual(built.ErrorBody(), decoded.ErrorBody()) || !reflect.DeepEqual(verified.ErrorBody(), decoded.ErrorBody()) {
					t.Fatal("error body changed across build/decode/verify")
				}
			}
		})
	}
}

func TestControlIdentityAndKindBinding(t *testing.T) {
	vectors := loadControlVectors(t)
	for _, vector := range vectors.Messages {
		t.Run(fmt.Sprintf("kind-%d", vector.Kind), func(t *testing.T) {
			data := controlVectorHex(t, vector.CBOR)
			decoded, err := Decode(data)
			if err != nil {
				t.Fatal(err)
			}
			wrongSigner := vectorSigner(t, vectors, vector.Kind)
			if vector.Kind == KindNodeRequest {
				wrongSigner = newControlTestSigner(t, vectors.SellerPrivateKey)
			} else {
				wrongSigner = newControlTestSigner(t, vectors.BuyerPrivateKey)
			}
			if _, err := buildVectorBody(t, context.Background(), vector.Kind, decoded, wrongSigner); CodeOf(err) != ErrorIdentityMismatch {
				t.Fatalf("expected body/signer identity mismatch, got %v", err)
			}
			if wrongSigner.calls != 0 {
				t.Fatal("identity-mismatched signer was called")
			}
			if _, err := Verify(data, vector.Kind, wrongSigner.PublicKey()); CodeOf(err) != ErrorIdentityMismatch {
				t.Fatalf("expected remote identity mismatch, got %v", err)
			}

			wrongKind := KindProgramQuote
			if vector.Kind == KindProgramQuote {
				wrongKind = KindNodeRequest
			}
			if _, err := Verify(data, wrongKind, vectorSigner(t, vectors, vector.Kind).PublicKey()); CodeOf(err) != ErrorUnsupportedMessageKind {
				t.Fatalf("expected wrong-kind rejection, got %v", err)
			}
		})
	}

	vector := vectors.Messages[0]
	_, body, signature := splitControlEnvelope(t, controlVectorHex(t, vector.CBOR))
	if _, err := Decode(encodeEnvelope(99, body, signature)); CodeOf(err) != ErrorUnsupportedMessageKind {
		t.Fatalf("expected unknown-kind rejection, got %v", err)
	}
	encoder := cborcodec.NewEncoder(len(body) + len(signature) + 16)
	encoder.Array(4)
	encoder.Uint(2)
	encoder.Uint(uint64(vector.Kind))
	encoder.Bytes(body)
	encoder.Bytes(signature)
	if _, err := Decode(encoder.BytesCopy()); CodeOf(err) != ErrorUnsupportedVersion {
		t.Fatalf("expected unsupported-version rejection, got %v", err)
	}
}

func TestControlRejectsMalformedAndInvalidBodies(t *testing.T) {
	vectors := loadControlVectors(t)
	domains := map[Kind]string{
		KindProgramQuote: "streamseed/program-quote",
		KindNodeRequest:  "streamseed/node-request",
		KindControlError: "streamseed/control-error",
	}
	for _, vector := range vectors.Messages {
		t.Run(fmt.Sprintf("kind-%d", vector.Kind), func(t *testing.T) {
			data := controlVectorHex(t, vector.CBOR)
			_, body, signature := splitControlEnvelope(t, data)

			nonCanonicalVersion := append([]byte{0x84, 0x18, 0x01}, data[3:]...)
			if _, err := Decode(nonCanonicalVersion); CodeOf(err) != ErrorMalformedControl {
				t.Fatalf("expected non-canonical envelope rejection, got %v", err)
			}
			indefinite := append(append([]byte{0x9f}, data[1:]...), 0xff)
			if _, err := Decode(indefinite); CodeOf(err) != ErrorMalformedControl {
				t.Fatalf("expected indefinite-array rejection, got %v", err)
			}
			if _, err := Decode(append(append([]byte(nil), data...), 0)); CodeOf(err) != ErrorMalformedControl {
				t.Fatalf("expected trailing-data rejection, got %v", err)
			}

			for _, length := range []int{3, 5} {
				encoder := cborcodec.NewEncoder(len(data) + 8)
				encoder.Array(length)
				encoder.Uint(1)
				encoder.Uint(uint64(vector.Kind))
				encoder.Bytes(body)
				encoder.Bytes(signature)
				if length == 5 {
					encoder.Uint(0)
				}
				if _, err := Decode(encoder.BytesCopy()); CodeOf(err) != ErrorMalformedControl {
					t.Fatalf("expected envelope array length %d rejection, got %v", length, err)
				}
			}

			arrayLength := int(body[0] & 0x1f)
			nonCanonicalBody := append([]byte{0x98, byte(arrayLength)}, body[1:]...)
			if _, err := Decode(encodeEnvelope(vector.Kind, nonCanonicalBody, signature)); CodeOf(err) != ErrorMalformedControl {
				t.Fatalf("expected non-canonical body rejection, got %v", err)
			}
			wrongArrayBody := append([]byte(nil), body...)
			wrongArrayBody[0] = 0x80 | byte(arrayLength-1)
			if _, err := Decode(encodeEnvelope(vector.Kind, wrongArrayBody, signature)); CodeOf(err) != ErrorInvalidBody {
				t.Fatalf("expected body array rejection, got %v", err)
			}

			domain := []byte(domains[vector.Kind])
			wrongDomain := append([]byte(nil), domain...)
			wrongDomain[len(wrongDomain)-1] ^= 1
			wrongDomainBody := replaceControlBytes(t, body, domain, wrongDomain)
			if _, err := Decode(encodeEnvelope(vector.Kind, wrongDomainBody, signature)); CodeOf(err) != ErrorInvalidBody {
				t.Fatalf("expected wrong-domain rejection, got %v", err)
			}
		})
	}

	errorVector := vectors.Messages[2]
	decoded, err := Decode(controlVectorHex(t, errorVector.CBOR))
	if err != nil {
		t.Fatal(err)
	}
	errorBody := decoded.ErrorBody()
	errorBody.Code = ErrorSignerFailure // Local-only code; it must never be accepted on the wire.
	if _, err := Decode(encodeEnvelope(KindControlError, encodeError(errorBody), decoded.Signature())); CodeOf(err) != ErrorInvalidBody {
		t.Fatalf("expected unknown wire error-code rejection, got %v", err)
	}
}

func TestControlRejectsTamperingAndNonCanonicalSignatures(t *testing.T) {
	vectors := loadControlVectors(t)
	for _, vector := range vectors.Messages {
		t.Run(fmt.Sprintf("kind-%d", vector.Kind), func(t *testing.T) {
			data := controlVectorHex(t, vector.CBOR)
			_, body, signature := splitControlEnvelope(t, data)
			remoteKey := vectorSigner(t, vectors, vector.Kind).PublicKey()

			tamperedBody := append([]byte(nil), body...)
			if vector.Kind == KindControlError {
				codeOffset := bytes.Index(tamperedBody, []byte("CONTENT_UNAVAILABLE"))
				if codeOffset <= 0 {
					t.Fatal("control error code not found in vector body")
				}
				tamperedBody[codeOffset-2] ^= 1 // Last RequestID byte; codeOffset-1 is the text header.
			} else {
				tamperedBody[len(tamperedBody)-1] ^= 1
			}
			tamperedMessage := encodeEnvelope(vector.Kind, tamperedBody, signature)
			if _, err := Decode(tamperedMessage); err != nil {
				t.Fatalf("tampered body should remain structurally decodable: %v", err)
			}
			if _, err := Verify(tamperedMessage, vector.Kind, remoteKey); CodeOf(err) != ErrorInvalidSignature {
				t.Fatalf("expected tampered-body signature rejection, got %v", err)
			}

			tamperedSignature := append([]byte(nil), signature...)
			tamperedSignature[len(tamperedSignature)-1] ^= 1
			if _, err := Verify(encodeEnvelope(vector.Kind, body, tamperedSignature), vector.Kind, remoteKey); CodeOf(err) != ErrorInvalidSignature {
				t.Fatalf("expected tampered-signature rejection, got %v", err)
			}
		})
	}

	vector := vectors.Messages[0]
	_, body, signature := splitControlEnvelope(t, controlVectorHex(t, vector.CBOR))
	remoteKey := vectorSigner(t, vectors, vector.Kind).PublicKey()
	parsed, err := ecdsa.ParseDERSignature(signature)
	if err != nil {
		t.Fatal(err)
	}
	r := parsed.R()
	s := parsed.S()
	highS := new(secp256k1.ModNScalar).NegateVal(&s)
	highSignature := marshalControlTestDER(&r, highS)
	digest := sha256.Sum256(signatureInput(vector.Kind, body))
	publicKey, err := secp256k1.ParsePubKey(remoteKey[:])
	if err != nil {
		t.Fatal(err)
	}
	highParsed, err := ecdsa.ParseDERSignature(highSignature)
	if err != nil {
		t.Fatal(err)
	}
	if !highParsed.Verify(digest[:], publicKey) {
		t.Fatal("high-S test signature must be mathematically valid")
	}
	highScalar := highParsed.S()
	if !highScalar.IsOverHalfOrder() {
		t.Fatal("high-S test signature must use the high-S half-order")
	}
	if _, err := Verify(encodeEnvelope(vector.Kind, body, highSignature), vector.Kind, remoteKey); CodeOf(err) != ErrorInvalidSignature {
		t.Fatalf("expected high-S rejection, got %v", err)
	}

	nonCanonicalDER := []byte{0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01}
	if _, err := Verify(encodeEnvelope(vector.Kind, body, nonCanonicalDER), vector.Kind, remoteKey); CodeOf(err) != ErrorInvalidSignature {
		t.Fatalf("expected non-canonical DER rejection, got %v", err)
	}
}

func TestControlArchiveQuoteRequiresZeroEndFieldsWhenHasEndIsZero(t *testing.T) {
	vectors := loadControlVectors(t)
	decoded, err := Decode(controlVectorHex(t, vectors.Messages[0].CBOR))
	if err != nil {
		t.Fatal(err)
	}
	quote := decoded.Quote()
	if !quote.HasEnd || quote.EndNodeID == 0 || quote.EndNodeSeedHash.Equal(protocol.Digest{}) {
		t.Fatal("archive vector fixture is not suitable for END-field validation")
	}
	signer := vectorSigner(t, vectors, KindProgramQuote)
	for _, test := range []struct {
		name    string
		endID   protocol.NodeID
		endHash protocol.Digest
	}{
		{name: "both non-zero", endID: quote.EndNodeID, endHash: quote.EndNodeSeedHash},
		{name: "node ID non-zero", endID: quote.EndNodeID},
		{name: "seed hash non-zero", endHash: quote.EndNodeSeedHash},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := quote
			candidate.HasEnd = false
			candidate.EndNodeID = test.endID
			candidate.EndNodeSeedHash = test.endHash
			calls := signer.calls
			if _, err := BuildProgramQuote(context.Background(), candidate, signer); CodeOf(err) != ErrorInvalidBody {
				t.Fatalf("expected non-archive END-field rejection, got %v", err)
			}
			if signer.calls != calls {
				t.Fatal("invalid archive quote reached signer")
			}
		})
	}
}

func TestControlCancellationAndByteCopies(t *testing.T) {
	vectors := loadControlVectors(t)
	decoded, err := Decode(controlVectorHex(t, vectors.Messages[0].CBOR))
	if err != nil {
		t.Fatal(err)
	}
	signer := vectorSigner(t, vectors, KindProgramQuote)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := BuildProgramQuote(ctx, decoded.Quote(), signer); CodeOf(err) != ErrorCancelled {
		t.Fatalf("expected pre-cancelled build rejection, got %v", err)
	}
	if signer.calls != 0 {
		t.Fatal("pre-cancelled build reached signer")
	}

	cancellingSigner := vectorSigner(t, vectors, KindProgramQuote)
	ctx, cancel = context.WithCancel(context.Background())
	cancellingSigner.sign = func(ctx context.Context, digest []byte) ([]byte, error) {
		cancel()
		return nil, ctx.Err()
	}
	if _, err := BuildProgramQuote(ctx, decoded.Quote(), cancellingSigner); CodeOf(err) != ErrorCancelled {
		t.Fatalf("expected signer cancellation rejection, got %v", err)
	}

	input := controlVectorHex(t, vectors.Messages[0].CBOR)
	copied, err := Decode(input)
	if err != nil {
		t.Fatal(err)
	}
	input[0] ^= 0xff
	messageBytes := copied.Bytes()
	bodyBytes := copied.BodyBytes()
	signatureBytes := copied.Signature()
	messageBytes[0] ^= 0xff
	bodyBytes[0] ^= 0xff
	signatureBytes[0] ^= 0xff
	if !bytes.Equal(copied.Bytes(), controlVectorHex(t, vectors.Messages[0].CBOR)) ||
		!bytes.Equal(copied.BodyBytes(), controlVectorHex(t, vectors.Messages[0].BodyCBOR)) ||
		!bytes.Equal(copied.Signature(), controlVectorHex(t, vectors.Messages[0].Signature)) {
		t.Fatal("Decode or Message accessors retained caller-owned bytes")
	}

	var returnedSignature []byte
	copyingSigner := vectorSigner(t, vectors, KindProgramQuote)
	copyingSigner.sign = func(_ context.Context, digest []byte) ([]byte, error) {
		originalDigest := append([]byte(nil), digest...)
		returnedSignature = ecdsa.Sign(copyingSigner.privateKey, originalDigest).Serialize()
		for index := range digest {
			digest[index] ^= 0xff
		}
		return returnedSignature, nil
	}
	built, err := BuildProgramQuote(context.Background(), decoded.Quote(), copyingSigner)
	if err != nil {
		t.Fatal(err)
	}
	returnedSignature[0] ^= 0xff
	if !bytes.Equal(built.Signature(), controlVectorHex(t, vectors.Messages[0].Signature)) {
		t.Fatal("builder retained signer-owned digest or signature bytes")
	}
}
