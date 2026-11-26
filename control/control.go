// Package control defines the StreamSeed V1 point-to-point program quote,
// node request and error messages carried on /streamseed/control/1.0.0.
package control

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/bsv8/StreamSeed/internal/cborcodec"
	"github.com/bsv8/StreamSeed/protocol"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

const (
	// ProtocolID is the libp2p protocol used for StreamSeed control messages.
	ProtocolID = "/streamseed/control/1.0.0"
	// MaxMessageBytes is the maximum exact CBOR message size.
	MaxMessageBytes = 64 * 1024
	// SignatureDomain separates control signatures from node and BitFS signatures.
	SignatureDomain = "streamseed/control-signature"

	quoteDomain   = "streamseed/program-quote"
	requestDomain = "streamseed/node-request"
	errorDomain   = "streamseed/control-error"
)

// Kind is a control message kind.
type Kind uint64

const (
	KindProgramQuote Kind = 1
	KindNodeRequest  Kind = 2
	KindControlError Kind = 3
)

// ErrorCode is a stable control-protocol or request error classification.
type ErrorCode string

const (
	ErrorUnsupportedVersion     ErrorCode = "UNSUPPORTED_VERSION"
	ErrorMalformedControl       ErrorCode = "MALFORMED_CONTROL"
	ErrorUnsupportedMessageKind ErrorCode = "UNSUPPORTED_MESSAGE_KIND"
	ErrorInvalidSignature       ErrorCode = "INVALID_SIGNATURE"
	ErrorIdentityMismatch       ErrorCode = "IDENTITY_MISMATCH"
	ErrorInvalidBody            ErrorCode = "INVALID_BODY"
	ErrorQuoteExpired           ErrorCode = "QUOTE_EXPIRED"
	ErrorRequestBindingMismatch ErrorCode = "REQUEST_BINDING_MISMATCH"
	ErrorProgramNotFound        ErrorCode = "PROGRAM_NOT_FOUND"
	ErrorProgramUnverified      ErrorCode = "PROGRAM_UNVERIFIED"
	ErrorNodeNotInProgram       ErrorCode = "NODE_NOT_IN_PROGRAM"
	ErrorContentUnavailable     ErrorCode = "CONTENT_UNAVAILABLE"
	ErrorPriceMismatch          ErrorCode = "PRICE_MISMATCH"
	ErrorArchiveIncomplete      ErrorCode = "ARCHIVE_INCOMPLETE"
	ErrorSequenceConflict       ErrorCode = "SEQUENCE_CONFLICT"
	ErrorRateLimited            ErrorCode = "RATE_LIMITED"
	ErrorInternal               ErrorCode = "INTERNAL"
)

// Error is a coded control failure.
type Error struct {
	Code ErrorCode
	Err  error
}

func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Err == nil {
		return string(e.Code)
	}
	return fmt.Sprintf("%s: %v", e.Code, e.Err)
}

func (e *Error) Unwrap() error { return e.Err }

func failure(code ErrorCode, err error) error { return &Error{Code: code, Err: err} }

// CodeOf returns the stable code of a control error.
func CodeOf(err error) ErrorCode {
	var coded *Error
	if errors.As(err, &coded) {
		return coded.Code
	}
	return ""
}

// Signer is the existing 32-byte digest signer port. Implementations return
// strict DER low-S secp256k1 signatures, matching BitFS and Channel signers.
type Signer interface {
	PublicKey() protocol.ChannelPublicKey
	SignDigest(ctx context.Context, digest []byte) ([]byte, error)
}

// ProgramQuoteBody is the exact signed body of a program-level stream quote.
type ProgramQuoteBody struct {
	ProgramSeedHash        protocol.Digest
	BuyerPublicKey         protocol.ChannelPublicKey
	SellerPublicKey        protocol.ChannelPublicKey
	DemandID               [32]byte
	DemandDigest           protocol.Digest
	ExpiresAtMS            uint64
	FullBlockPriceSatoshis uint64
	HasEnd                 bool
	EndNodeID              protocol.NodeID
	EndNodeSeedHash        protocol.Digest
}

// NodeRequestBody asks one seller for one node file under a program quote.
type NodeRequestBody struct {
	ProgramSeedHash protocol.Digest
	BuyerPublicKey  protocol.ChannelPublicKey
	SellerPublicKey protocol.ChannelPublicKey
	DemandID        [32]byte
	RequestID       [32]byte
	ExpiresAtMS     uint64
	QuoteDigest     protocol.Digest
	NodeID          protocol.NodeID
	NodeSeedHash    protocol.Digest
}

// ControlErrorBody is a signed error correlated to a demand or node request.
type ControlErrorBody struct {
	BuyerPublicKey  protocol.ChannelPublicKey
	SellerPublicKey protocol.ChannelPublicKey
	RequestID       [32]byte
	Code            ErrorCode
}

// Message is a strictly decoded control message. IsVerified is true only for
// values returned by Verify, which also checks the authenticated remote key.
type Message struct {
	kind       Kind
	quote      ProgramQuoteBody
	request    NodeRequestBody
	controlErr ControlErrorBody
	bodyBytes  []byte
	signature  []byte
	bytes      []byte
	verified   bool
}

// Kind returns the message kind.
func (m Message) Kind() Kind { return m.kind }

// IsVerified reports whether signature and remote identity verification passed.
func (m Message) IsVerified() bool { return m.verified }

// Bytes returns the complete exact CBOR message.
func (m Message) Bytes() []byte { return append([]byte(nil), m.bytes...) }

// BodyBytes returns the exact deterministic-CBOR body bytes.
func (m Message) BodyBytes() []byte { return append([]byte(nil), m.bodyBytes...) }

// Signature returns a copy of the strict DER signature.
func (m Message) Signature() []byte { return append([]byte(nil), m.signature...) }

// Quote returns the program quote body.
func (m Message) Quote() ProgramQuoteBody { return m.quote }

// Request returns the node request body.
func (m Message) Request() NodeRequestBody { return m.request }

// ErrorBody returns the signed control error body.
func (m Message) ErrorBody() ControlErrorBody { return m.controlErr }

// BuildProgramQuote signs and self-verifies a program quote.
func BuildProgramQuote(ctx context.Context, body ProgramQuoteBody, signer Signer) (Message, error) {
	return build(ctx, KindProgramQuote, encodeQuote(body), body.SellerPublicKey, signer)
}

// BuildNodeRequest signs and self-verifies a node request.
func BuildNodeRequest(ctx context.Context, body NodeRequestBody, signer Signer) (Message, error) {
	return build(ctx, KindNodeRequest, encodeRequest(body), body.BuyerPublicKey, signer)
}

// BuildControlError signs and self-verifies an error response.
func BuildControlError(ctx context.Context, body ControlErrorBody, signer Signer) (Message, error) {
	return build(ctx, KindControlError, encodeError(body), body.SellerPublicKey, signer)
}

// Decode strictly parses a control message but does not authenticate it.
func Decode(data []byte) (Message, error) {
	if len(data) == 0 || len(data) > MaxMessageBytes {
		return Message{}, failure(ErrorMalformedControl, fmt.Errorf("control message size %d", len(data)))
	}
	decoder := cborcodec.NewDecoder(data, MaxMessageBytes)
	length, err := decoder.ReadArray()
	if err != nil {
		return Message{}, mapCBORError(err)
	}
	if length != 4 {
		return Message{}, failure(ErrorMalformedControl, fmt.Errorf("control envelope length %d", length))
	}
	version, err := decoder.ReadUint()
	if err != nil {
		return Message{}, mapCBORError(err)
	}
	if version != 1 {
		return Message{}, failure(ErrorUnsupportedVersion, fmt.Errorf("control version %d", version))
	}
	kindValue, err := decoder.ReadUint()
	if err != nil {
		return Message{}, mapCBORError(err)
	}
	kind := Kind(kindValue)
	if kind != KindProgramQuote && kind != KindNodeRequest && kind != KindControlError {
		return Message{}, failure(ErrorUnsupportedMessageKind, fmt.Errorf("control kind %d", kind))
	}
	bodyBytes, err := decoder.ReadBytesMax(MaxMessageBytes)
	if err != nil {
		return Message{}, mapCBORError(err)
	}
	signature, err := decoder.ReadBytesMax(72)
	if err != nil {
		return Message{}, mapCBORError(err)
	}
	if len(signature) < 8 || len(signature) > 72 {
		return Message{}, failure(ErrorInvalidSignature, fmt.Errorf("DER signature length %d", len(signature)))
	}
	if err := decoder.RequireEOF(); err != nil {
		return Message{}, mapCBORError(err)
	}
	message := Message{kind: kind, bodyBytes: append([]byte(nil), bodyBytes...), signature: append([]byte(nil), signature...), bytes: append([]byte(nil), data...)}
	switch kind {
	case KindProgramQuote:
		body, err := decodeQuote(bodyBytes)
		if err != nil {
			return Message{}, mapBodyError(err)
		}
		message.quote = body
	case KindNodeRequest:
		body, err := decodeRequest(bodyBytes)
		if err != nil {
			return Message{}, mapBodyError(err)
		}
		message.request = body
	case KindControlError:
		body, err := decodeError(bodyBytes)
		if err != nil {
			return Message{}, mapBodyError(err)
		}
		message.controlErr = body
	}
	canonical, err := encodeMessage(message)
	if err != nil {
		return Message{}, err
	}
	if !bytesEqual(canonical, data) {
		return Message{}, failure(ErrorMalformedControl, fmt.Errorf("control message is not canonical CBOR"))
	}
	return message, nil
}

// SignatureInput returns the exact domain-separated control signing input.
func SignatureInput(kind Kind, exactBodyCBOR []byte) ([]byte, error) {
	if kind != KindProgramQuote && kind != KindNodeRequest && kind != KindControlError {
		return nil, failure(ErrorUnsupportedMessageKind, fmt.Errorf("control kind %d", kind))
	}
	if len(exactBodyCBOR) == 0 || len(exactBodyCBOR) > MaxMessageBytes {
		return nil, failure(ErrorInvalidBody, fmt.Errorf("control body size %d", len(exactBodyCBOR)))
	}
	if _, err := Decode(encodeEnvelope(kind, exactBodyCBOR, make([]byte, 64))); err != nil {
		return nil, err
	}
	return signatureInput(kind, exactBodyCBOR), nil
}

// Verify authenticates a message and requires its signing party to equal the
// authenticated libp2p/WebRTC remote public key.
func Verify(data []byte, expectedKind Kind, remoteKey protocol.ChannelPublicKey) (Message, error) {
	message, err := Decode(data)
	if err != nil {
		return Message{}, err
	}
	if message.kind != expectedKind {
		return Message{}, failure(ErrorUnsupportedMessageKind, fmt.Errorf("expected control kind %d, got %d", expectedKind, message.kind))
	}
	signingKey := message.quote.SellerPublicKey
	switch message.kind {
	case KindProgramQuote:
		signingKey = message.quote.SellerPublicKey
	case KindNodeRequest:
		signingKey = message.request.BuyerPublicKey
	case KindControlError:
		signingKey = message.controlErr.SellerPublicKey
	}
	if !signingKey.Equal(remoteKey) {
		return Message{}, failure(ErrorIdentityMismatch, fmt.Errorf("control signing key does not match authenticated remote"))
	}
	input := signatureInput(message.kind, message.bodyBytes)
	digest := sha256.Sum256(input)
	signature, err := ecdsa.ParseDERSignature(message.signature)
	if err != nil {
		return Message{}, failure(ErrorInvalidSignature, fmt.Errorf("invalid strict DER signature"))
	}
	s := signature.S()
	if s.IsZero() || s.IsOverHalfOrder() {
		return Message{}, failure(ErrorInvalidSignature, fmt.Errorf("signature S is zero or not low-S"))
	}
	publicKey, err := secp256k1.ParsePubKey(signingKey[:])
	if err != nil {
		return Message{}, failure(ErrorIdentityMismatch, err)
	}
	if !signature.Verify(digest[:], publicKey) {
		return Message{}, failure(ErrorInvalidSignature, fmt.Errorf("control signature verification failed"))
	}
	message.verified = true
	return message, nil
}

func build(ctx context.Context, kind Kind, bodyBytes []byte, signingKey protocol.ChannelPublicKey, signer Signer) (Message, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return Message{}, failure(ErrorCancelled, err)
	}
	if signer == nil {
		return Message{}, failure(ErrorSignerFailure, fmt.Errorf("nil control signer"))
	}
	if !signer.PublicKey().Equal(signingKey) {
		return Message{}, failure(ErrorIdentityMismatch, fmt.Errorf("control body key does not match signer"))
	}
	if _, err := Decode(encodeEnvelope(kind, bodyBytes, make([]byte, 64))); err != nil {
		return Message{}, err
	}
	input := signatureInput(kind, bodyBytes)
	digest := sha256.Sum256(input)
	signature, err := signer.SignDigest(ctx, digest[:])
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
			return Message{}, failure(ErrorCancelled, err)
		}
		return Message{}, failure(ErrorSignerFailure, err)
	}
	message, err := Decode(encodeEnvelope(kind, bodyBytes, signature))
	if err != nil {
		return Message{}, err
	}
	verified, err := Verify(message.bytes, kind, signingKey)
	if err != nil {
		return Message{}, err
	}
	return verified, nil
}

func encodeMessage(message Message) ([]byte, error) {
	switch message.kind {
	case KindProgramQuote:
		body, err := decodeQuote(message.bodyBytes)
		if err != nil {
			return nil, err
		}
		message.quote = body
	case KindNodeRequest:
		body, err := decodeRequest(message.bodyBytes)
		if err != nil {
			return nil, err
		}
		message.request = body
	case KindControlError:
		body, err := decodeError(message.bodyBytes)
		if err != nil {
			return nil, err
		}
		message.controlErr = body
	default:
		return nil, failure(ErrorUnsupportedMessageKind, fmt.Errorf("control kind %d", message.kind))
	}
	return encodeEnvelope(message.kind, message.bodyBytes, message.signature), nil
}

func encodeEnvelope(kind Kind, bodyBytes, signature []byte) []byte {
	encoder := cborcodec.NewEncoder(len(bodyBytes) + len(signature) + 32)
	encoder.Array(4)
	encoder.Uint(1)
	encoder.Uint(uint64(kind))
	encoder.Bytes(bodyBytes)
	encoder.Bytes(signature)
	return encoder.BytesCopy()
}

func signatureInput(kind Kind, bodyBytes []byte) []byte {
	encoder := cborcodec.NewEncoder(len(bodyBytes) + 64)
	encoder.Array(4)
	encoder.Text(SignatureDomain)
	encoder.Uint(1)
	encoder.Uint(uint64(kind))
	encoder.Bytes(bodyBytes)
	return encoder.BytesCopy()
}

func encodeQuote(body ProgramQuoteBody) []byte {
	encoder := cborcodec.NewEncoder(256)
	encoder.Array(12)
	encoder.Text(quoteDomain)
	encoder.Uint(2) // stream
	encoder.Bytes(body.ProgramSeedHash[:])
	encoder.Bytes(body.BuyerPublicKey[:])
	encoder.Bytes(body.SellerPublicKey[:])
	encoder.Bytes(body.DemandID[:])
	encoder.Bytes(body.DemandDigest[:])
	encoder.Uint(body.ExpiresAtMS)
	encoder.Uint(body.FullBlockPriceSatoshis)
	if body.HasEnd {
		encoder.Uint(1)
	} else {
		encoder.Uint(0)
	}
	encoder.Uint(uint64(body.EndNodeID))
	encoder.Bytes(body.EndNodeSeedHash[:])
	return encoder.BytesCopy()
}

func decodeQuote(data []byte) (ProgramQuoteBody, error) {
	decoder := cborcodec.NewDecoder(data, MaxMessageBytes)
	if err := readArray(decoder, 12); err != nil {
		return ProgramQuoteBody{}, mapBodyError(err)
	}
	if err := readText(decoder, quoteDomain); err != nil {
		return ProgramQuoteBody{}, err
	}
	quoteType, err := decoder.ReadUint()
	if err != nil {
		return ProgramQuoteBody{}, mapCBORError(err)
	}
	if quoteType != 2 {
		return ProgramQuoteBody{}, failure(ErrorInvalidBody, fmt.Errorf("program quote type must be stream"))
	}
	body, err := readQuoteRest(decoder)
	if err != nil {
		return ProgramQuoteBody{}, err
	}
	if err := decoder.RequireEOF(); err != nil {
		return ProgramQuoteBody{}, mapCBORError(err)
	}
	if !body.HasEnd && (body.EndNodeID != 0 || !body.EndNodeSeedHash.Equal(protocol.Digest{})) {
		return ProgramQuoteBody{}, failure(ErrorInvalidBody, fmt.Errorf("non-archive quote END fields must be zero"))
	}
	if !bytesEqual(encodeQuote(body), data) {
		return ProgramQuoteBody{}, failure(ErrorMalformedControl, fmt.Errorf("program quote body is not canonical CBOR"))
	}
	return body, nil
}

func readQuoteRest(decoder *cborcodec.Decoder) (ProgramQuoteBody, error) {
	var body ProgramQuoteBody
	var err error
	body.ProgramSeedHash, err = readDigest(decoder)
	if err != nil {
		return body, err
	}
	body.BuyerPublicKey, err = readChannelKey(decoder)
	if err != nil {
		return body, err
	}
	body.SellerPublicKey, err = readChannelKey(decoder)
	if err != nil {
		return body, err
	}
	body.DemandID, err = readID(decoder)
	if err != nil {
		return body, err
	}
	body.DemandDigest, err = readDigest(decoder)
	if err != nil {
		return body, err
	}
	body.ExpiresAtMS, err = decoder.ReadUint()
	if err != nil {
		return body, err
	}
	body.FullBlockPriceSatoshis, err = decoder.ReadUint()
	if err != nil {
		return body, err
	}
	hasEnd, err := decoder.ReadUint()
	if err != nil || hasEnd > 1 {
		return body, failure(ErrorInvalidBody, fmt.Errorf("hasEnd must be 0 or 1"))
	}
	body.HasEnd = hasEnd == 1
	nodeID, err := decoder.ReadUint()
	if err != nil {
		return body, err
	}
	body.EndNodeID = protocol.NodeID(nodeID)
	body.EndNodeSeedHash, err = readDigest(decoder)
	if err != nil {
		return body, err
	}
	return body, nil
}

func encodeRequest(body NodeRequestBody) []byte {
	encoder := cborcodec.NewEncoder(256)
	encoder.Array(10)
	encoder.Text(requestDomain)
	encoder.Bytes(body.ProgramSeedHash[:])
	encoder.Bytes(body.BuyerPublicKey[:])
	encoder.Bytes(body.SellerPublicKey[:])
	encoder.Bytes(body.DemandID[:])
	encoder.Bytes(body.RequestID[:])
	encoder.Uint(body.ExpiresAtMS)
	encoder.Bytes(body.QuoteDigest[:])
	encoder.Uint(uint64(body.NodeID))
	encoder.Bytes(body.NodeSeedHash[:])
	return encoder.BytesCopy()
}

func decodeRequest(data []byte) (NodeRequestBody, error) {
	decoder := cborcodec.NewDecoder(data, MaxMessageBytes)
	length, err := decoder.ReadArray()
	if err != nil {
		return NodeRequestBody{}, mapCBORError(err)
	}
	if length != 10 {
		return NodeRequestBody{}, failure(ErrorInvalidBody, fmt.Errorf("node request body must contain 10 items"))
	}
	if err := readText(decoder, requestDomain); err != nil {
		return NodeRequestBody{}, err
	}
	var body NodeRequestBody
	body.ProgramSeedHash, err = readDigest(decoder)
	if err != nil {
		return body, err
	}
	body.BuyerPublicKey, err = readChannelKey(decoder)
	if err != nil {
		return body, err
	}
	body.SellerPublicKey, err = readChannelKey(decoder)
	if err != nil {
		return body, err
	}
	body.DemandID, err = readID(decoder)
	if err != nil {
		return body, err
	}
	body.RequestID, err = readID(decoder)
	if err != nil {
		return body, err
	}
	body.ExpiresAtMS, err = decoder.ReadUint()
	if err != nil {
		return body, err
	}
	body.QuoteDigest, err = readDigest(decoder)
	if err != nil {
		return body, err
	}
	nodeID, err := decoder.ReadUint()
	if err != nil {
		return body, err
	}
	body.NodeID = protocol.NodeID(nodeID)
	body.NodeSeedHash, err = readDigest(decoder)
	if err != nil {
		return body, err
	}
	if err := decoder.RequireEOF(); err != nil {
		return body, mapCBORError(err)
	}
	if !bytesEqual(encodeRequest(body), data) {
		return body, failure(ErrorMalformedControl, fmt.Errorf("node request body is not canonical CBOR"))
	}
	return body, nil
}

func encodeError(body ControlErrorBody) []byte {
	encoder := cborcodec.NewEncoder(192)
	encoder.Array(5)
	encoder.Text(errorDomain)
	encoder.Bytes(body.BuyerPublicKey[:])
	encoder.Bytes(body.SellerPublicKey[:])
	encoder.Bytes(body.RequestID[:])
	encoder.Text(string(body.Code))
	return encoder.BytesCopy()
}

func decodeError(data []byte) (ControlErrorBody, error) {
	decoder := cborcodec.NewDecoder(data, MaxMessageBytes)
	length, err := decoder.ReadArray()
	if err != nil {
		return ControlErrorBody{}, mapCBORError(err)
	}
	if length != 5 {
		return ControlErrorBody{}, failure(ErrorInvalidBody, fmt.Errorf("control error body must contain 5 items"))
	}
	if err := readText(decoder, errorDomain); err != nil {
		return ControlErrorBody{}, err
	}
	var body ControlErrorBody
	body.BuyerPublicKey, err = readChannelKey(decoder)
	if err != nil {
		return body, err
	}
	body.SellerPublicKey, err = readChannelKey(decoder)
	if err != nil {
		return body, err
	}
	body.RequestID, err = readID(decoder)
	if err != nil {
		return body, err
	}
	code, err := decoder.ReadTextMax(64)
	if err != nil {
		return body, err
	}
	body.Code = ErrorCode(code)
	if !validErrorCode(body.Code) {
		return body, failure(ErrorInvalidBody, fmt.Errorf("unknown control error code %q", code))
	}
	if err := decoder.RequireEOF(); err != nil {
		return body, mapCBORError(err)
	}
	if !bytesEqual(encodeError(body), data) {
		return body, failure(ErrorMalformedControl, fmt.Errorf("control error body is not canonical CBOR"))
	}
	return body, nil
}

func validErrorCode(code ErrorCode) bool {
	switch code {
	case ErrorUnsupportedVersion, ErrorMalformedControl, ErrorUnsupportedMessageKind, ErrorInvalidSignature,
		ErrorIdentityMismatch, ErrorInvalidBody, ErrorQuoteExpired, ErrorRequestBindingMismatch,
		ErrorProgramNotFound, ErrorProgramUnverified, ErrorNodeNotInProgram, ErrorContentUnavailable,
		ErrorPriceMismatch, ErrorArchiveIncomplete, ErrorSequenceConflict, ErrorRateLimited, ErrorInternal:
		return true
	default:
		return false
	}
}

func readDigest(decoder *cborcodec.Decoder) (protocol.Digest, error) {
	value, err := decoder.ReadBytesMax(protocol.DigestSize)
	if err != nil {
		return protocol.Digest{}, err
	}
	if len(value) != protocol.DigestSize {
		return protocol.Digest{}, failure(ErrorInvalidBody, fmt.Errorf("digest must be 32 bytes"))
	}
	return protocol.NewDigest(value)
}

func readChannelKey(decoder *cborcodec.Decoder) (protocol.ChannelPublicKey, error) {
	value, err := decoder.ReadBytesMax(protocol.ChannelPublicKeySize)
	if err != nil {
		return protocol.ChannelPublicKey{}, err
	}
	key, err := protocol.NewChannelPublicKey(value)
	if err != nil {
		return protocol.ChannelPublicKey{}, failure(ErrorInvalidBody, err)
	}
	return key, nil
}

func readID(decoder *cborcodec.Decoder) ([32]byte, error) {
	var id [32]byte
	value, err := decoder.ReadBytesMax(32)
	if err != nil {
		return id, err
	}
	if len(value) != 32 {
		return id, failure(ErrorInvalidBody, fmt.Errorf("ID must be 32 bytes"))
	}
	copy(id[:], value)
	return id, nil
}

func readArray(decoder *cborcodec.Decoder, expected int) error {
	length, err := decoder.ReadArray()
	if err != nil {
		return err
	}
	if length != expected {
		return failure(ErrorInvalidBody, fmt.Errorf("array length %d", length))
	}
	return nil
}

func readText(decoder *cborcodec.Decoder, expected string) error {
	value, err := decoder.ReadTextMax(64)
	if err != nil {
		return err
	}
	if value != expected {
		return failure(ErrorInvalidBody, fmt.Errorf("unexpected domain %q", value))
	}
	return nil
}

func mapBodyError(err error) error {
	if CodeOf(err) != "" {
		return err
	}
	return failure(ErrorMalformedControl, err)
}

func mapCBORError(err error) error {
	if CodeOf(err) != "" {
		return err
	}
	switch protocol.CodeOf(err) {
	case protocol.ErrorFieldTooLarge:
		return failure(ErrorMalformedControl, err)
	case protocol.ErrorNonCanonicalCBOR, protocol.ErrorInvalidCBOR, protocol.ErrorInvalidUTF8, protocol.ErrorTrailingData, protocol.ErrorInvalidLength:
		return failure(ErrorMalformedControl, err)
	default:
		return failure(ErrorMalformedControl, err)
	}
}

func bytesEqual(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	var difference byte
	for index := range left {
		difference |= left[index] ^ right[index]
	}
	return difference == 0
}

// ErrorSignerFailure and ErrorCancelled are local aliases kept out of the
// business error-code enum sent on the wire.
const (
	ErrorSignerFailure ErrorCode = "SIGNER_FAILURE"
	ErrorCancelled     ErrorCode = "CANCELLED"
)
