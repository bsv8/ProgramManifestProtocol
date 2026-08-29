package node

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/bsv8/StreamSeed/internal/cborcodec"
	"github.com/bsv8/StreamSeed/internal/ed25519strict"
	"github.com/bsv8/StreamSeed/program"
	"github.com/bsv8/StreamSeed/protocol"
)

// BuildDataNode 构造、签署并本地复验一个 DATA Node。
func BuildDataNode(ctx context.Context, fields NodeFields, payload []byte, signer NodeSigner) (BuiltNode, error) {
	if err := contextError(ctx); err != nil {
		return BuiltNode{}, err
	}
	if len(payload) == 0 || len(payload) > protocol.MaxPayloadBytes {
		return BuiltNode{}, protocol.NewError(protocol.ErrorInvalidLength, fmt.Errorf("DATA payload length %d", len(payload)))
	}
	payloadCopy := append([]byte(nil), payload...)
	hash := sha256.Sum256(payloadCopy)
	document := NodeDocument{
		StreamID:           fields.StreamID,
		NodeID:             fields.NodeID,
		PublisherPublicKey: fields.PublisherPublicKey,
		PayloadSize:        uint64(len(payload)),
		PayloadHash:        protocol.Digest(hash),
	}
	return buildNode(ctx, protocol.KindDataNode, document, payloadCopy, signer)
}

// BuildEndNode 构造、签署并本地复验一个 END Node。
func BuildEndNode(ctx context.Context, fields NodeFields, signer NodeSigner) (BuiltNode, error) {
	if err := contextError(ctx); err != nil {
		return BuiltNode{}, err
	}
	document := NodeDocument{
		StreamID:           fields.StreamID,
		NodeID:             fields.NodeID,
		PublisherPublicKey: fields.PublisherPublicKey,
		PayloadSize:        0,
		PayloadHash:        protocol.Digest(protocol.EmptyPayloadHash()),
	}
	return buildNode(ctx, protocol.KindEndNode, document, nil, signer)
}

// EncodeDataNode 编码一个 DATA Node。它不会把签名验证为属于某个 ProgramInfo。
func EncodeDataNode(value DecodedNode) ([]byte, error) {
	if value.Kind != protocol.KindDataNode {
		return nil, protocol.NewError(protocol.ErrorUnsupportedKind, fmt.Errorf("expected DATA Node, got %d", value.Kind))
	}
	return encodeNode(value.Kind, value.Document, value.Signature, value.payload)
}

// EncodeEndNode 编码一个 END Node。
func EncodeEndNode(value DecodedNode) ([]byte, error) {
	if value.Kind != protocol.KindEndNode {
		return nil, protocol.NewError(protocol.ErrorUnsupportedKind, fmt.Errorf("expected END Node, got %d", value.Kind))
	}
	return encodeNode(value.Kind, value.Document, value.Signature, nil)
}

// EncodeNode 按 Kind 路由到唯一的 DATA/END encoder。
func EncodeNode(value DecodedNode) ([]byte, error) {
	switch value.Kind {
	case protocol.KindDataNode:
		return EncodeDataNode(value)
	case protocol.KindEndNode:
		return EncodeEndNode(value)
	default:
		return nil, protocol.NewError(protocol.ErrorUnsupportedKind, fmt.Errorf("node kind %d", value.Kind))
	}
}

// DecodeNode 严格解析单个 Node，验证其内部 payload size/hash，但不绑定目标节目或签名信任。
func DecodeNode(data []byte) (DecodedNode, error) {
	if len(data) > protocol.MaxNodeObjectSize {
		return DecodedNode{}, protocol.NewError(protocol.ErrorFieldTooLarge, fmt.Errorf("node object size %d exceeds %d", len(data), protocol.MaxNodeObjectSize))
	}
	decoder := cborcodec.NewDecoder(data, protocol.MaxNodeObjectSize)
	length, err := decoder.ReadArray()
	if err != nil {
		return DecodedNode{}, err
	}
	version, err := decoder.ReadUint()
	if err != nil {
		return DecodedNode{}, err
	}
	if version != protocol.WireVersion {
		return DecodedNode{}, protocol.NewError(protocol.ErrorUnsupportedVersion, fmt.Errorf("wire version %d", version))
	}
	kindValue, err := decoder.ReadUint()
	if err != nil {
		return DecodedNode{}, err
	}
	kind := protocol.Kind(kindValue)
	var expectedLength int
	switch kind {
	case protocol.KindDataNode:
		expectedLength = protocol.DataNodeArrayLength
	case protocol.KindEndNode:
		expectedLength = protocol.EndNodeArrayLength
	default:
		return DecodedNode{}, protocol.NewError(protocol.ErrorUnsupportedKind, fmt.Errorf("node kind %d", kindValue))
	}
	if length != expectedLength {
		return DecodedNode{}, protocol.NewError(protocol.ErrorInvalidLength, fmt.Errorf("Node kind %d array length %d", kind, length))
	}
	documentBytes, err := decoder.ReadBytesMax(1024)
	if err != nil {
		return DecodedNode{}, err
	}
	if len(documentBytes) > 1024 {
		return DecodedNode{}, protocol.NewError(protocol.ErrorFieldTooLarge, fmt.Errorf("node document size %d", len(documentBytes)))
	}
	document, err := DecodeNodeDocument(documentBytes)
	if err != nil {
		return DecodedNode{}, err
	}
	signatureBytes, err := decoder.ReadBytesMax(protocol.SignatureSize)
	if err != nil {
		return DecodedNode{}, err
	}
	signature, err := protocol.NewSignature(signatureBytes)
	if err != nil {
		return DecodedNode{}, protocol.NewError(protocol.ErrorInvalidSignature, err)
	}
	var payload []byte
	if kind == protocol.KindDataNode {
		payload, err = decoder.ReadBytesMax(protocol.MaxPayloadBytes)
		if err != nil {
			return DecodedNode{}, err
		}
		if len(payload) == 0 {
			return DecodedNode{}, protocol.NewError(protocol.ErrorInvalidLength, fmt.Errorf("DATA payload cannot be empty"))
		}
		if uint64(len(payload)) != document.PayloadSize {
			return DecodedNode{}, protocol.NewError(protocol.ErrorInvalidLength, fmt.Errorf("payload size %d does not match document %d", len(payload), document.PayloadSize))
		}
	} else if document.PayloadSize != 0 {
		return DecodedNode{}, protocol.NewError(protocol.ErrorInvalidLength, fmt.Errorf("END payload size must be zero"))
	}
	if kind == protocol.KindDataNode {
		hash := sha256.Sum256(payload)
		if !bytes.Equal(hash[:], document.PayloadHash[:]) {
			return DecodedNode{}, protocol.NewError(protocol.ErrorPayloadHashMismatch, fmt.Errorf("payload hash does not match document"))
		}
	} else if emptyHash := protocol.EmptyPayloadHash(); !bytes.Equal(emptyHash[:], document.PayloadHash[:]) {
		return DecodedNode{}, protocol.NewError(protocol.ErrorPayloadHashMismatch, fmt.Errorf("END payload hash must be SHA-256(empty)"))
	}
	if !ed25519strict.IsValidSignatureEncoding(signature[:]) {
		return DecodedNode{}, protocol.NewError(protocol.ErrorInvalidSignature, fmt.Errorf("signature has a non-canonical point or S"))
	}
	if err := decoder.RequireEOF(); err != nil {
		return DecodedNode{}, err
	}
	value := DecodedNode{
		Kind:          kind,
		Document:      document,
		documentBytes: append([]byte(nil), documentBytes...),
		Signature:     signature,
		payload:       append([]byte(nil), payload...),
		objectBytes:   append([]byte(nil), data...),
	}
	canonical, err := EncodeNode(value)
	if err != nil {
		return DecodedNode{}, err
	}
	if !bytes.Equal(canonical, data) {
		return DecodedNode{}, protocol.NewError(protocol.ErrorNonCanonicalCBOR, fmt.Errorf("Node does not re-encode byte-for-byte"))
	}
	return value, nil
}

// VerifyNode 验证目标 stream、ProgramInfo 公钥、payload 绑定和 Node 签名。
// Node 不依赖 Node 0 或任何前序历史即可独立验证。
func VerifyNode(data []byte, expectedStreamID protocol.StreamID, verifiedProgram program.VerifiedProgram) (VerifiedNode, error) {
	if !verifiedProgram.IsAuthenticated() {
		return VerifiedNode{}, protocol.NewError(protocol.ErrorInvalidVerifiedProgram, fmt.Errorf("VerifiedProgram was not created by VerifyProgramObject"))
	}
	decoded, err := DecodeNode(data)
	if err != nil {
		return VerifiedNode{}, err
	}
	if !expectedStreamID.Equal(verifiedProgram.StreamID()) {
		return VerifiedNode{}, protocol.NewError(protocol.ErrorStreamIDMismatch, fmt.Errorf("expected stream ID does not match verified ProgramInfo"))
	}
	if !decoded.Document.StreamID.Equal(expectedStreamID) {
		return VerifiedNode{}, protocol.NewError(protocol.ErrorStreamIDMismatch, fmt.Errorf("Node stream ID does not match expected stream ID"))
	}
	if !decoded.Document.PublisherPublicKey.Equal(verifiedProgram.PublisherPublicKey()) {
		return VerifiedNode{}, protocol.NewError(protocol.ErrorPublisherKeyMismatch, fmt.Errorf("Node publisher key does not match ProgramInfo"))
	}
	signingInput, err := BuildNodeSignatureInput(decoded.Kind, decoded.documentBytes)
	if err != nil {
		return VerifiedNode{}, err
	}
	if !ed25519strict.Verify(decoded.Document.PublisherPublicKey[:], signingInput, decoded.Signature[:]) {
		return VerifiedNode{}, protocol.NewError(protocol.ErrorSignatureMismatch, fmt.Errorf("Node signature verification failed"))
	}
	return VerifiedNode{
		Kind:        decoded.Kind,
		Document:    decoded.Document,
		Signature:   decoded.Signature,
		payload:     append([]byte(nil), decoded.payload...),
		objectBytes: append([]byte(nil), data...),
	}, nil
}

func buildNode(ctx context.Context, kind protocol.Kind, document NodeDocument, payload []byte, signer NodeSigner) (BuiltNode, error) {
	if signer == nil {
		return BuiltNode{}, protocol.NewError(protocol.ErrorSignerFailure, fmt.Errorf("nil NodeSigner"))
	}
	if err := validateDocument(document); err != nil {
		return BuiltNode{}, err
	}
	publicKey := signer.PublicKey()
	if !publicKey.Equal(document.PublisherPublicKey) {
		return BuiltNode{}, protocol.NewError(protocol.ErrorPublisherKeyMismatch, fmt.Errorf("NodeFields key does not match signer key"))
	}
	documentBytes, err := EncodeNodeDocument(document)
	if err != nil {
		return BuiltNode{}, err
	}
	signature, err := signer.SignNode(ctx, NodeSigningFields{Kind: kind, Document: document})
	if err != nil {
		if contextErr := contextError(ctx); contextErr != nil {
			return BuiltNode{}, contextErr
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return BuiltNode{}, protocol.NewError(protocol.ErrorCancelled, err)
		}
		if protocol.CodeOf(err) != "" {
			return BuiltNode{}, err
		}
		return BuiltNode{}, protocol.NewError(protocol.ErrorSignerFailure, err)
	}
	if !ed25519strict.IsValidSignatureEncoding(signature[:]) {
		return BuiltNode{}, protocol.NewError(protocol.ErrorInvalidSignature, fmt.Errorf("signer returned invalid signature encoding"))
	}
	signingInput, err := BuildNodeSignatureInput(kind, documentBytes)
	if err != nil {
		return BuiltNode{}, err
	}
	if !ed25519strict.Verify(publicKey[:], signingInput, signature[:]) {
		return BuiltNode{}, protocol.NewError(protocol.ErrorSignatureMismatch, fmt.Errorf("signer returned a signature that does not verify"))
	}
	value := BuiltNode{
		Kind:          kind,
		Document:      document,
		documentBytes: append([]byte(nil), documentBytes...),
		Signature:     signature,
		payload:       append([]byte(nil), payload...),
	}
	value.objectBytes, err = EncodeNode(value)
	if err != nil {
		return BuiltNode{}, err
	}
	if err := contextError(ctx); err != nil {
		return BuiltNode{}, err
	}
	return value, nil
}

func encodeNode(kind protocol.Kind, document NodeDocument, signature protocol.Signature, payload []byte) ([]byte, error) {
	documentBytes, err := EncodeNodeDocument(document)
	if err != nil {
		return nil, err
	}
	if !ed25519strict.IsValidSignatureEncoding(signature[:]) {
		return nil, protocol.NewError(protocol.ErrorInvalidSignature, fmt.Errorf("invalid signature encoding"))
	}
	if kind == protocol.KindDataNode {
		if len(payload) == 0 || len(payload) > protocol.MaxPayloadBytes {
			return nil, protocol.NewError(protocol.ErrorInvalidLength, fmt.Errorf("DATA payload length %d", len(payload)))
		}
		if uint64(len(payload)) != document.PayloadSize {
			return nil, protocol.NewError(protocol.ErrorInvalidLength, fmt.Errorf("payload size mismatch"))
		}
		hash := sha256.Sum256(payload)
		if !bytes.Equal(hash[:], document.PayloadHash[:]) {
			return nil, protocol.NewError(protocol.ErrorPayloadHashMismatch, fmt.Errorf("payload hash mismatch"))
		}
		encoder := cborcodec.NewEncoder(len(payload) + len(documentBytes) + 80)
		encoder.Array(protocol.DataNodeArrayLength)
		encoder.Uint(protocol.WireVersion)
		encoder.Uint(uint64(protocol.KindDataNode))
		encoder.Bytes(documentBytes)
		encoder.Bytes(signature[:])
		encoder.Bytes(payload)
		return encoder.BytesCopy(), nil
	}
	if kind == protocol.KindEndNode {
		emptyHash := protocol.EmptyPayloadHash()
		if document.PayloadSize != 0 || !bytes.Equal(document.PayloadHash[:], emptyHash[:]) {
			return nil, protocol.NewError(protocol.ErrorInvalidLength, fmt.Errorf("invalid END payload declaration"))
		}
		encoder := cborcodec.NewEncoder(len(documentBytes) + 80)
		encoder.Array(protocol.EndNodeArrayLength)
		encoder.Uint(protocol.WireVersion)
		encoder.Uint(uint64(protocol.KindEndNode))
		encoder.Bytes(documentBytes)
		encoder.Bytes(signature[:])
		return encoder.BytesCopy(), nil
	}
	return nil, protocol.NewError(protocol.ErrorUnsupportedKind, fmt.Errorf("node kind %d", kind))
}

func contextError(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return protocol.NewError(protocol.ErrorCancelled, err)
	}
	return nil
}
