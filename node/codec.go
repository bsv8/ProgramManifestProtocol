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
func BuildDataNode(ctx context.Context, fields NodeFields, mediaBlocks [][]byte, signer NodeSigner) (BuiltNode, error) {
	if err := contextError(ctx); err != nil {
		return BuiltNode{}, err
	}
	mediaContainer, err := encodeMediaContainer(mediaBlocks)
	if err != nil {
		return BuiltNode{}, err
	}
	hash := sha256.Sum256(mediaContainer)
	document := NodeDocument{
		StreamID:           fields.StreamID,
		NodeID:             fields.NodeID,
		PublisherPublicKey: fields.PublisherPublicKey,
		PayloadSize:        uint64(len(mediaContainer)),
		PayloadHash:        protocol.Digest(hash),
		Refs:               cloneNodeRefs(fields.Refs),
	}
	return buildNode(ctx, protocol.KindDataNode, document, mediaContainer, cloneMediaBlocks(mediaBlocks), signer)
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
		Refs:               cloneNodeRefs(fields.Refs),
	}
	return buildNode(ctx, protocol.KindEndNode, document, nil, nil, signer)
}

// EncodeDataNode 编码一个 DATA Node。它不会把签名验证为属于某个 ProgramInfo。
func EncodeDataNode(value DecodedNode) ([]byte, error) {
	if value.Kind() != protocol.KindDataNode {
		return nil, protocol.NewError(protocol.ErrorUnsupportedKind, fmt.Errorf("expected DATA Node, got %d", value.Kind()))
	}
	return encodeNode(value.Kind(), value.Document(), value.Signature(), value.MediaContainer())
}

// EncodeEndNode 编码一个 END Node。
func EncodeEndNode(value DecodedNode) ([]byte, error) {
	if value.Kind() != protocol.KindEndNode {
		return nil, protocol.NewError(protocol.ErrorUnsupportedKind, fmt.Errorf("expected END Node, got %d", value.Kind()))
	}
	return encodeNode(value.Kind(), value.Document(), value.Signature(), nil)
}

// EncodeNode 按 Kind 路由到唯一的 DATA/END encoder。
func EncodeNode(value DecodedNode) ([]byte, error) {
	switch value.Kind() {
	case protocol.KindDataNode:
		return EncodeDataNode(value)
	case protocol.KindEndNode:
		return EncodeEndNode(value)
	default:
		return nil, protocol.NewError(protocol.ErrorUnsupportedKind, fmt.Errorf("node kind %d", value.Kind()))
	}
}

// DecodeNode 严格解析单个 Node，验证其媒体容器 size/hash，但不绑定目标节目或签名信任。
func DecodeNode(data []byte) (DecodedNode, error) {
	if len(data) > protocol.MaxNodeObjectSize {
		return DecodedNode{}, protocol.NewError(protocol.ErrorFieldTooLarge, fmt.Errorf("node object size %d exceeds %d", len(data), protocol.MaxNodeObjectSize))
	}
	seedHash, err := protocol.MasterSeedHash(data)
	if err != nil {
		return DecodedNode{}, err
	}
	return decodeNode(data, seedHash)
}

func decodeNode(data []byte, seedHash protocol.Digest) (DecodedNode, error) {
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
	documentBytes, err := decoder.ReadBytesMax(protocol.MaxNodeDocumentSize)
	if err != nil {
		return DecodedNode{}, err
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
	var mediaContainer []byte
	var mediaBlocks [][]byte
	if kind == protocol.KindDataNode {
		mediaContainer, err = decoder.ReadBytesMax(protocol.MaxMediaContainerBytes)
		if err != nil {
			return DecodedNode{}, err
		}
		mediaBlocks, err = decodeMediaContainer(mediaContainer)
		if err != nil {
			return DecodedNode{}, err
		}
		if uint64(len(mediaContainer)) != document.PayloadSize {
			return DecodedNode{}, protocol.NewError(protocol.ErrorInvalidLength, fmt.Errorf("media container size %d does not match document %d", len(mediaContainer), document.PayloadSize))
		}
		hash := sha256.Sum256(mediaContainer)
		if !bytes.Equal(hash[:], document.PayloadHash[:]) {
			return DecodedNode{}, protocol.NewError(protocol.ErrorPayloadHashMismatch, fmt.Errorf("media container hash does not match document"))
		}
	} else {
		if document.PayloadSize != 0 {
			return DecodedNode{}, protocol.NewError(protocol.ErrorInvalidLength, fmt.Errorf("END media container size must be zero"))
		}
		if emptyHash := protocol.EmptyPayloadHash(); !bytes.Equal(emptyHash[:], document.PayloadHash[:]) {
			return DecodedNode{}, protocol.NewError(protocol.ErrorPayloadHashMismatch, fmt.Errorf("END payload hash must be SHA-256(empty)"))
		}
	}
	if !ed25519strict.IsValidSignatureEncoding(signature[:]) {
		return DecodedNode{}, protocol.NewError(protocol.ErrorInvalidSignature, fmt.Errorf("signature has a non-canonical point or S"))
	}
	if err := decoder.RequireEOF(); err != nil {
		return DecodedNode{}, err
	}
	value := DecodedNode{
		kind:           kind,
		document:       cloneDocument(document),
		documentBytes:  append([]byte(nil), documentBytes...),
		signature:      signature,
		seedHash:       seedHash,
		mediaContainer: append([]byte(nil), mediaContainer...),
		mediaBlocks:    cloneMediaBlocks(mediaBlocks),
		objectBytes:    append([]byte(nil), data...),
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

// VerifyNodeObject 验证完整节点文件的期望 Seed Hash、期望序号、节目公钥和签名。
// 引用结构、媒体容器大小与摘要在 DecodeNode 中一并严格校验。
func VerifyNodeObject(data []byte, expectedSeedHash protocol.Digest, expectedNodeID protocol.NodeID, verifiedProgram program.VerifiedProgram) (VerifiedNode, error) {
	if len(data) > protocol.MaxNodeObjectSize {
		return VerifiedNode{}, protocol.NewError(protocol.ErrorFieldTooLarge, fmt.Errorf("node object size %d exceeds %d", len(data), protocol.MaxNodeObjectSize))
	}
	seedHash, err := protocol.MasterSeedHash(data)
	if err != nil {
		return VerifiedNode{}, err
	}
	if !seedHash.Equal(expectedSeedHash) {
		return VerifiedNode{}, protocol.NewError(protocol.ErrorSeedHashMismatch, fmt.Errorf("node MasterSeed hash does not match expected seed hash"))
	}
	return verifyNodeObjectSemantics(data, seedHash, expectedNodeID, verifiedProgram)
}

// VerifyNodeObjectWithSeedHash 使用调用方已经通过 BitFS 完整组装与验收的
// Seed Hash 执行同一节点语义验证，避免重复计算 MasterSeed。调用方必须保证
// data 是不可变字节且确实已对 expectedSeedHash 完成完整文件验收；其他场景
// 必须使用 VerifyNodeObject。
func VerifyNodeObjectWithSeedHash(data []byte, expectedSeedHash protocol.Digest, expectedNodeID protocol.NodeID, verifiedProgram program.VerifiedProgram) (VerifiedNode, error) {
	return verifyNodeObjectSemantics(data, expectedSeedHash, expectedNodeID, verifiedProgram)
}

func verifyNodeObjectSemantics(data []byte, seedHash protocol.Digest, expectedNodeID protocol.NodeID, verifiedProgram program.VerifiedProgram) (VerifiedNode, error) {
	if !verifiedProgram.IsAuthenticated() {
		return VerifiedNode{}, protocol.NewError(protocol.ErrorInvalidVerifiedProgram, fmt.Errorf("VerifiedProgram was not created by VerifyProgramObject"))
	}
	if len(data) > protocol.MaxNodeObjectSize {
		return VerifiedNode{}, protocol.NewError(protocol.ErrorFieldTooLarge, fmt.Errorf("node object size %d exceeds %d", len(data), protocol.MaxNodeObjectSize))
	}
	decoded, err := decodeNode(data, seedHash)
	if err != nil {
		return VerifiedNode{}, err
	}
	if !decoded.document.StreamID.Equal(verifiedProgram.StreamID()) {
		return VerifiedNode{}, protocol.NewError(protocol.ErrorStreamIDMismatch, fmt.Errorf("Node stream ID does not match VerifiedProgram"))
	}
	if !decoded.document.PublisherPublicKey.Equal(verifiedProgram.NodePublisherKey()) {
		return VerifiedNode{}, protocol.NewError(protocol.ErrorPublisherKeyMismatch, fmt.Errorf("Node publisher key does not match ProgramInfo"))
	}
	if decoded.document.NodeID != expectedNodeID {
		return VerifiedNode{}, protocol.NewError(protocol.ErrorNodeIDMismatch, fmt.Errorf("Node ID %d does not match expected %d", decoded.document.NodeID, expectedNodeID))
	}
	signingInput, err := BuildNodeSignatureInput(decoded.kind, decoded.documentBytes)
	if err != nil {
		return VerifiedNode{}, err
	}
	if !ed25519strict.Verify(decoded.document.PublisherPublicKey[:], signingInput, decoded.signature[:]) {
		return VerifiedNode{}, protocol.NewError(protocol.ErrorSignatureMismatch, fmt.Errorf("Node signature verification failed"))
	}
	return VerifiedNode{
		kind:           decoded.kind,
		document:       cloneDocument(decoded.document),
		documentBytes:  append([]byte(nil), decoded.documentBytes...),
		signature:      decoded.signature,
		seedHash:       seedHash,
		mediaContainer: append([]byte(nil), decoded.mediaContainer...),
		mediaBlocks:    cloneMediaBlocks(decoded.mediaBlocks),
		objectBytes:    append([]byte(nil), data...),
	}, nil
}

func buildNode(ctx context.Context, kind protocol.Kind, document NodeDocument, mediaContainer []byte, mediaBlocks [][]byte, signer NodeSigner) (BuiltNode, error) {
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
	signature, err := signer.SignNode(ctx, NodeSigningFields{Kind: kind, Document: cloneDocument(document)})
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
		kind:           kind,
		document:       cloneDocument(document),
		documentBytes:  append([]byte(nil), documentBytes...),
		signature:      signature,
		mediaContainer: append([]byte(nil), mediaContainer...),
		mediaBlocks:    cloneMediaBlocks(mediaBlocks),
	}
	value.objectBytes, err = EncodeNode(value)
	if err != nil {
		return BuiltNode{}, err
	}
	value.seedHash, err = protocol.MasterSeedHashContext(ctx, value.objectBytes)
	if err != nil {
		return BuiltNode{}, err
	}
	if err := contextError(ctx); err != nil {
		return BuiltNode{}, err
	}
	return value, nil
}

func encodeNode(kind protocol.Kind, document NodeDocument, signature protocol.Signature, mediaContainer []byte) ([]byte, error) {
	documentBytes, err := EncodeNodeDocument(document)
	if err != nil {
		return nil, err
	}
	if !ed25519strict.IsValidSignatureEncoding(signature[:]) {
		return nil, protocol.NewError(protocol.ErrorInvalidSignature, fmt.Errorf("invalid signature encoding"))
	}
	if kind == protocol.KindDataNode {
		if len(mediaContainer) == 0 || len(mediaContainer) > protocol.MaxMediaContainerBytes {
			return nil, protocol.NewError(protocol.ErrorInvalidLength, fmt.Errorf("invalid DATA media container"))
		}
		if uint64(len(mediaContainer)) != document.PayloadSize {
			return nil, protocol.NewError(protocol.ErrorInvalidLength, fmt.Errorf("media container size mismatch"))
		}
		hash := sha256.Sum256(mediaContainer)
		if !bytes.Equal(hash[:], document.PayloadHash[:]) {
			return nil, protocol.NewError(protocol.ErrorPayloadHashMismatch, fmt.Errorf("media container hash mismatch"))
		}
		encoder := cborcodec.NewEncoder(len(mediaContainer) + len(documentBytes) + 80)
		encoder.Array(protocol.DataNodeArrayLength)
		encoder.Uint(protocol.WireVersion)
		encoder.Uint(uint64(protocol.KindDataNode))
		encoder.Bytes(documentBytes)
		encoder.Bytes(signature[:])
		encoder.Bytes(mediaContainer)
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
