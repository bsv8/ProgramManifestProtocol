package node

import (
	"bytes"
	"fmt"

	"github.com/bsv8/StreamSeed/internal/cborcodec"
	"github.com/bsv8/StreamSeed/internal/ed25519strict"
	"github.com/bsv8/StreamSeed/protocol"
)

// EncodeNodeDocument 编码 Node 认证子文档的唯一 V1 表示。
func EncodeNodeDocument(document NodeDocument) ([]byte, error) {
	if err := validateDocument(document); err != nil {
		return nil, err
	}
	return encodeDocument(document), nil
}

// DecodeNodeDocument 严格解析一个完整 NodeDocument，并拒绝尾随字节。
func DecodeNodeDocument(data []byte) (NodeDocument, error) {
	if len(data) == 0 || len(data) > protocol.MaxNodeDocumentSize {
		return NodeDocument{}, protocol.NewError(protocol.ErrorInvalidLength, fmt.Errorf("node document size %d", len(data)))
	}
	decoder := cborcodec.NewDecoder(data, protocol.MaxNodeDocumentSize)
	length, err := decoder.ReadArray()
	if err != nil {
		return NodeDocument{}, err
	}
	if length != protocol.NodeDocumentArrayLength {
		return NodeDocument{}, protocol.NewError(protocol.ErrorInvalidLength, fmt.Errorf("NodeDocument array length %d", length))
	}
	streamBytes, err := decoder.ReadBytesMax(protocol.DigestSize)
	if err != nil {
		return NodeDocument{}, err
	}
	streamID, err := protocol.NewStreamID(streamBytes)
	if err != nil {
		return NodeDocument{}, err
	}
	nodeID, err := decoder.ReadUint()
	if err != nil {
		return NodeDocument{}, err
	}
	keyBytes, err := decoder.ReadBytesMax(protocol.PublicKeySize)
	if err != nil {
		return NodeDocument{}, err
	}
	key, err := protocol.NewPublicKey(keyBytes)
	if err != nil {
		return NodeDocument{}, protocol.NewError(protocol.ErrorInvalidPublicKey, err)
	}
	if !ed25519strict.IsValidPublicKey(key[:]) {
		return NodeDocument{}, protocol.NewError(protocol.ErrorInvalidPublicKey, fmt.Errorf("public key is not a strict Ed25519 point"))
	}
	payloadSize, err := decoder.ReadUint()
	if err != nil {
		return NodeDocument{}, err
	}
	payloadHashBytes, err := decoder.ReadBytesMax(protocol.DigestSize)
	if err != nil {
		return NodeDocument{}, err
	}
	payloadHash, err := protocol.NewDigest(payloadHashBytes)
	if err != nil {
		return NodeDocument{}, err
	}
	refCount, err := decoder.ReadArray()
	if err != nil {
		return NodeDocument{}, err
	}
	if refCount > protocol.MaxReferences {
		return NodeDocument{}, protocol.NewError(protocol.ErrorInvalidReference, fmt.Errorf("reference count %d exceeds %d", refCount, protocol.MaxReferences))
	}
	refs := make([]NodeRef, 0, refCount)
	for index := 0; index < refCount; index++ {
		refLength, err := decoder.ReadArray()
		if err != nil {
			return NodeDocument{}, err
		}
		if refLength != protocol.NodeRefArrayLength {
			return NodeDocument{}, protocol.NewError(protocol.ErrorInvalidReference, fmt.Errorf("reference %d array length %d", index, refLength))
		}
		refNodeID, err := decoder.ReadUint()
		if err != nil {
			return NodeDocument{}, err
		}
		refHashBytes, err := decoder.ReadBytesMax(protocol.DigestSize)
		if err != nil {
			return NodeDocument{}, err
		}
		refHash, err := protocol.NewDigest(refHashBytes)
		if err != nil {
			return NodeDocument{}, err
		}
		refs = append(refs, NodeRef{NodeID: protocol.NodeID(refNodeID), SeedHash: refHash})
	}
	if err := decoder.RequireEOF(); err != nil {
		return NodeDocument{}, err
	}
	document := NodeDocument{
		StreamID:           streamID,
		NodeID:             protocol.NodeID(nodeID),
		PublisherPublicKey: key,
		PayloadSize:        payloadSize,
		PayloadHash:        payloadHash,
		Refs:               refs,
	}
	if err := validateDocument(document); err != nil {
		return NodeDocument{}, err
	}
	if !bytes.Equal(encodeDocument(document), data) {
		return NodeDocument{}, protocol.NewError(protocol.ErrorNonCanonicalCBOR, fmt.Errorf("NodeDocument does not re-encode byte-for-byte"))
	}
	return document, nil
}

// BuildNodeSignatureInput 构造 DATA/END 共用的域分离签名输入。
func BuildNodeSignatureInput(kind protocol.Kind, exactDocumentCBOR []byte) ([]byte, error) {
	if kind != protocol.KindDataNode && kind != protocol.KindEndNode {
		return nil, protocol.NewError(protocol.ErrorUnsupportedKind, fmt.Errorf("node signing kind %d", kind))
	}
	if len(exactDocumentCBOR) == 0 || len(exactDocumentCBOR) > protocol.MaxNodeDocumentSize {
		return nil, protocol.NewError(protocol.ErrorInvalidLength, fmt.Errorf("node document size %d", len(exactDocumentCBOR)))
	}
	if _, err := DecodeNodeDocument(exactDocumentCBOR); err != nil {
		return nil, err
	}
	encoder := cborcodec.NewEncoder(len(exactDocumentCBOR) + 64)
	encoder.Array(4)
	encoder.Text(protocol.NodeSignatureDomain)
	encoder.Uint(protocol.WireVersion)
	encoder.Uint(uint64(kind))
	encoder.Bytes(exactDocumentCBOR)
	return encoder.BytesCopy(), nil
}

func encodeDocument(document NodeDocument) []byte {
	encoder := cborcodec.NewEncoder(128 + len(document.Refs)*42)
	encoder.Array(protocol.NodeDocumentArrayLength)
	encoder.Bytes(document.StreamID[:])
	encoder.Uint(uint64(document.NodeID))
	encoder.Bytes(document.PublisherPublicKey[:])
	encoder.Uint(document.PayloadSize)
	encoder.Bytes(document.PayloadHash[:])
	encoder.Array(len(document.Refs))
	for _, ref := range document.Refs {
		encoder.Array(protocol.NodeRefArrayLength)
		encoder.Uint(uint64(ref.NodeID))
		encoder.Bytes(ref.SeedHash[:])
	}
	return encoder.BytesCopy()
}

func validateDocument(document NodeDocument) error {
	if !ed25519strict.IsValidPublicKey(document.PublisherPublicKey[:]) {
		return protocol.NewError(protocol.ErrorInvalidPublicKey, fmt.Errorf("public key is not a strict Ed25519 point"))
	}
	if document.PayloadSize > protocol.MaxMediaContainerBytes {
		return protocol.NewError(protocol.ErrorFieldTooLarge, fmt.Errorf("media container size %d exceeds %d", document.PayloadSize, protocol.MaxMediaContainerBytes))
	}
	return validateReferences(document.NodeID, document.Refs)
}

func validateReferences(nodeID protocol.NodeID, refs []NodeRef) error {
	if len(refs) > protocol.MaxReferences {
		return protocol.NewError(protocol.ErrorInvalidReference, fmt.Errorf("reference count %d exceeds %d", len(refs), protocol.MaxReferences))
	}
	if nodeID == 0 {
		if len(refs) != 0 {
			return protocol.NewError(protocol.ErrorInvalidReference, fmt.Errorf("node 0 cannot contain references"))
		}
		return nil
	}
	if len(refs) == 0 {
		return protocol.NewError(protocol.ErrorInvalidReference, fmt.Errorf("node %d must contain its immediate predecessor", nodeID))
	}
	if uint64(len(refs)) > uint64(nodeID) {
		return protocol.NewError(protocol.ErrorInvalidReference, fmt.Errorf("node %d cannot have more than %d references", nodeID, nodeID))
	}
	expected := nodeID
	for index, ref := range refs {
		expected--
		if ref.NodeID != expected {
			return protocol.NewError(protocol.ErrorInvalidReference, fmt.Errorf("reference %d has node ID %d, expected %d", index, ref.NodeID, expected))
		}
	}
	return nil
}
