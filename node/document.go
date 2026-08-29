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
	if len(data) == 0 || len(data) > 1024 {
		return NodeDocument{}, protocol.NewError(protocol.ErrorInvalidLength, fmt.Errorf("node document size %d", len(data)))
	}
	decoder := cborcodec.NewDecoder(data, 1024)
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
	keyBytes, err := decoder.ReadBytesMax(protocol.DigestSize)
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
	if err := decoder.RequireEOF(); err != nil {
		return NodeDocument{}, err
	}
	document := NodeDocument{
		StreamID:           streamID,
		NodeID:             protocol.NodeID(nodeID),
		PublisherPublicKey: key,
		PayloadSize:        payloadSize,
		PayloadHash:        payloadHash,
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
	if len(exactDocumentCBOR) == 0 || len(exactDocumentCBOR) > 1024 {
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
	encoder := cborcodec.NewEncoder(128)
	encoder.Array(protocol.NodeDocumentArrayLength)
	encoder.Bytes(document.StreamID[:])
	encoder.Uint(uint64(document.NodeID))
	encoder.Bytes(document.PublisherPublicKey[:])
	encoder.Uint(document.PayloadSize)
	encoder.Bytes(document.PayloadHash[:])
	return encoder.BytesCopy()
}

func validateDocument(document NodeDocument) error {
	if !ed25519strict.IsValidPublicKey(document.PublisherPublicKey[:]) {
		return protocol.NewError(protocol.ErrorInvalidPublicKey, fmt.Errorf("public key is not a strict Ed25519 point"))
	}
	if document.PayloadSize > protocol.MaxPayloadBytes {
		return protocol.NewError(protocol.ErrorFieldTooLarge, fmt.Errorf("payload size %d exceeds %d", document.PayloadSize, protocol.MaxPayloadBytes))
	}
	return nil
}
