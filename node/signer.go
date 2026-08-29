package node

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"

	"github.com/bsv8/StreamSeed/internal/ed25519strict"
	"github.com/bsv8/StreamSeed/protocol"
)

// NodeSigner 是接收结构化 Node 字段的窄签名接口。
type NodeSigner interface {
	// PublicKey 返回签名者公钥的独立值。
	PublicKey() protocol.PublicKey
	// SignNode 签署由 Kind 和 Document 唯一确定的 V1 域分离输入。
	SignNode(ctx context.Context, fields NodeSigningFields) (protocol.Signature, error)
}

// LocalNodeSigner 是基于本地 Ed25519 私钥的便利 signer。
// 私钥只保存在内存中，不提供导出或序列化方法。
type LocalNodeSigner struct {
	privateKey ed25519.PrivateKey
	publicKey  protocol.PublicKey
}

// NewLocalNodeSigner 从标准 Go 64 字节 Ed25519 私钥创建 signer。
func NewLocalNodeSigner(privateKey ed25519.PrivateKey) (*LocalNodeSigner, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, protocol.NewError(protocol.ErrorInvalidLength, fmt.Errorf("private key length %d", len(privateKey)))
	}
	publicKey, err := protocol.NewPublicKey(privateKey[32:])
	if err != nil || !ed25519strict.IsValidPublicKey(publicKey[:]) {
		return nil, protocol.NewError(protocol.ErrorInvalidPublicKey, fmt.Errorf("private key public suffix is invalid"))
	}
	derived := ed25519.NewKeyFromSeed(privateKey[:ed25519.SeedSize])
	if !publicKey.Equal(protocol.PublicKey(derived[32:])) {
		return nil, protocol.NewError(protocol.ErrorInvalidPublicKey, fmt.Errorf("private key public suffix does not match seed"))
	}
	privateCopy := append(ed25519.PrivateKey(nil), privateKey...)
	return &LocalNodeSigner{privateKey: privateCopy, publicKey: publicKey}, nil
}

// NewLocalNodeSignerFromSeed 从 RFC 8032 32 字节 seed 创建本地 signer。
func NewLocalNodeSignerFromSeed(seed []byte) (*LocalNodeSigner, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, protocol.NewError(protocol.ErrorInvalidLength, fmt.Errorf("seed length %d", len(seed)))
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	return NewLocalNodeSigner(privateKey)
}

// GenerateLocalNodeSigner 使用密码学随机源生成本地 signer。
func GenerateLocalNodeSigner(random io.Reader) (*LocalNodeSigner, error) {
	if random == nil {
		random = rand.Reader
	}
	_, privateKey, err := ed25519.GenerateKey(random)
	if err != nil {
		return nil, protocol.NewError(protocol.ErrorRandomSourceFailure, err)
	}
	return NewLocalNodeSigner(privateKey)
}

// PublicKey 返回公钥值；调用方无法通过它修改 signer 内部状态。
func (s *LocalNodeSigner) PublicKey() protocol.PublicKey {
	if s == nil {
		return protocol.PublicKey{}
	}
	return s.publicKey
}

// SignNode 构造 V1 签名输入并使用纯 Ed25519 签名。
func (s *LocalNodeSigner) SignNode(ctx context.Context, fields NodeSigningFields) (protocol.Signature, error) {
	if s == nil || len(s.privateKey) != ed25519.PrivateKeySize {
		return protocol.Signature{}, protocol.NewError(protocol.ErrorSignerFailure, fmt.Errorf("invalid local signer"))
	}
	if err := contextError(ctx); err != nil {
		return protocol.Signature{}, err
	}
	if fields.Kind != protocol.KindDataNode && fields.Kind != protocol.KindEndNode {
		return protocol.Signature{}, protocol.NewError(protocol.ErrorUnsupportedKind, fmt.Errorf("signing kind %d", fields.Kind))
	}
	if !fields.Document.PublisherPublicKey.Equal(s.publicKey) {
		return protocol.Signature{}, protocol.NewError(protocol.ErrorPublisherKeyMismatch, fmt.Errorf("document key does not match local signer"))
	}
	documentBytes, err := EncodeNodeDocument(fields.Document)
	if err != nil {
		return protocol.Signature{}, err
	}
	input, err := BuildNodeSignatureInput(fields.Kind, documentBytes)
	if err != nil {
		return protocol.Signature{}, err
	}
	signatureBytes := ed25519.Sign(s.privateKey, input)
	signature, err := protocol.NewSignature(signatureBytes)
	if err != nil {
		return protocol.Signature{}, protocol.NewError(protocol.ErrorSignerFailure, err)
	}
	if err := contextError(ctx); err != nil {
		return protocol.Signature{}, err
	}
	return signature, nil
}
