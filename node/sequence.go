package node

import (
	"context"
	"fmt"
	"math"
	"sync"

	"github.com/bsv8/StreamSeed/internal/ed25519strict"
	"github.com/bsv8/StreamSeed/protocol"
)

// NodeBuilder 是串行安全的状态式连续 Node 构造器。
type NodeBuilder struct {
	mu         sync.Mutex
	streamID   protocol.StreamID
	signer     NodeSigner
	nextNodeID protocol.NodeID
	sealed     bool
	exhausted  bool
}

// NewNodeBuilder 创建 builder。省略 startNodeID 时从 0 开始；显式值用于恢复持久化状态。
func NewNodeBuilder(streamID protocol.StreamID, signer NodeSigner, startNodeID ...protocol.NodeID) (*NodeBuilder, error) {
	if signer == nil {
		return nil, protocol.NewError(protocol.ErrorSignerFailure, fmt.Errorf("nil NodeSigner"))
	}
	publicKey := signer.PublicKey()
	if !ed25519strict.IsValidPublicKey(publicKey[:]) {
		return nil, protocol.NewError(protocol.ErrorInvalidPublicKey, fmt.Errorf("signer public key is invalid"))
	}
	if len(startNodeID) > 1 {
		return nil, protocol.NewError(protocol.ErrorInvalidNodeSequence, fmt.Errorf("at most one start node ID is allowed"))
	}
	start := protocol.NodeID(0)
	if len(startNodeID) == 1 {
		start = startNodeID[0]
	}
	return &NodeBuilder{streamID: streamID, signer: signer, nextNodeID: start}, nil
}

// CurrentNodeID 返回下一次构造将使用的 node ID。
func (b *NodeBuilder) CurrentNodeID() protocol.NodeID {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.nextNodeID
}

// IsSealed 表示 END 是否已经成功构造。
func (b *NodeBuilder) IsSealed() bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sealed
}

// BuildNextData 构造当前 node ID 的 DATA；失败不会跳号。
func (b *NodeBuilder) BuildNextData(ctx context.Context, payload []byte) (BuiltNode, error) {
	if b == nil {
		return BuiltNode{}, protocol.NewError(protocol.ErrorInvalidNodeSequence, fmt.Errorf("nil NodeBuilder"))
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.checkOpen(); err != nil {
		return BuiltNode{}, err
	}
	fields := NodeFields{StreamID: b.streamID, NodeID: b.nextNodeID, PublisherPublicKey: b.signer.PublicKey()}
	node, err := BuildDataNode(ctx, fields, payload, b.signer)
	if err != nil {
		return BuiltNode{}, err
	}
	b.commitNode()
	return node, nil
}

// BuildEnd 构造当前 node ID 的 END；成功后 builder sealed。
func (b *NodeBuilder) BuildEnd(ctx context.Context) (BuiltNode, error) {
	if b == nil {
		return BuiltNode{}, protocol.NewError(protocol.ErrorInvalidNodeSequence, fmt.Errorf("nil NodeBuilder"))
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.checkOpen(); err != nil {
		return BuiltNode{}, err
	}
	fields := NodeFields{StreamID: b.streamID, NodeID: b.nextNodeID, PublisherPublicKey: b.signer.PublicKey()}
	node, err := BuildEndNode(ctx, fields, b.signer)
	if err != nil {
		return BuiltNode{}, err
	}
	b.sealed = true
	b.commitNode()
	return node, nil
}

func (b *NodeBuilder) checkOpen() error {
	if b.sealed {
		return protocol.NewError(protocol.ErrorInvalidNodeSequence, fmt.Errorf("NodeBuilder is sealed"))
	}
	if b.exhausted {
		return protocol.NewError(protocol.ErrorNodeIDOverflow, fmt.Errorf("node ID %d cannot advance", b.nextNodeID))
	}
	return nil
}

func (b *NodeBuilder) commitNode() {
	if uint64(b.nextNodeID) == math.MaxUint64 {
		b.exhausted = true
		return
	}
	b.nextNodeID++
}
