package node

import (
	"context"
	"fmt"
	"math"
	"sync"

	"github.com/bsv8/StreamSeed/internal/ed25519strict"
	"github.com/bsv8/StreamSeed/protocol"
)

// NodeBuilderState 是恢复连续节点构造所需的已提交状态。
type NodeBuilderState struct {
	// NextNodeID 是下一次构造将使用的序号。
	NextNodeID protocol.NodeID
	// RecentRefs 是最新在前、最多 64 条已提交节点引用。
	RecentRefs []NodeRef
	// Sealed 表示 END 是否已经成功构造。
	Sealed bool
	// Exhausted 表示已经构造 MaxUint64 节点且无法继续递增。
	Exhausted bool
	// ReferenceCount 是后续节点默认写入的引用数量。
	ReferenceCount int
}

// NodeBuilder 是串行安全的状态式连续 Node 构造器。
type NodeBuilder struct {
	mu         sync.Mutex
	streamID   protocol.StreamID
	signer     NodeSigner
	nextNodeID protocol.NodeID
	recentRefs []NodeRef
	refLimit   int
	sealed     bool
	exhausted  bool
}

// NewNodeBuilder 创建从序号 0 开始、默认引用最近 16 个节点的 builder。
func NewNodeBuilder(streamID protocol.StreamID, signer NodeSigner) (*NodeBuilder, error) {
	return NewNodeBuilderWithReferenceCount(streamID, signer, protocol.DefaultReferenceCount)
}

// NewNodeBuilderWithReferenceCount 创建 builder，并设置每次写入的前序引用数量。
func NewNodeBuilderWithReferenceCount(streamID protocol.StreamID, signer NodeSigner, referenceCount int) (*NodeBuilder, error) {
	if err := validateReferenceCount(referenceCount); err != nil {
		return nil, err
	}
	return newNodeBuilder(streamID, signer, NodeBuilderState{}, referenceCount)
}

// RestoreNodeBuilder 从已提交状态恢复 builder，默认引用最近 16 个节点。
func RestoreNodeBuilder(streamID protocol.StreamID, signer NodeSigner, state NodeBuilderState, referenceCount ...int) (*NodeBuilder, error) {
	count := state.ReferenceCount
	if count == 0 {
		count = protocol.DefaultReferenceCount
	}
	if len(referenceCount) > 0 {
		count = referenceCount[0]
	}
	return RestoreNodeBuilderWithReferenceCount(streamID, signer, state, count)
}

// RestoreNodeBuilderWithReferenceCount 从已提交状态恢复 builder，并设置引用数量。
func RestoreNodeBuilderWithReferenceCount(streamID protocol.StreamID, signer NodeSigner, state NodeBuilderState, referenceCount int) (*NodeBuilder, error) {
	if err := validateReferenceCount(referenceCount); err != nil {
		return nil, err
	}
	return newNodeBuilder(streamID, signer, state, referenceCount)
}

func newNodeBuilder(streamID protocol.StreamID, signer NodeSigner, state NodeBuilderState, referenceCount int) (*NodeBuilder, error) {
	if signer == nil {
		return nil, protocol.NewError(protocol.ErrorSignerFailure, fmt.Errorf("nil NodeSigner"))
	}
	publicKey := signer.PublicKey()
	if !ed25519strict.IsValidPublicKey(publicKey[:]) {
		return nil, protocol.NewError(protocol.ErrorInvalidPublicKey, fmt.Errorf("signer public key is invalid"))
	}
	if state.Exhausted {
		if state.NextNodeID != protocol.NodeID(^uint64(0)) {
			return nil, protocol.NewError(protocol.ErrorInvalidNodeSequence, fmt.Errorf("exhausted state must retain MaxUint64 node ID"))
		}
		if err := validateReferenceHistory(state.NextNodeID, state.RecentRefs); err != nil {
			return nil, err
		}
	} else if err := validateReferences(state.NextNodeID, state.RecentRefs); err != nil {
		return nil, err
	}
	if state.NextNodeID > 0 && len(state.RecentRefs) == 0 {
		return nil, protocol.NewError(protocol.ErrorInvalidReference, fmt.Errorf("restored node %d requires its immediate predecessor", state.NextNodeID))
	}
	return &NodeBuilder{
		streamID:   streamID,
		signer:     signer,
		nextNodeID: state.NextNodeID,
		recentRefs: cloneNodeRefs(state.RecentRefs),
		refLimit:   referenceCount,
		sealed:     state.Sealed,
		exhausted:  state.Exhausted,
	}, nil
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

// State 返回可用于持久化与恢复的构造状态深拷贝。
func (b *NodeBuilder) State() NodeBuilderState {
	if b == nil {
		return NodeBuilderState{Sealed: true}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return NodeBuilderState{NextNodeID: b.nextNodeID, RecentRefs: cloneNodeRefs(b.recentRefs), Sealed: b.sealed, Exhausted: b.exhausted, ReferenceCount: b.refLimit}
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
func (b *NodeBuilder) BuildNextData(ctx context.Context, mediaBlocks [][]byte) (BuiltNode, error) {
	if b == nil {
		return BuiltNode{}, protocol.NewError(protocol.ErrorInvalidNodeSequence, fmt.Errorf("nil NodeBuilder"))
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.checkOpen(); err != nil {
		return BuiltNode{}, err
	}
	fields := b.fields()
	built, err := BuildDataNode(ctx, fields, mediaBlocks, b.signer)
	if err != nil {
		return BuiltNode{}, err
	}
	b.commitNode(built)
	return built, nil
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
	fields := b.fields()
	built, err := BuildEndNode(ctx, fields, b.signer)
	if err != nil {
		return BuiltNode{}, err
	}
	b.sealed = true
	b.commitNode(built)
	return built, nil
}

func (b *NodeBuilder) fields() NodeFields {
	refs := b.recentRefs
	if len(refs) > b.refLimit {
		refs = refs[:b.refLimit]
	}
	return NodeFields{
		StreamID:           b.streamID,
		NodeID:             b.nextNodeID,
		PublisherPublicKey: b.signer.PublicKey(),
		Refs:               cloneNodeRefs(refs),
	}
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

func (b *NodeBuilder) commitNode(built BuiltNode) {
	ref := NodeRef{NodeID: built.Document().NodeID, SeedHash: built.SeedHash()}
	b.recentRefs = append([]NodeRef{ref}, b.recentRefs...)
	if len(b.recentRefs) > protocol.MaxReferences {
		b.recentRefs = b.recentRefs[:protocol.MaxReferences]
	}
	if uint64(b.nextNodeID) == math.MaxUint64 {
		b.exhausted = true
		return
	}
	b.nextNodeID++
}

func validateReferenceCount(count int) error {
	if count < 1 || count > protocol.MaxReferences {
		return protocol.NewError(protocol.ErrorInvalidLength, fmt.Errorf("reference count must be between 1 and %d", protocol.MaxReferences))
	}
	return nil
}

func validateReferenceHistory(tailID protocol.NodeID, refs []NodeRef) error {
	if len(refs) == 0 || len(refs) > protocol.MaxReferences || refs[0].NodeID != tailID {
		return protocol.NewError(protocol.ErrorInvalidReference, fmt.Errorf("recent references do not start at tail node %d", tailID))
	}
	expected := tailID
	for index, ref := range refs {
		if ref.NodeID != expected {
			return protocol.NewError(protocol.ErrorInvalidReference, fmt.Errorf("reference %d has node ID %d, expected %d", index, ref.NodeID, expected))
		}
		if expected == 0 {
			if index != len(refs)-1 {
				return protocol.NewError(protocol.ErrorInvalidReference, fmt.Errorf("references continue past node 0"))
			}
			break
		}
		expected--
	}
	return nil
}
