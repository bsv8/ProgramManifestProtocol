package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"reflect"
	"strconv"
	"testing"

	"github.com/bsv8/StreamSeed/internal/cborcodec"
	"github.com/bsv8/StreamSeed/program"
	"github.com/bsv8/StreamSeed/protocol"
)

func testSigner(t *testing.T) (*LocalNodeSigner, program.VerifiedProgram) {
	t.Helper()
	seed := mustHex(t, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	signer, err := NewLocalNodeSignerFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	salt, err := protocol.NewReleaseSalt(mustHex(t, "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221101"))
	if err != nil {
		t.Fatal(err)
	}
	channelKey, err := protocol.NewChannelPublicKey(mustHex(t, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"))
	if err != nil {
		t.Fatal(err)
	}
	object, err := program.BuildProgramObject(program.ProgramInfo{
		Name:                "StreamSeed",
		PublishedAtMS:       1,
		NodePublisherKey:    signer.PublicKey(),
		Description:         "",
		CoverMediaType:      "image/jpeg",
		CoverBytes:          mustHex(t, "ffd8ffe000104a46494600010100000100010000ffd9"),
		ReleaseSalt:         salt,
		ChannelPublisherKey: channelKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	verified, err := program.VerifyProgramObject(object.StreamID(), object.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return signer, verified
}

func TestBuildDecodeVerifyNodes(t *testing.T) {
	signer, verified := testSigner(t)
	streamID := verified.StreamID()
	builder, err := NewNodeBuilder(streamID, signer)
	if err != nil {
		t.Fatal(err)
	}
	firstBlocks := [][]byte{[]byte("node zero"), {0x00, 0xff}}
	first, err := builder.BuildNextData(context.Background(), firstBlocks)
	if err != nil {
		t.Fatal(err)
	}
	second, err := builder.BuildNextData(context.Background(), [][]byte{[]byte("node one")})
	if err != nil {
		t.Fatal(err)
	}
	if first.Kind() != protocol.KindDataNode || second.Kind() != protocol.KindDataNode ||
		first.Document().NodeID != 0 || second.Document().NodeID != 1 || builder.CurrentNodeID() != 2 {
		t.Fatalf("unexpected node sequence: %d, %d, next %d", first.Document().NodeID, second.Document().NodeID, builder.CurrentNodeID())
	}
	if len(first.Document().Refs) != 0 || len(second.Document().Refs) != 1 || second.Document().Refs[0].NodeID != 0 ||
		!second.Document().Refs[0].SeedHash.Equal(first.SeedHash()) {
		t.Fatal("builder did not carry the immediate predecessor Seed Hash")
	}

	verifiedNode, err := VerifyNodeObject(second.ObjectBytes(), second.SeedHash(), second.Document().NodeID, verified)
	if err != nil {
		t.Fatal(err)
	}
	if verifiedNode.Kind() != protocol.KindDataNode || !reflect.DeepEqual(verifiedNode.MediaBlocks(), [][]byte{[]byte("node one")}) {
		t.Fatalf("unexpected verified node: kind=%d blocks=%q", verifiedNode.Kind(), verifiedNode.MediaBlocks())
	}
	container := verifiedNode.MediaContainer()
	if uint64(len(container)) != verifiedNode.Document().PayloadSize {
		t.Fatal("verified media container size differs from document")
	}
	document := verifiedNode.Document()
	hash := sha256.Sum256(container)
	if !bytes.Equal(hash[:], document.PayloadHash[:]) {
		t.Fatal("verified media container hash differs from document")
	}

	end, err := builder.BuildEnd(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if end.Kind() != protocol.KindEndNode || !builder.IsSealed() {
		t.Fatal("builder did not seal after END")
	}
	if _, err := builder.BuildNextData(context.Background(), [][]byte{[]byte("after")}); !protocol.IsCode(err, protocol.ErrorInvalidNodeSequence) {
		t.Fatalf("expected sealed error, got %v", err)
	}
	if _, err := DecodeNode(append(end.ObjectBytes(), 0)); !protocol.IsCode(err, protocol.ErrorTrailingData) {
		t.Fatalf("expected trailing data, got %v", err)
	}
	if _, err := VerifyNodeObjectWithSeedHash(first.ObjectBytes(), first.SeedHash(), 0, verified); err != nil {
		t.Fatalf("first node should verify without later nodes: %v", err)
	}
	if _, err := VerifyNodeObjectWithSeedHash(end.ObjectBytes(), end.SeedHash(), end.Document().NodeID, verified); err != nil {
		t.Fatalf("END verification failed: %v", err)
	}
}

type nodeAccessors interface {
	Kind() protocol.Kind
	Document() NodeDocument
	DocumentBytes() []byte
	Signature() protocol.Signature
	SeedHash() protocol.Digest
	MediaContainer() []byte
	MediaBlocks() [][]byte
	ObjectBytes() []byte
}

func TestNodeAccessorsReturnDeepCopies(t *testing.T) {
	signer, verified := testSigner(t)
	builder, err := NewNodeBuilder(verified.StreamID(), signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := builder.BuildNextData(context.Background(), [][]byte{[]byte("zero")}); err != nil {
		t.Fatal(err)
	}
	inputBlocks := [][]byte{[]byte("one"), {0x01, 0x02}}
	built, err := builder.BuildNextData(context.Background(), inputBlocks)
	if err != nil {
		t.Fatal(err)
	}
	wantBlocks := [][]byte{[]byte("one"), {0x01, 0x02}}
	inputBlocks[0][0] ^= 0xff
	inputBlocks[1] = nil
	if !reflect.DeepEqual(built.MediaBlocks(), wantBlocks) {
		t.Fatal("BuildNextData retained caller media block mutation")
	}

	verifiedNode, err := VerifyNodeObject(built.ObjectBytes(), built.SeedHash(), 1, verified)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []nodeAccessors{built, verifiedNode} {
		wantDocument := value.Document()
		wantDocumentBytes := value.DocumentBytes()
		wantContainer := value.MediaContainer()
		wantObject := value.ObjectBytes()

		document := value.Document()
		document.Refs[0].NodeID++
		document.Refs[0].SeedHash[0] ^= 0xff
		documentBytes := value.DocumentBytes()
		documentBytes[0] ^= 0xff
		container := value.MediaContainer()
		container[0] ^= 0xff
		blocks := value.MediaBlocks()
		blocks[0][0] ^= 0xff
		blocks[1] = nil
		object := value.ObjectBytes()
		object[0] ^= 0xff
		signature := value.Signature()
		signature[0] ^= 0xff
		seedHash := value.SeedHash()
		seedHash[0] ^= 0xff

		if !reflect.DeepEqual(value.Document(), wantDocument) || !bytes.Equal(value.DocumentBytes(), wantDocumentBytes) {
			t.Fatal("node document getter retained caller mutation")
		}
		if !bytes.Equal(value.MediaContainer(), wantContainer) || !reflect.DeepEqual(value.MediaBlocks(), wantBlocks) {
			t.Fatal("node media getter retained caller mutation")
		}
		if !bytes.Equal(value.ObjectBytes(), wantObject) {
			t.Fatal("node object getter retained caller mutation")
		}
		if value.Signature() != built.Signature() || value.SeedHash() != built.SeedHash() {
			t.Fatal("node signature or Seed Hash getter retained caller mutation")
		}
	}
}

func TestVerifyNodeObjectRejectsCallerCreatedVerifiedProgram(t *testing.T) {
	signer, verified := testSigner(t)
	built, err := BuildDataNode(context.Background(), NodeFields{
		StreamID:           verified.StreamID(),
		NodeID:             0,
		PublisherPublicKey: signer.PublicKey(),
	}, [][]byte{[]byte("trusted payload")}, signer)
	if err != nil {
		t.Fatal(err)
	}
	var forged program.VerifiedProgram
	if _, err := VerifyNodeObject(built.ObjectBytes(), built.SeedHash(), 0, forged); !protocol.IsCode(err, protocol.ErrorInvalidVerifiedProgram) {
		t.Fatalf("expected forged VerifiedProgram rejection, got %v", err)
	}
	if _, err := VerifyNodeObjectWithSeedHash(built.ObjectBytes(), built.SeedHash(), 0, forged); !protocol.IsCode(err, protocol.ErrorInvalidVerifiedProgram) {
		t.Fatalf("expected forged VerifiedProgram rejection on prehashed path, got %v", err)
	}
}

func TestNodeBuilderFailureDoesNotSkip(t *testing.T) {
	signer, verified := testSigner(t)
	builder, err := NewNodeBuilder(verified.StreamID(), signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := builder.BuildNextData(context.Background(), nil); !protocol.IsCode(err, protocol.ErrorInvalidMediaContainer) {
		t.Fatalf("expected media container error, got %v", err)
	}
	if _, err := builder.BuildNextData(context.Background(), [][]byte{nil}); !protocol.IsCode(err, protocol.ErrorInvalidMediaContainer) {
		t.Fatalf("expected empty block error, got %v", err)
	}
	if builder.CurrentNodeID() != 0 {
		t.Fatalf("failed build advanced node ID to %d", builder.CurrentNodeID())
	}
	built, err := builder.BuildNextData(context.Background(), [][]byte{[]byte("zero")})
	if err != nil || built.Document().NodeID != 0 {
		t.Fatalf("valid build after failures did not use node zero: %v", err)
	}
}

func TestBuildDataNodeValidatesReferences(t *testing.T) {
	signer, verified := testSigner(t)
	fields := NodeFields{StreamID: verified.StreamID(), PublisherPublicKey: signer.PublicKey()}
	tests := []struct {
		name   string
		nodeID protocol.NodeID
		refs   []NodeRef
	}{
		{name: "node zero with reference", nodeID: 0, refs: testRefs(0)},
		{name: "missing predecessor", nodeID: 1},
		{name: "gap", nodeID: 3, refs: testRefs(2, 0)},
		{name: "duplicate", nodeID: 2, refs: testRefs(1, 1)},
		{name: "self reference", nodeID: 2, refs: testRefs(2)},
		{name: "ascending", nodeID: 2, refs: testRefs(0, 1)},
		{name: "too many references", nodeID: protocol.MaxReferences + 1, refs: testDescendingRefs(protocol.MaxReferences, protocol.MaxReferences+1)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := fields
			candidate.NodeID = test.nodeID
			candidate.Refs = test.refs
			if _, err := BuildDataNode(context.Background(), candidate, [][]byte{[]byte("data")}, signer); !protocol.IsCode(err, protocol.ErrorInvalidReference) {
				t.Fatalf("expected invalid reference, got %v", err)
			}
		})
	}

	candidate := fields
	candidate.NodeID = 2
	candidate.Refs = testRefs(1, 0)
	if _, err := BuildDataNode(context.Background(), candidate, [][]byte{[]byte("data")}, signer); err != nil {
		t.Fatalf("valid descending references rejected: %v", err)
	}
	candidate.NodeID = protocol.MaxReferences + 1
	candidate.Refs = testDescendingRefs(protocol.MaxReferences, protocol.MaxReferences)
	built, err := BuildDataNode(context.Background(), candidate, [][]byte{[]byte("data")}, signer)
	if err != nil {
		t.Fatalf("maximum valid reference count rejected: %v", err)
	}
	if len(built.Document().Refs) != protocol.MaxReferences {
		t.Fatalf("got %d references, want %d", len(built.Document().Refs), protocol.MaxReferences)
	}
}

func TestNodeBuilderStateRestore(t *testing.T) {
	signer, verified := testSigner(t)
	builder, err := NewNodeBuilderWithReferenceCount(verified.StreamID(), signer, 2)
	if err != nil {
		t.Fatal(err)
	}
	nodes := make([]BuiltNode, 3)
	for index := range nodes {
		nodes[index], err = builder.BuildNextData(context.Background(), [][]byte{[]byte(strconv.Itoa(index))})
		if err != nil {
			t.Fatal(err)
		}
	}
	state := builder.State()
	if state.NextNodeID != 3 || len(state.RecentRefs) != 3 || state.ReferenceCount != 2 || state.Sealed || state.Exhausted {
		t.Fatalf("unexpected builder state: %+v", state)
	}
	restored, err := RestoreNodeBuilder(verified.StreamID(), signer, state)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(restored.State(), state) {
		t.Fatalf("restored state differs: got %+v want %+v", restored.State(), state)
	}

	state.RecentRefs[0].NodeID++
	state.RecentRefs[0].SeedHash[0] ^= 0xff
	if !reflect.DeepEqual(restored.State(), builder.State()) {
		t.Fatal("builder State retained caller reference mutation")
	}
	nextOriginal, err := builder.BuildNextData(context.Background(), [][]byte{[]byte("next")})
	if err != nil {
		t.Fatal(err)
	}
	nextRestored, err := restored.BuildNextData(context.Background(), [][]byte{[]byte("next")})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(nextOriginal.ObjectBytes(), nextRestored.ObjectBytes()) {
		t.Fatal("restored builder did not reproduce uninterrupted sequence")
	}
	refs := nextRestored.Document().Refs
	if len(refs) != 2 || refs[0].NodeID != 2 || refs[1].NodeID != 1 ||
		!refs[0].SeedHash.Equal(nodes[2].SeedHash()) || !refs[1].SeedHash.Equal(nodes[1].SeedHash()) {
		t.Fatalf("restored builder references differ: %+v", refs)
	}

	sealedBuilder, err := NewNodeBuilder(verified.StreamID(), signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sealedBuilder.BuildEnd(context.Background()); err != nil {
		t.Fatal(err)
	}
	sealedState := sealedBuilder.State()
	restoredSealed, err := RestoreNodeBuilder(verified.StreamID(), signer, sealedState)
	if err != nil {
		t.Fatal(err)
	}
	if !restoredSealed.IsSealed() || !restoredSealed.State().Sealed {
		t.Fatal("sealed state was not restored")
	}
	if _, err := restoredSealed.BuildNextData(context.Background(), [][]byte{[]byte("late")}); !protocol.IsCode(err, protocol.ErrorInvalidNodeSequence) {
		t.Fatalf("expected restored sealed builder rejection, got %v", err)
	}
}

func TestRestoreNodeBuilderRejectsInvalidState(t *testing.T) {
	signer, verified := testSigner(t)
	tests := []struct {
		name  string
		state NodeBuilderState
		code  protocol.ErrorCode
	}{
		{name: "missing predecessor", state: NodeBuilderState{NextNodeID: 1}, code: protocol.ErrorInvalidReference},
		{name: "wrong tail", state: NodeBuilderState{NextNodeID: 2, RecentRefs: testRefs(0)}, code: protocol.ErrorInvalidReference},
		{name: "history gap", state: NodeBuilderState{NextNodeID: 3, RecentRefs: testRefs(1, 1)}, code: protocol.ErrorInvalidReference},
		{name: "exhausted wrong ID", state: NodeBuilderState{NextNodeID: math.MaxUint64 - 1, RecentRefs: testRefs(math.MaxUint64 - 2), Exhausted: true}, code: protocol.ErrorInvalidNodeSequence},
		{name: "exhausted missing history", state: NodeBuilderState{NextNodeID: math.MaxUint64, Exhausted: true}, code: protocol.ErrorInvalidReference},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := RestoreNodeBuilder(verified.StreamID(), signer, test.state); !protocol.IsCode(err, test.code) {
				t.Fatalf("expected %s, got %v", test.code, err)
			}
		})
	}
}

func TestNodeBuilderMaxUint64ExhaustionAndRestore(t *testing.T) {
	signer, verified := testSigner(t)
	maxID := protocol.NodeID(math.MaxUint64)
	state := NodeBuilderState{
		NextNodeID:     maxID,
		RecentRefs:     testRefs(uint64(maxID - 1)),
		ReferenceCount: 1,
	}
	builder, err := RestoreNodeBuilder(verified.StreamID(), signer, state)
	if err != nil {
		t.Fatal(err)
	}
	lastData, err := builder.BuildNextData(context.Background(), [][]byte{[]byte("last")})
	if err != nil {
		t.Fatalf("MaxUint64 DATA should be constructible: %v", err)
	}
	exhausted := builder.State()
	if exhausted.NextNodeID != maxID || !exhausted.Exhausted || exhausted.Sealed || len(exhausted.RecentRefs) != 2 ||
		exhausted.RecentRefs[0].NodeID != maxID || exhausted.RecentRefs[1].NodeID != maxID-1 {
		t.Fatalf("unexpected exhausted state: %+v", exhausted)
	}
	if _, err := builder.BuildNextData(context.Background(), [][]byte{[]byte("overflow")}); !protocol.IsCode(err, protocol.ErrorNodeIDOverflow) {
		t.Fatalf("expected node ID overflow after MaxUint64 DATA, got %v", err)
	}
	restored, err := RestoreNodeBuilder(verified.StreamID(), signer, exhausted)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(restored.State(), exhausted) {
		t.Fatal("exhausted state changed during restore")
	}
	if _, err := restored.BuildNextData(context.Background(), [][]byte{[]byte("overflow")}); !protocol.IsCode(err, protocol.ErrorNodeIDOverflow) {
		t.Fatalf("restored exhausted builder did not reject overflow, got %v", err)
	}

	endBuilder, err := RestoreNodeBuilder(verified.StreamID(), signer, state)
	if err != nil {
		t.Fatal(err)
	}
	lastEnd, err := endBuilder.BuildEnd(context.Background())
	if err != nil {
		t.Fatalf("MaxUint64 END should be constructible: %v", err)
	}
	sealedExhausted := endBuilder.State()
	if !sealedExhausted.Sealed || !sealedExhausted.Exhausted || sealedExhausted.NextNodeID != maxID {
		t.Fatalf("unexpected MaxUint64 END state: %+v", sealedExhausted)
	}
	if _, err := endBuilder.BuildEnd(context.Background()); !protocol.IsCode(err, protocol.ErrorInvalidNodeSequence) {
		t.Fatalf("expected sealed error after MaxUint64 END, got %v", err)
	}
	if _, err := VerifyNodeObject(lastEnd.ObjectBytes(), lastEnd.SeedHash(), maxID, verified); err != nil {
		t.Fatalf("MaxUint64 END verification failed: %v", err)
	}
	if _, err := VerifyNodeObject(lastData.ObjectBytes(), lastData.SeedHash(), maxID, verified); err != nil {
		t.Fatalf("MaxUint64 DATA verification failed: %v", err)
	}
}

func TestNodeSeedHashIsNotOrdinarySHA256(t *testing.T) {
	signer, verified := testSigner(t)
	built, err := BuildDataNode(context.Background(), NodeFields{
		StreamID:           verified.StreamID(),
		NodeID:             0,
		PublisherPublicKey: signer.PublicKey(),
	}, [][]byte{[]byte("seed hash")}, signer)
	if err != nil {
		t.Fatal(err)
	}
	object := built.ObjectBytes()
	ordinaryHash := sha256.Sum256(object)
	if built.SeedHash().Equal(protocol.Digest(ordinaryHash)) {
		t.Fatal("node Seed Hash unexpectedly equals ordinary SHA-256")
	}
	masterSeedHash, err := protocol.MasterSeedHash(object)
	if err != nil {
		t.Fatal(err)
	}
	if !built.SeedHash().Equal(masterSeedHash) {
		t.Fatal("built Seed Hash differs from MasterSeed Seed Hash")
	}
	decoded, err := DecodeNode(object)
	if err != nil {
		t.Fatal(err)
	}
	if !decoded.SeedHash().Equal(masterSeedHash) {
		t.Fatal("decoded Seed Hash differs from MasterSeed Seed Hash")
	}
	if _, err := VerifyNodeObject(object, protocol.Digest(ordinaryHash), 0, verified); !protocol.IsCode(err, protocol.ErrorSeedHashMismatch) {
		t.Fatalf("ordinary SHA-256 should not verify as a Seed Hash, got %v", err)
	}
	if checked, err := VerifyNodeObject(object, masterSeedHash, 0, verified); err != nil || !checked.SeedHash().Equal(masterSeedHash) {
		t.Fatalf("MasterSeed verification failed: %v", err)
	}
	if checked, err := VerifyNodeObjectWithSeedHash(object, masterSeedHash, 0, verified); err != nil || !checked.SeedHash().Equal(masterSeedHash) {
		t.Fatalf("prehashed verification failed: %v", err)
	}
	mutated := append([]byte(nil), object...)
	mutated[len(mutated)-1] ^= 1
	if _, err := VerifyNodeObjectWithSeedHash(mutated, masterSeedHash, 0, verified); !protocol.IsCode(err, protocol.ErrorPayloadHashMismatch) {
		t.Fatalf("prehashed path should still validate media semantics, got %v", err)
	}
}

func TestVerifyNodeObjectRejectsWrongNodeID(t *testing.T) {
	signer, verified := testSigner(t)
	built, err := BuildDataNode(context.Background(), NodeFields{
		StreamID:           verified.StreamID(),
		NodeID:             7,
		PublisherPublicKey: signer.PublicKey(),
		Refs:               testRefs(6, 5, 4, 3, 2, 1, 0),
	}, [][]byte{[]byte("node seven")}, signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyNodeObject(built.ObjectBytes(), built.SeedHash(), 6, verified); !protocol.IsCode(err, protocol.ErrorNodeIDMismatch) {
		t.Fatalf("expected node ID mismatch, got %v", err)
	}
	if _, err := VerifyNodeObjectWithSeedHash(built.ObjectBytes(), built.SeedHash(), 8, verified); !protocol.IsCode(err, protocol.ErrorNodeIDMismatch) {
		t.Fatalf("expected node ID mismatch on prehashed path, got %v", err)
	}
	if _, err := VerifyNodeObject(built.ObjectBytes(), built.SeedHash(), 7, verified); err != nil {
		t.Fatalf("node with valid non-zero ID should verify independently: %v", err)
	}
}

func TestEndNodeStructure(t *testing.T) {
	signer, verified := testSigner(t)
	built, err := BuildEndNode(context.Background(), NodeFields{
		StreamID:           verified.StreamID(),
		NodeID:             0,
		PublisherPublicKey: signer.PublicKey(),
	}, signer)
	if err != nil {
		t.Fatal(err)
	}
	decoder := cborcodec.NewDecoder(built.ObjectBytes(), protocol.MaxNodeObjectSize)
	length, err := decoder.ReadArray()
	if err != nil || length != protocol.EndNodeArrayLength {
		t.Fatalf("END outer array length %d, want %d: %v", length, protocol.EndNodeArrayLength, err)
	}
	document := built.Document()
	emptyHash := protocol.EmptyPayloadHash()
	if built.Kind() != protocol.KindEndNode || document.PayloadSize != 0 ||
		!bytes.Equal(document.PayloadHash[:], emptyHash[:]) || len(document.Refs) != 0 {
		t.Fatalf("invalid END structure: kind=%d document=%+v", built.Kind(), document)
	}
	if built.MediaContainer() != nil || built.MediaBlocks() != nil {
		t.Fatal("END must not expose a media container or blocks")
	}
	checked, err := VerifyNodeObject(built.ObjectBytes(), built.SeedHash(), 0, verified)
	if err != nil {
		t.Fatal(err)
	}
	if checked.Kind() != protocol.KindEndNode || checked.MediaContainer() != nil || checked.MediaBlocks() != nil {
		t.Fatal("verified END exposed media data")
	}
	dataInput, err := BuildNodeSignatureInput(protocol.KindDataNode, built.DocumentBytes())
	if err != nil {
		t.Fatal(err)
	}
	endInput, err := BuildNodeSignatureInput(protocol.KindEndNode, built.DocumentBytes())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(dataInput, endInput) {
		t.Fatal("DATA and END signature inputs are not kind-separated")
	}
}

func TestDecodeEndNodeRejectsInvalidPayloadDeclarations(t *testing.T) {
	signer, verified := testSigner(t)
	built, err := BuildEndNode(context.Background(), NodeFields{
		StreamID:           verified.StreamID(),
		NodeID:             0,
		PublisherPublicKey: signer.PublicKey(),
	}, signer)
	if err != nil {
		t.Fatal(err)
	}
	document := built.Document()
	signature := built.Signature()

	document.PayloadSize = 1
	object := encodeUncheckedNode(protocol.KindEndNode, document, signature, nil, protocol.EndNodeArrayLength)
	if _, err := DecodeNode(object); !protocol.IsCode(err, protocol.ErrorInvalidLength) {
		t.Fatalf("END with non-zero size: expected invalid length, got %v", err)
	}
	document.PayloadSize = 0
	document.PayloadHash = protocol.Digest{1}
	object = encodeUncheckedNode(protocol.KindEndNode, document, signature, nil, protocol.EndNodeArrayLength)
	if _, err := DecodeNode(object); !protocol.IsCode(err, protocol.ErrorPayloadHashMismatch) {
		t.Fatalf("END with non-empty hash: expected payload hash mismatch, got %v", err)
	}
	document = built.Document()
	object = encodeUncheckedNode(protocol.KindEndNode, document, signature, []byte{0x80}, protocol.DataNodeArrayLength)
	if _, err := DecodeNode(object); !protocol.IsCode(err, protocol.ErrorInvalidLength) {
		t.Fatalf("END with attachment: expected invalid length, got %v", err)
	}
}

func TestLocalSignerUsesRFCKey(t *testing.T) {
	seed := mustHex(t, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	signer, err := NewLocalNodeSignerFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	expected := mustHex(t, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	publicKey := signer.PublicKey()
	if !bytes.Equal(publicKey[:], expected) {
		t.Fatal("unexpected Ed25519 public key")
	}
	_ = ed25519.PublicKeySize
}

func TestSharedNodeVectors(t *testing.T) {
	data, err := os.ReadFile("../testdata/v1/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Seed    string `json:"seed"`
		Program struct {
			Name                string `json:"name"`
			PublishedAtMS       string `json:"published_at_ms"`
			NodePublisherKey    string `json:"node_publisher_key"`
			Description         string `json:"description"`
			CoverMediaType      string `json:"cover_media_type"`
			CoverBytes          string `json:"cover_bytes"`
			ReleaseSalt         string `json:"release_salt"`
			ChannelPublisherKey string `json:"channel_publisher_key"`
			CBOR                string `json:"cbor"`
			StreamID            string `json:"stream_id"`
		} `json:"program"`
		Nodes []struct {
			Kind                   uint64          `json:"kind"`
			NodeID                 protocol.NodeID `json:"node_id"`
			NodeDocumentCBOR       string          `json:"node_document_cbor"`
			NodeSignatureInput     string          `json:"node_signature_input"`
			PublisherNodeSignature string          `json:"publisher_node_signature"`
			MediaBlocks            []string        `json:"media_blocks"`
			MediaContainerCBOR     string          `json:"media_container_cbor"`
			PayloadHash            string          `json:"payload_hash"`
			Refs                   []vectorNodeRef `json:"refs"`
			SeedHash               string          `json:"seed_hash"`
			CBOR                   string          `json:"cbor"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(data, &vector); err != nil {
		t.Fatal(err)
	}
	signer, err := NewLocalNodeSignerFromSeed(mustHex(t, vector.Seed))
	if err != nil {
		t.Fatal(err)
	}
	nodeKey, err := protocol.NewPublicKey(mustHex(t, vector.Program.NodePublisherKey))
	if err != nil {
		t.Fatal(err)
	}
	channelKey, err := protocol.NewChannelPublicKey(mustHex(t, vector.Program.ChannelPublisherKey))
	if err != nil {
		t.Fatal(err)
	}
	salt, err := protocol.NewReleaseSalt(mustHex(t, vector.Program.ReleaseSalt))
	if err != nil {
		t.Fatal(err)
	}
	publishedAt, err := strconv.ParseUint(vector.Program.PublishedAtMS, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	programObject, err := program.BuildProgramObject(program.ProgramInfo{
		Name:                vector.Program.Name,
		PublishedAtMS:       publishedAt,
		NodePublisherKey:    nodeKey,
		Description:         vector.Program.Description,
		CoverMediaType:      vector.Program.CoverMediaType,
		CoverBytes:          mustHex(t, vector.Program.CoverBytes),
		ReleaseSalt:         salt,
		ChannelPublisherKey: channelKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(programObject.Bytes()) != vector.Program.CBOR || programObject.StreamID().Hex() != vector.Program.StreamID {
		t.Fatal("node fixture ProgramInfo differs from shared vector")
	}
	verifiedProgram, err := program.VerifyProgramObject(programObject.StreamID(), programObject.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	builder, err := NewNodeBuilder(programObject.StreamID(), signer)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range vector.Nodes {
		t.Run(strconv.FormatUint(uint64(expected.NodeID), 10), func(t *testing.T) {
			object := mustHex(t, expected.CBOR)
			var generated BuiltNode
			if expected.Kind == uint64(protocol.KindDataNode) {
				blocks := make([][]byte, len(expected.MediaBlocks))
				for index, blockHex := range expected.MediaBlocks {
					blocks[index] = mustHex(t, blockHex)
				}
				generated, err = builder.BuildNextData(context.Background(), blocks)
			} else {
				generated, err = builder.BuildEnd(context.Background())
			}
			if err != nil {
				t.Fatalf("generate node: %v", err)
			}
			if !bytes.Equal(generated.ObjectBytes(), object) {
				t.Fatal("Go-generated node differs from shared vector")
			}
			decoded, err := DecodeNode(object)
			if err != nil {
				t.Fatalf("decode node: %v", err)
			}
			for _, value := range []nodeAccessors{generated, decoded} {
				if uint64(value.Kind()) != expected.Kind || value.Document().NodeID != expected.NodeID {
					t.Fatalf("node identity mismatch: got kind=%d id=%d", value.Kind(), value.Document().NodeID)
				}
				signature := value.Signature()
				if hex.EncodeToString(value.DocumentBytes()) != expected.NodeDocumentCBOR ||
					hex.EncodeToString(signature[:]) != expected.PublisherNodeSignature {
					t.Fatal("node vector document or signature mismatch")
				}
				if hex.EncodeToString(value.MediaContainer()) != expected.MediaContainerCBOR || value.SeedHash().Hex() != expected.SeedHash {
					t.Fatal("node vector media container or Seed Hash mismatch")
				}
				if value.Document().PayloadHash.Hex() != expected.PayloadHash {
					t.Fatal("node vector payload hash mismatch")
				}
				if len(value.Document().Refs) != len(expected.Refs) {
					t.Fatal("node vector reference count mismatch")
				}
				for index, ref := range expected.Refs {
					actual := value.Document().Refs[index]
					if actual.NodeID != ref.NodeID || actual.SeedHash.Hex() != ref.SeedHash {
						t.Fatalf("node vector reference %d mismatch", index)
					}
				}
				if expected.Kind == uint64(protocol.KindDataNode) {
					blocks := make([][]byte, len(expected.MediaBlocks))
					for index, blockHex := range expected.MediaBlocks {
						blocks[index] = mustHex(t, blockHex)
					}
					if !reflect.DeepEqual(value.MediaBlocks(), blocks) {
						t.Fatal("node vector media block boundaries mismatch")
					}
				} else if value.MediaContainer() != nil || value.MediaBlocks() != nil {
					t.Fatal("END vector unexpectedly contains media")
				}
			}
			input, err := BuildNodeSignatureInput(decoded.Kind(), decoded.DocumentBytes())
			if err != nil || hex.EncodeToString(input) != expected.NodeSignatureInput {
				t.Fatalf("signature input mismatch: %v", err)
			}
			expectedSeedHash, err := protocol.ParseDigestHex(expected.SeedHash)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := VerifyNodeObject(object, expectedSeedHash, expected.NodeID, verifiedProgram); err != nil {
				t.Fatalf("verify node: %v", err)
			}
			if _, err := VerifyNodeObjectWithSeedHash(object, expectedSeedHash, expected.NodeID, verifiedProgram); err != nil {
				t.Fatalf("verify node with supplied Seed Hash: %v", err)
			}
		})
	}
}

type vectorNodeRef struct {
	NodeID   protocol.NodeID `json:"node_id"`
	SeedHash string          `json:"seed_hash"`
}

func testRefs(ids ...uint64) []NodeRef {
	refs := make([]NodeRef, len(ids))
	for index, id := range ids {
		refs[index] = NodeRef{NodeID: protocol.NodeID(id), SeedHash: protocol.Digest{byte(id), byte(id >> 8)}}
	}
	return refs
}

func testDescendingRefs(tail uint64, count int) []NodeRef {
	refs := make([]NodeRef, count)
	for index := range refs {
		id := tail - uint64(index)
		refs[index] = NodeRef{NodeID: protocol.NodeID(id), SeedHash: protocol.Digest{byte(id), byte(id >> 8)}}
	}
	return refs
}

func encodeUncheckedNode(kind protocol.Kind, document NodeDocument, signature protocol.Signature, mediaContainer []byte, outerLength int) []byte {
	encoder := cborcodec.NewEncoder(256 + len(mediaContainer))
	encoder.Array(outerLength)
	encoder.Uint(protocol.WireVersion)
	encoder.Uint(uint64(kind))
	encoder.Bytes(encodeDocument(document))
	encoder.Bytes(signature[:])
	if outerLength == protocol.DataNodeArrayLength {
		encoder.Bytes(mediaContainer)
	}
	return encoder.BytesCopy()
}

func mustHex(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}
