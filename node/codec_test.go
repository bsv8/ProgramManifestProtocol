package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/bsv8/StreamSeed/program"
	"github.com/bsv8/StreamSeed/protocol"
)

func testSigner(t *testing.T) (*LocalNodeSigner, program.VerifiedProgram) {
	t.Helper()
	seed, _ := hex.DecodeString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	signer, err := NewLocalNodeSignerFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	saltBytes, _ := hex.DecodeString("ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221101")
	salt, _ := protocol.NewReleaseSalt(saltBytes)
	cover, _ := protocol.NewDigest(bytes.Repeat([]byte{0x11}, 32))
	info := program.ProgramInfo{
		Name:               "StreamSeed",
		PublishedAtMS:      1,
		PublisherPublicKey: signer.PublicKey(),
		Description:        "",
		CoverSeedHash:      cover,
		ReleaseSalt:        salt,
	}
	object, err := program.BuildProgramObject(info)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := program.VerifyProgramObject(object.StreamID, object.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return signer, verified
}

func TestBuildDecodeVerifyNodes(t *testing.T) {
	signer, verified := testSigner(t)
	var streamID = verified.StreamID()
	builder, err := NewNodeBuilder(streamID, signer)
	if err != nil {
		t.Fatal(err)
	}
	first, err := builder.BuildNextData(context.Background(), []byte("node zero"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := builder.BuildNextData(context.Background(), []byte("node one"))
	if err != nil {
		t.Fatal(err)
	}
	if first.Document.NodeID != 0 || second.Document.NodeID != 1 || builder.CurrentNodeID() != 2 {
		t.Fatalf("unexpected node sequence: %d, %d, next %d", first.Document.NodeID, second.Document.NodeID, builder.CurrentNodeID())
	}
	verifiedNode, err := VerifyNode(second.ObjectBytes(), streamID, verified)
	if err != nil {
		t.Fatal(err)
	}
	if string(verifiedNode.Payload()) != "node one" {
		t.Fatalf("unexpected payload %q", verifiedNode.Payload())
	}
	end, err := builder.BuildEnd(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if end.Kind != protocol.KindEndNode || !builder.IsSealed() {
		t.Fatal("builder did not seal after END")
	}
	if _, err := builder.BuildNextData(context.Background(), []byte("after")); !protocol.IsCode(err, protocol.ErrorInvalidNodeSequence) {
		t.Fatalf("expected sealed error, got %v", err)
	}
	if _, err := DecodeNode(append(end.ObjectBytes(), 0)); !protocol.IsCode(err, protocol.ErrorTrailingData) {
		t.Fatalf("expected trailing data, got %v", err)
	}
}

func TestVerifyNodeRejectsCallerCreatedVerifiedProgram(t *testing.T) {
	signer, verified := testSigner(t)
	built, err := BuildDataNode(context.Background(), NodeFields{
		StreamID:           verified.StreamID(),
		NodeID:             0,
		PublisherPublicKey: signer.PublicKey(),
	}, []byte("trusted payload"), signer)
	if err != nil {
		t.Fatal(err)
	}
	var forged program.VerifiedProgram
	if _, err := VerifyNode(built.ObjectBytes(), verified.StreamID(), forged); !protocol.IsCode(err, protocol.ErrorInvalidVerifiedProgram) {
		t.Fatalf("expected forged VerifiedProgram rejection, got %v", err)
	}
}

func TestNodeBuilderFailureDoesNotSkip(t *testing.T) {
	signer, verified := testSigner(t)
	builder, err := NewNodeBuilder(verified.StreamID(), signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := builder.BuildNextData(context.Background(), nil); !protocol.IsCode(err, protocol.ErrorInvalidLength) {
		t.Fatalf("expected payload error, got %v", err)
	}
	if builder.CurrentNodeID() != 0 {
		t.Fatalf("failed build advanced node ID to %d", builder.CurrentNodeID())
	}
}

func TestNodeBuilderAllowsMaxUint64ThenOverflows(t *testing.T) {
	signer, verified := testSigner(t)
	builder, err := NewNodeBuilder(verified.StreamID(), signer, protocol.NodeID(^uint64(0)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := builder.BuildEnd(context.Background()); err != nil {
		t.Fatalf("max uint64 END should be constructible: %v", err)
	}
	if _, err := builder.BuildEnd(context.Background()); !protocol.IsCode(err, protocol.ErrorInvalidNodeSequence) {
		t.Fatalf("expected sealed error after max END, got %v", err)
	}

	builder, err = NewNodeBuilder(verified.StreamID(), signer, protocol.NodeID(^uint64(0)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := builder.BuildNextData(context.Background(), []byte("max")); err != nil {
		t.Fatalf("max uint64 DATA should be constructible: %v", err)
	}
	if _, err := builder.BuildNextData(context.Background(), []byte("overflow")); !protocol.IsCode(err, protocol.ErrorNodeIDOverflow) {
		t.Fatalf("expected node ID overflow after max DATA, got %v", err)
	}
}

func TestLocalSignerUsesRFCKey(t *testing.T) {
	seed, _ := hex.DecodeString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	signer, err := NewLocalNodeSignerFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	expected, _ := hex.DecodeString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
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
			Name               string `json:"name"`
			PublishedAtMS      string `json:"published_at_ms"`
			PublisherPublicKey string `json:"publisher_public_key"`
			Description        string `json:"description"`
			CoverSeedHash      string `json:"cover_seed_hash"`
			ReleaseSalt        string `json:"release_salt"`
			CBOR               string `json:"cbor"`
			StreamID           string `json:"stream_id"`
		} `json:"program"`
		Nodes []struct {
			Kind                   uint64 `json:"kind"`
			NodeID                 string `json:"node_id"`
			NodeDocumentCBOR       string `json:"node_document_cbor"`
			NodeSignatureInput     string `json:"node_signature_input"`
			PublisherNodeSignature string `json:"publisher_node_signature"`
			Payload                string `json:"payload"`
			CBOR                   string `json:"cbor"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(data, &vector); err != nil {
		t.Fatal(err)
	}
	seed, _ := hex.DecodeString(vector.Seed)
	signer, err := NewLocalNodeSignerFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	cover, _ := protocol.NewDigest(mustHex(t, vector.Program.CoverSeedHash))
	salt, _ := protocol.NewReleaseSalt(mustHex(t, vector.Program.ReleaseSalt))
	var publishedAt uint64
	if _, err := fmt.Sscan(vector.Program.PublishedAtMS, &publishedAt); err != nil {
		t.Fatal(err)
	}
	programObject, err := program.BuildProgramObject(program.ProgramInfo{
		Name: vector.Program.Name, PublishedAtMS: publishedAt, PublisherPublicKey: signer.PublicKey(),
		Description: vector.Program.Description, CoverSeedHash: cover, ReleaseSalt: salt,
	})
	if err != nil {
		t.Fatal(err)
	}
	verifiedProgram, err := program.VerifyProgramObject(programObject.StreamID, programObject.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	builder, err := NewNodeBuilder(programObject.StreamID, signer)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range vector.Nodes {
		object := mustHex(t, expected.CBOR)
		var generated BuiltNode
		if expected.Kind == uint64(protocol.KindDataNode) {
			generated, err = builder.BuildNextData(context.Background(), mustHex(t, expected.Payload))
		} else {
			generated, err = builder.BuildEnd(context.Background())
		}
		if err != nil {
			t.Fatalf("generate node %s: %v", expected.NodeID, err)
		}
		if !bytes.Equal(generated.ObjectBytes(), object) {
			t.Fatalf("Go-generated node differs from shared vector for %s", expected.NodeID)
		}
		decoded, err := DecodeNode(object)
		if err != nil {
			t.Fatalf("decode node %s: %v", expected.NodeID, err)
		}
		if uint64(decoded.Kind) != expected.Kind || fmt.Sprint(decoded.Document.NodeID) != expected.NodeID {
			t.Fatalf("node identity mismatch: got kind=%d id=%d", decoded.Kind, decoded.Document.NodeID)
		}
		if hex.EncodeToString(decoded.DocumentBytes()) != expected.NodeDocumentCBOR || hex.EncodeToString(decoded.Signature[:]) != expected.PublisherNodeSignature {
			t.Fatalf("node vector fields mismatch for %s", expected.NodeID)
		}
		input, err := BuildNodeSignatureInput(decoded.Kind, decoded.DocumentBytes())
		if err != nil || hex.EncodeToString(input) != expected.NodeSignatureInput {
			t.Fatalf("signature input mismatch for %s: %v", expected.NodeID, err)
		}
		if _, err := VerifyNode(object, programObject.StreamID, verifiedProgram); err != nil {
			t.Fatalf("verify node %s: %v", expected.NodeID, err)
		}
	}
}

func mustHex(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}
