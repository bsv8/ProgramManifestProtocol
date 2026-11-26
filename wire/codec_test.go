package wire

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/bsv8/StreamSeed/node"
	"github.com/bsv8/StreamSeed/program"
	"github.com/bsv8/StreamSeed/protocol"
)

func TestParseRoutesTypedValues(t *testing.T) {
	seed := make([]byte, 32)
	seed[0] = 1
	signer, err := node.NewLocalNodeSignerFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	channelKey, err := protocol.NewChannelPublicKey(mustHex(t, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"))
	if err != nil {
		t.Fatal(err)
	}
	salt := make([]byte, 32)
	salt[0] = 1
	releaseSalt, err := protocol.NewReleaseSalt(salt)
	if err != nil {
		t.Fatal(err)
	}
	cover := []byte{0xff, 0xd8, 0xff, 0xd9}
	object, err := program.BuildProgramObject(program.ProgramInfo{
		Name:                "wire",
		PublishedAtMS:       0,
		NodePublisherKey:    signer.PublicKey(),
		Description:         "",
		CoverMediaType:      "image/jpeg",
		CoverBytes:          cover,
		ReleaseSalt:         releaseSalt,
		ChannelPublisherKey: channelKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := Parse(object.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if artifact.Kind != protocol.KindProgramInfo || artifact.Version != protocol.WireVersion {
		t.Fatalf("unexpected artifact kind/version: %d/%d", artifact.Kind, artifact.Version)
	}
	decodedProgram, ok := artifact.Value().(program.DecodedProgram)
	if !ok {
		t.Fatalf("unexpected typed value %T", artifact.Value())
	}
	info := decodedProgram.Info()
	if info.Name != "wire" || info.CoverMediaType != "image/jpeg" || !bytes.Equal(info.CoverBytes, cover) ||
		!info.ChannelPublisherKey.Equal(channelKey) {
		t.Fatalf("routed ProgramInfo fields differ: %+v", info)
	}
	if _, err := ParseAs(object.Bytes(), protocol.KindDataNode); !protocol.IsCode(err, protocol.ErrorUnsupportedKind) {
		t.Fatalf("expected ParseAs kind error, got %v", err)
	}
	raw := artifact.Raw()
	raw[0] ^= 0xff
	if !bytes.Equal(artifact.Raw(), object.Bytes()) || !bytes.Equal(artifact.BytesCopy(), object.Bytes()) {
		t.Fatal("Artifact raw bytes getter retained caller mutation")
	}

	builder, err := node.NewNodeBuilder(object.StreamID(), signer)
	if err != nil {
		t.Fatal(err)
	}
	blocks := [][]byte{[]byte("wire"), {0x00, 0xff}}
	built, err := builder.BuildNextData(context.Background(), blocks)
	if err != nil {
		t.Fatal(err)
	}
	nodeArtifact, err := ParseAs(built.ObjectBytes(), protocol.KindDataNode)
	if err != nil {
		t.Fatal(err)
	}
	decodedNode, ok := nodeArtifact.Value().(node.DecodedNode)
	if !ok {
		t.Fatalf("unexpected node typed value %T", nodeArtifact.Value())
	}
	if decodedNode.Kind() != protocol.KindDataNode || !reflect.DeepEqual(decodedNode.MediaBlocks(), blocks) {
		t.Fatal("routed DATA node media blocks differ")
	}
	container := decodedNode.MediaContainer()
	if uint64(len(container)) != decodedNode.Document().PayloadSize {
		t.Fatal("routed DATA node media container size differs")
	}

	end, err := builder.BuildEnd(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	endArtifact, err := ParseAs(end.ObjectBytes(), protocol.KindEndNode)
	if err != nil {
		t.Fatal(err)
	}
	decodedEnd, ok := endArtifact.Value().(node.DecodedNode)
	if !ok {
		t.Fatalf("unexpected END typed value %T", endArtifact.Value())
	}
	if decodedEnd.Kind() != protocol.KindEndNode || decodedEnd.MediaContainer() != nil || decodedEnd.MediaBlocks() != nil {
		t.Fatal("routed END node structure differs")
	}
}

func TestSharedInvalidVectors(t *testing.T) {
	data, err := os.ReadFile("../testdata/v1/invalid-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Name string `json:"name"`
		Code string `json:"code"`
		Hex  string `json:"hex"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, vector := range vectors {
		object, err := hex.DecodeString(vector.Hex)
		if err != nil {
			t.Fatal(err)
		}
		_, err = Parse(object)
		if protocol.CodeOf(err) != protocol.ErrorCode(vector.Code) {
			t.Errorf("%s: expected %s, got %v", vector.Name, vector.Code, err)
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
