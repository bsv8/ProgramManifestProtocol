package wire

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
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
	cover, _ := protocol.NewDigest(make([]byte, 32))
	salt := make([]byte, 32)
	salt[0] = 1
	releaseSalt, _ := protocol.NewReleaseSalt(salt)
	object, err := program.BuildProgramObject(program.ProgramInfo{
		Name: "wire", PublishedAtMS: 0, PublisherPublicKey: signer.PublicKey(),
		Description: "", CoverSeedHash: cover, ReleaseSalt: releaseSalt,
	})
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := Parse(object.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if artifact.Kind != protocol.KindProgramInfo {
		t.Fatalf("unexpected artifact kind %d", artifact.Kind)
	}
	if _, ok := artifact.Value().(program.DecodedProgram); !ok {
		t.Fatalf("unexpected typed value %T", artifact.Value())
	}
	if _, err := ParseAs(object.Bytes(), protocol.KindDataNode); !protocol.IsCode(err, protocol.ErrorUnsupportedKind) {
		t.Fatalf("expected ParseAs kind error, got %v", err)
	}

	builder, _ := node.NewNodeBuilder(object.StreamID, signer)
	built, err := builder.BuildNextData(context.Background(), []byte("wire"))
	if err != nil {
		t.Fatal(err)
	}
	nodeArtifact, err := Parse(built.ObjectBytes())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := nodeArtifact.Value().(node.DecodedNode); !ok {
		t.Fatalf("unexpected node typed value %T", nodeArtifact.Value())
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
