package program

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"testing"

	"github.com/bsv8/StreamSeed/protocol"
)

func testProgramInfo(t *testing.T) (ProgramInfo, ed25519.PrivateKey) {
	t.Helper()
	seed, err := hex.DecodeString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	if err != nil {
		t.Fatal(err)
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	publicKey, err := protocol.NewPublicKey(privateKey.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	cover := bytes.Repeat([]byte{0x11}, 32)
	coverHash, err := protocol.NewDigest(cover)
	if err != nil {
		t.Fatal(err)
	}
	saltBytes, _ := hex.DecodeString("ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221101")
	salt, err := protocol.NewReleaseSalt(saltBytes)
	if err != nil {
		t.Fatal(err)
	}
	return ProgramInfo{
		Name:               "Cafe\u0301 StreamSeed",
		PublishedAtMS:      18446744073709551614,
		PublisherPublicKey: publicKey,
		Description:        "中文简介",
		CoverSeedHash:      coverHash,
		ReleaseSalt:        salt,
	}, privateKey
}

func TestProgramBuildDecodeVerify(t *testing.T) {
	info, _ := testProgramInfo(t)
	built, err := BuildProgramObject(info)
	if err != nil {
		t.Fatal(err)
	}
	if built.Name != "Café StreamSeed" {
		t.Fatalf("NFC normalization failed: %q", built.Name)
	}
	decoded, err := DecodeProgramObject(built.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Name != built.Name || decoded.PublishedAtMS != info.PublishedAtMS {
		t.Fatalf("decoded program differs: %+v", decoded)
	}
	verified, err := VerifyProgramObject(built.StreamID, built.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !verified.StreamID().Equal(built.StreamID) {
		t.Fatal("verified stream ID differs")
	}
	mutated := built.BytesCopy()
	mutated[len(mutated)-1] ^= 1
	if _, err := VerifyProgramObject(built.StreamID, mutated); !protocol.IsCode(err, protocol.ErrorStreamIDMismatch) {
		t.Fatalf("expected stream mismatch before decode, got %v", err)
	}
}

func TestProgramRejectsNonCanonicalText(t *testing.T) {
	info, _ := testProgramInfo(t)
	info.Name = "Cafe\u0301"
	encoded, err := EncodeProgramInfo(info)
	if err != nil {
		t.Fatal(err)
	}
	// The encoder normalizes. A hand-created non-NFC object is rejected by the decoder.
	encoded = bytes.Replace(encoded, []byte{0x65, 'C', 'a', 'f', 0xc3, 0xa9}, []byte{0x66, 'C', 'a', 'f', 'e', 0xcc, 0x81}, 1)
	if _, err := DecodeProgramObject(encoded); !protocol.IsCode(err, protocol.ErrorNonCanonicalText) {
		t.Fatalf("expected non-canonical text, got %v", err)
	}
}

func TestSharedProgramVector(t *testing.T) {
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
	}
	if err := json.Unmarshal(data, &vector); err != nil {
		t.Fatal(err)
	}
	seed, _ := hex.DecodeString(vector.Seed)
	privateKey := ed25519.NewKeyFromSeed(seed)
	publicKey, _ := protocol.NewPublicKey(privateKey.Public().(ed25519.PublicKey))
	cover, _ := protocol.NewDigest(mustHex(t, vector.Program.CoverSeedHash))
	salt, err := protocol.NewReleaseSalt(mustHex(t, vector.Program.ReleaseSalt))
	if err != nil {
		t.Fatal(err)
	}
	var publishedAt uint64
	if _, err := fmt.Sscan(vector.Program.PublishedAtMS, &publishedAt); err != nil {
		t.Fatal(err)
	}
	object, err := BuildProgramObject(ProgramInfo{
		Name: vector.Program.Name, PublishedAtMS: publishedAt, PublisherPublicKey: publicKey,
		Description: vector.Program.Description, CoverSeedHash: cover, ReleaseSalt: salt,
	})
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(object.Bytes()) != vector.Program.CBOR || object.StreamID.Hex() != vector.Program.StreamID {
		t.Fatalf("shared ProgramInfo vector mismatch: cbor=%s stream=%s", hex.EncodeToString(object.Bytes()), object.StreamID.Hex())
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

func TestResolveProgramChecksHashSizeAndCancellation(t *testing.T) {
	info, _ := testProgramInfo(t)
	built, err := BuildProgramObject(info)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := ResolveProgram(context.Background(), built.StreamID, func(_ context.Context, _ protocol.Digest) ([]byte, error) {
		return built.BytesCopy(), nil
	})
	if err != nil || !resolved.StreamID().Equal(built.StreamID) {
		t.Fatalf("resolve failed: %v", err)
	}
	if _, err := ResolveProgram(context.Background(), built.StreamID, func(_ context.Context, _ protocol.Digest) ([]byte, error) {
		value := built.BytesCopy()
		value[len(value)-1] ^= 1
		return value, nil
	}); !protocol.IsCode(err, protocol.ErrorStreamIDMismatch) {
		t.Fatalf("expected resolver hash mismatch, got %v", err)
	}
	tooLarge := bytes.Repeat([]byte{0}, protocol.MaxProgramObjectSize+1)
	if _, err := ResolveProgram(context.Background(), built.StreamID, func(_ context.Context, _ protocol.Digest) ([]byte, error) {
		return tooLarge, nil
	}); !protocol.IsCode(err, protocol.ErrorFieldTooLarge) {
		t.Fatalf("expected resolver size error, got %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ResolveProgram(ctx, built.StreamID, func(_ context.Context, _ protocol.Digest) ([]byte, error) {
		t.Fatal("cancelled resolver called getter")
		return nil, nil
	}); !protocol.IsCode(err, protocol.ErrorCancelled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
}

func TestResolveProgramReaderBoundsInputBeforeVerification(t *testing.T) {
	info, _ := testProgramInfo(t)
	built, err := BuildProgramObject(info)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := ResolveProgramReader(context.Background(), built.StreamID, func(context.Context, protocol.Digest) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(built.Bytes())), nil
	}, len(built.Bytes()))
	if err != nil || !resolved.StreamID().Equal(built.StreamID) {
		t.Fatalf("stream resolver failed: %v", err)
	}
	if _, err := ResolveProgramReader(context.Background(), built.StreamID, func(context.Context, protocol.Digest) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(bytes.Repeat([]byte{0}, protocol.MaxProgramObjectSize+1))), nil
	}, protocol.MaxProgramObjectSize); !protocol.IsCode(err, protocol.ErrorFieldTooLarge) {
		t.Fatalf("expected bounded reader size error, got %v", err)
	}
}
