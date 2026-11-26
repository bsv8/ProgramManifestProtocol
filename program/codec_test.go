package program

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/bsv8/StreamSeed/protocol"
)

func testProgramInfo(t *testing.T) ProgramInfo {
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
	channelKey, err := protocol.NewChannelPublicKey(mustHex(t, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"))
	if err != nil {
		t.Fatal(err)
	}
	salt, err := protocol.NewReleaseSalt(mustHex(t, "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221101"))
	if err != nil {
		t.Fatal(err)
	}
	return ProgramInfo{
		Name:                "Cafe\u0301 StreamSeed",
		PublishedAtMS:       18446744073709551614,
		NodePublisherKey:    publicKey,
		Description:         "中文简介",
		CoverMediaType:      "image/jpeg",
		CoverBytes:          append([]byte(nil), mustHex(t, "ffd8ffe000104a46494600010100000100010000ffd9")...),
		ReleaseSalt:         salt,
		ChannelPublisherKey: channelKey,
	}
}

func TestProgramBuildDecodeVerify(t *testing.T) {
	info := testProgramInfo(t)
	built, err := BuildProgramObject(info)
	if err != nil {
		t.Fatal(err)
	}
	builtInfo := built.Info()
	if builtInfo.Name != "Café StreamSeed" {
		t.Fatalf("NFC normalization failed: %q", builtInfo.Name)
	}
	if builtInfo.PublishedAtMS != info.PublishedAtMS || !builtInfo.NodePublisherKey.Equal(info.NodePublisherKey) {
		t.Fatalf("built program metadata differs: %+v", builtInfo)
	}
	if !bytes.Equal(builtInfo.CoverBytes, info.CoverBytes) || !builtInfo.ChannelPublisherKey.Equal(info.ChannelPublisherKey) {
		t.Fatal("built program cover or channel key differs")
	}

	decoded, err := DecodeProgramObject(built.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	decodedInfo := decoded.Info()
	if decodedInfo.Name != builtInfo.Name || decodedInfo.PublishedAtMS != builtInfo.PublishedAtMS ||
		!bytes.Equal(decodedInfo.CoverBytes, builtInfo.CoverBytes) ||
		!decodedInfo.ChannelPublisherKey.Equal(builtInfo.ChannelPublisherKey) {
		t.Fatalf("decoded program differs: %+v", decodedInfo)
	}

	verified, err := VerifyProgramObject(built.StreamID(), built.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !verified.StreamID().Equal(built.StreamID()) || !verified.ProgramInfo().NodePublisherKey.Equal(info.NodePublisherKey) {
		t.Fatal("verified program differs")
	}
	seedHash, err := protocol.MasterSeedHash(built.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	ordinaryHash := sha256.Sum256(built.Bytes())
	if !seedHash.Equal(protocol.Digest(built.StreamID())) {
		t.Fatal("stream ID is not the ProgramInfo MasterSeed Seed Hash")
	}
	if seedHash.Equal(protocol.Digest(ordinaryHash)) {
		t.Fatal("MasterSeed Seed Hash unexpectedly equals ordinary SHA-256")
	}

	mutated := built.Bytes()
	mutated[len(mutated)-1] ^= 1
	if _, err := VerifyProgramObject(built.StreamID(), mutated); !protocol.IsCode(err, protocol.ErrorStreamIDMismatch) {
		t.Fatalf("expected stream mismatch before decode, got %v", err)
	}
}

func TestProgramInfoAndBytesReturnDeepCopies(t *testing.T) {
	info := testProgramInfo(t)
	built, err := BuildProgramObject(info)
	if err != nil {
		t.Fatal(err)
	}
	originalBytes := built.Bytes()
	originalCover := append([]byte(nil), built.Info().CoverBytes...)

	info.CoverBytes[0] ^= 0xff
	info.ChannelPublisherKey[0] ^= 0xff
	fromInfo := built.Info()
	fromInfo.CoverBytes[0] ^= 0xff
	fromBytes := built.Bytes()
	fromBytes[0] ^= 0xff

	freshInfo := built.Info()
	if !bytes.Equal(freshInfo.CoverBytes, originalCover) {
		t.Fatal("ProgramObject.Info retained caller mutation")
	}
	if !bytes.Equal(built.Bytes(), originalBytes) {
		t.Fatal("ProgramObject.Bytes retained caller mutation")
	}
	if freshInfo.ChannelPublisherKey != testProgramInfo(t).ChannelPublisherKey {
		t.Fatal("ProgramObject retained caller channel key mutation")
	}

	decoded, err := DecodeProgramObject(originalBytes)
	if err != nil {
		t.Fatal(err)
	}
	decodedInfo := decoded.Info()
	decodedInfo.CoverBytes[0] ^= 0xff
	decodedObjectBytes := decoded.ObjectBytes()
	decodedObjectBytes[0] ^= 0xff
	if !bytes.Equal(decoded.Info().CoverBytes, originalCover) || !bytes.Equal(decoded.ObjectBytes(), originalBytes) {
		t.Fatal("DecodedProgram getter retained caller mutation")
	}

	verified, err := VerifyProgramObject(built.StreamID(), originalBytes)
	if err != nil {
		t.Fatal(err)
	}
	verifiedInfo := verified.ProgramInfo()
	verifiedInfo.CoverBytes[0] ^= 0xff
	verifiedObjectBytes := verified.ObjectBytes()
	verifiedObjectBytes[0] ^= 0xff
	if !bytes.Equal(verified.ProgramInfo().CoverBytes, originalCover) || !bytes.Equal(verified.ObjectBytes(), originalBytes) {
		t.Fatal("VerifiedProgram getter retained caller mutation")
	}
}

func TestProgramRejectsNonCanonicalText(t *testing.T) {
	info := testProgramInfo(t)
	info.Name = "Cafe\u0301"
	// encodeProgramInfo is the single wire encoder; bypassing the public
	// constructor's NFC normalization creates the malformed decoder input.
	encoded := encodeProgramInfo(info)
	if _, err := DecodeProgramObject(encoded); !protocol.IsCode(err, protocol.ErrorNonCanonicalText) {
		t.Fatalf("expected non-canonical text, got %v", err)
	}
}

func TestProgramCoverAndKeyValidation(t *testing.T) {
	info := testProgramInfo(t)
	for _, mediaType := range []string{"", "image/gif", "video/mp4", "IMAGE/JPEG"} {
		candidate := info
		candidate.CoverMediaType = mediaType
		if _, err := BuildProgramObject(candidate); !protocol.IsCode(err, protocol.ErrorUnsupportedMediaType) {
			t.Errorf("cover media type %q: expected unsupported media type, got %v", mediaType, err)
		}
	}

	candidate := info
	candidate.CoverBytes = bytes.Repeat([]byte{0x42}, protocol.MaxCoverBytes)
	if _, err := EncodeProgramInfo(candidate); err != nil {
		t.Fatalf("maximum-size cover rejected: %v", err)
	}
	candidate.CoverBytes = bytes.Repeat([]byte{0x42}, protocol.MaxCoverBytes+1)
	if _, err := EncodeProgramInfo(candidate); !protocol.IsCode(err, protocol.ErrorFieldTooLarge) {
		t.Fatalf("oversized cover: expected field too large, got %v", err)
	}

	candidate = info
	candidate.NodePublisherKey = protocol.PublicKey{}
	if _, err := BuildProgramObject(candidate); !protocol.IsCode(err, protocol.ErrorInvalidPublicKey) {
		t.Fatalf("invalid node key: expected invalid public key, got %v", err)
	}
	candidate = info
	candidate.ChannelPublisherKey = protocol.ChannelPublicKey{}
	if _, err := BuildProgramObject(candidate); !protocol.IsCode(err, protocol.ErrorInvalidPublicKey) {
		t.Fatalf("invalid channel key: expected invalid public key, got %v", err)
	}
	candidate = info
	candidate.ReleaseSalt = protocol.ReleaseSalt{}
	if _, err := BuildProgramObject(candidate); !protocol.IsCode(err, protocol.ErrorInvalidLength) {
		t.Fatalf("zero salt: expected invalid length, got %v", err)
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
	}
	if err := json.Unmarshal(data, &vector); err != nil {
		t.Fatal(err)
	}
	seed := mustHex(t, vector.Seed)
	privateKey := ed25519.NewKeyFromSeed(seed)
	publicKey, err := protocol.NewPublicKey(privateKey.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if publicKey.Hex() != vector.Program.NodePublisherKey {
		t.Fatalf("vector node key mismatch: got %s", publicKey.Hex())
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
	object, err := BuildProgramObject(ProgramInfo{
		Name:                vector.Program.Name,
		PublishedAtMS:       publishedAt,
		NodePublisherKey:    publicKey,
		Description:         vector.Program.Description,
		CoverMediaType:      vector.Program.CoverMediaType,
		CoverBytes:          mustHex(t, vector.Program.CoverBytes),
		ReleaseSalt:         salt,
		ChannelPublisherKey: channelKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(object.Bytes()) != vector.Program.CBOR || object.StreamID().Hex() != vector.Program.StreamID {
		t.Fatalf("shared ProgramInfo vector mismatch: cbor=%s stream=%s", hex.EncodeToString(object.Bytes()), object.StreamID().Hex())
	}
	decoded, err := DecodeProgramObject(mustHex(t, vector.Program.CBOR))
	if err != nil {
		t.Fatal(err)
	}
	decodedInfo := decoded.Info()
	if decodedInfo.CoverMediaType != vector.Program.CoverMediaType ||
		hex.EncodeToString(decodedInfo.CoverBytes) != vector.Program.CoverBytes ||
		decodedInfo.ChannelPublisherKey.Hex() != vector.Program.ChannelPublisherKey {
		t.Fatal("shared ProgramInfo decoded cover or channel key differs")
	}
	if _, err := VerifyProgramObject(object.StreamID(), mustHex(t, vector.Program.CBOR)); err != nil {
		t.Fatalf("shared ProgramInfo verification failed: %v", err)
	}
}

func TestResolveProgramChecksHashSizeAndCancellation(t *testing.T) {
	info := testProgramInfo(t)
	built, err := BuildProgramObject(info)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := ResolveProgram(context.Background(), built.StreamID(), func(_ context.Context, id protocol.Digest) ([]byte, error) {
		if !id.Equal(protocol.Digest(built.StreamID())) {
			t.Fatalf("resolver requested unexpected hash %s", id.Hex())
		}
		return built.Bytes(), nil
	})
	if err != nil || !resolved.StreamID().Equal(built.StreamID()) {
		t.Fatalf("resolve failed: %v", err)
	}
	if _, err := ResolveProgram(context.Background(), built.StreamID(), func(_ context.Context, _ protocol.Digest) ([]byte, error) {
		value := built.Bytes()
		value[len(value)-1] ^= 1
		return value, nil
	}); !protocol.IsCode(err, protocol.ErrorStreamIDMismatch) {
		t.Fatalf("expected resolver hash mismatch, got %v", err)
	}
	tooLarge := bytes.Repeat([]byte{0}, protocol.MaxProgramObjectSize+1)
	if _, err := ResolveProgram(context.Background(), built.StreamID(), func(_ context.Context, _ protocol.Digest) ([]byte, error) {
		return tooLarge, nil
	}); !protocol.IsCode(err, protocol.ErrorFieldTooLarge) {
		t.Fatalf("expected resolver size error, got %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ResolveProgram(ctx, built.StreamID(), func(_ context.Context, _ protocol.Digest) ([]byte, error) {
		t.Fatal("cancelled resolver called getter")
		return nil, nil
	}); !protocol.IsCode(err, protocol.ErrorCancelled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
}

func TestResolveProgramReaderBoundsInputBeforeVerification(t *testing.T) {
	info := testProgramInfo(t)
	built, err := BuildProgramObject(info)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := ResolveProgramReader(context.Background(), built.StreamID(), func(_ context.Context, id protocol.Digest) (io.ReadCloser, error) {
		if !id.Equal(protocol.Digest(built.StreamID())) {
			t.Fatalf("reader resolver requested unexpected hash %s", id.Hex())
		}
		return io.NopCloser(bytes.NewReader(built.Bytes())), nil
	}, len(built.Bytes()))
	if err != nil || !resolved.StreamID().Equal(built.StreamID()) {
		t.Fatalf("stream resolver failed: %v", err)
	}
	if _, err := ResolveProgramReader(context.Background(), built.StreamID(), func(context.Context, protocol.Digest) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(bytes.Repeat([]byte{0}, protocol.MaxProgramObjectSize+1))), nil
	}, protocol.MaxProgramObjectSize); !protocol.IsCode(err, protocol.ErrorFieldTooLarge) {
		t.Fatalf("expected bounded reader size error, got %v", err)
	}
}

func TestProgramInfoRejectsInvalidTextBeforeHashing(t *testing.T) {
	info := testProgramInfo(t)
	info.Name = strings.Repeat("x", protocol.MaxNameBytes+1)
	if _, err := BuildProgramObject(info); !protocol.IsCode(err, protocol.ErrorInvalidLength) {
		t.Fatalf("expected oversized name rejection, got %v", err)
	}
	info = testProgramInfo(t)
	info.Description = string([]byte{0xff})
	if _, err := BuildProgramObject(info); !protocol.IsCode(err, protocol.ErrorInvalidUTF8) {
		t.Fatalf("expected invalid UTF-8 rejection, got %v", err)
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

func parsePublishedAt(t *testing.T, value string) uint64 {
	t.Helper()
	parsed, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		t.Fatal(fmt.Errorf("parse published_at_ms: %w", err))
	}
	return parsed
}
