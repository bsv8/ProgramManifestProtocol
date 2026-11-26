// Command interop-go 是 Go↔TypeScript V1 互操作门禁使用的 stdin/stdout runner。
// 输入输出均为一行 JSON；二进制字段使用小写 hex，Node ID 使用十进制字符串。
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"

	"github.com/bsv8/StreamSeed/control"
	"github.com/bsv8/StreamSeed/node"
	"github.com/bsv8/StreamSeed/program"
	"github.com/bsv8/StreamSeed/protocol"
	"github.com/bsv8/StreamSeed/wire"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

type request struct {
	Op             string   `json:"op"`
	DataHex        string   `json:"data_hex,omitempty"`
	ProgramCBOR    string   `json:"program_cbor,omitempty"`
	StreamID       string   `json:"stream_id,omitempty"`
	Nodes          []string `json:"nodes,omitempty"`
	NodeIDs        []string `json:"node_ids,omitempty"`
	NodeSeedHashes []string `json:"node_seed_hashes,omitempty"`
	NodeCBOR       string   `json:"node_cbor,omitempty"`
	MaxBytes       int      `json:"max_bytes,omitempty"`
	ControlCBOR    string   `json:"control_cbor,omitempty"`
	ControlKind    uint64   `json:"control_kind,omitempty"`
	RemoteKey      string   `json:"remote_key,omitempty"`
}

type response struct {
	OK                     bool      `json:"ok,omitempty"`
	Code                   string    `json:"code,omitempty"`
	ProgramCBOR            string    `json:"program_cbor,omitempty"`
	StreamID               string    `json:"stream_id,omitempty"`
	Nodes                  []string  `json:"nodes,omitempty"`
	NodeIDs                []string  `json:"node_ids,omitempty"`
	NodeSeedHashes         []string  `json:"node_seed_hashes,omitempty"`
	Kind                   uint64    `json:"kind,omitempty"`
	SeedHash               string    `json:"seed_hash,omitempty"`
	NodeDocumentCBOR       string    `json:"node_document_cbor,omitempty"`
	NodeSignatureInput     string    `json:"node_signature_input,omitempty"`
	PublisherNodeSignature string    `json:"publisher_node_signature,omitempty"`
	MediaContainerCBOR     string    `json:"media_container_cbor,omitempty"`
	PayloadHash            string    `json:"payload_hash,omitempty"`
	Refs                   []refJSON `json:"refs,omitempty"`
	ControlMessages        []string  `json:"control_messages,omitempty"`
	ControlCBOR            string    `json:"control_cbor,omitempty"`
	ControlBodyCBOR        string    `json:"control_body_cbor,omitempty"`
	ControlSignatureInput  string    `json:"control_signature_input,omitempty"`
	ControlSignature       string    `json:"control_signature,omitempty"`
	ControlRemoteKey       string    `json:"control_remote_key,omitempty"`
}

type refJSON struct {
	NodeID   string `json:"node_id"`
	SeedHash string `json:"seed_hash"`
}

type vector struct {
	Seed    string `json:"seed"`
	Program struct {
		Name                string `json:"name"`
		PublishedAtMS       string `json:"published_at_ms"`
		Description         string `json:"description"`
		CoverMediaType      string `json:"cover_media_type"`
		CoverBytes          string `json:"cover_bytes"`
		ReleaseSalt         string `json:"release_salt"`
		ChannelPublisherKey string `json:"channel_publisher_key"`
	} `json:"program"`
	Nodes []struct {
		Kind        uint64   `json:"kind"`
		MediaBlocks []string `json:"media_blocks"`
	} `json:"nodes"`
}

func main() {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 1024), 64*1024*1024)
	encoder := json.NewEncoder(os.Stdout)
	for scanner.Scan() {
		var input request
		if err := json.Unmarshal(scanner.Bytes(), &input); err != nil {
			_ = encoder.Encode(response{Code: string(protocol.ErrorInvalidCBOR)})
			continue
		}
		output, err := handle(input)
		if err != nil {
			_ = encoder.Encode(response{Code: runnerErrorCode(err)})
			continue
		}
		output.OK = true
		_ = encoder.Encode(output)
	}
}

func handle(input request) (response, error) {
	switch input.Op {
	case "fixture":
		return generateFixture()
	case "verify":
		return response{}, verifyFixture(input)
	case "resolver":
		return response{}, resolveFixture(input, false)
	case "resolver_reader":
		return response{}, resolveFixture(input, true)
	case "router":
		return routeFixture(input)
	case "seed_hash":
		object, err := hex.DecodeString(input.DataHex)
		if err != nil {
			return response{}, protocol.NewError(protocol.ErrorInvalidHashEncoding, err)
		}
		digest, err := protocol.MasterSeedHash(object)
		if err != nil {
			return response{}, err
		}
		return response{SeedHash: digest.Hex()}, nil
	case "inspect":
		return inspectFixture(input)
	case "control_fixture":
		return controlFixture()
	case "control_verify":
		return response{}, controlVerify(input)
	case "control_inspect":
		return controlInspect(input)
	default:
		return response{}, protocol.NewError(protocol.ErrorInvalidLength, fmt.Errorf("unknown runner op %q", input.Op))
	}
}

func generateFixture() (response, error) {
	fixture, err := loadVector()
	if err != nil {
		return response{}, err
	}
	seed, err := hex.DecodeString(fixture.Seed)
	if err != nil {
		return response{}, err
	}
	signer, err := node.NewLocalNodeSignerFromSeed(seed)
	if err != nil {
		return response{}, err
	}
	salt, err := protocol.NewReleaseSalt(mustDecodeHex(fixture.Program.ReleaseSalt))
	if err != nil {
		return response{}, err
	}
	channelKey, err := protocol.NewChannelPublicKey(mustDecodeHex(fixture.Program.ChannelPublisherKey))
	if err != nil {
		return response{}, err
	}
	var publishedAt uint64
	if _, err := fmt.Sscan(fixture.Program.PublishedAtMS, &publishedAt); err != nil {
		return response{}, err
	}
	object, err := program.BuildProgramObject(program.ProgramInfo{
		Name:                fixture.Program.Name,
		PublishedAtMS:       publishedAt,
		NodePublisherKey:    signer.PublicKey(),
		Description:         fixture.Program.Description,
		CoverMediaType:      fixture.Program.CoverMediaType,
		CoverBytes:          mustDecodeHex(fixture.Program.CoverBytes),
		ReleaseSalt:         salt,
		ChannelPublisherKey: channelKey,
	})
	if err != nil {
		return response{}, err
	}
	builder, err := node.NewNodeBuilder(object.StreamID(), signer)
	if err != nil {
		return response{}, err
	}
	output := response{
		ProgramCBOR:    hex.EncodeToString(object.Bytes()),
		StreamID:       object.StreamID().Hex(),
		Nodes:          make([]string, 0, len(fixture.Nodes)),
		NodeIDs:        make([]string, 0, len(fixture.Nodes)),
		NodeSeedHashes: make([]string, 0, len(fixture.Nodes)),
	}
	for _, expected := range fixture.Nodes {
		var built node.BuiltNode
		if expected.Kind == uint64(protocol.KindDataNode) {
			blocks := make([][]byte, len(expected.MediaBlocks))
			for index, blockHex := range expected.MediaBlocks {
				blocks[index] = mustDecodeHex(blockHex)
			}
			built, err = builder.BuildNextData(context.Background(), blocks)
		} else {
			built, err = builder.BuildEnd(context.Background())
		}
		if err != nil {
			return response{}, err
		}
		output.Nodes = append(output.Nodes, hex.EncodeToString(built.ObjectBytes()))
		output.NodeIDs = append(output.NodeIDs, strconv.FormatUint(uint64(built.Document().NodeID), 10))
		output.NodeSeedHashes = append(output.NodeSeedHashes, built.SeedHash().Hex())
	}
	return output, nil
}

func verifyFixture(input request) error {
	streamID, err := protocol.ParseStreamIDHex(input.StreamID)
	if err != nil {
		return err
	}
	programBytes, err := hex.DecodeString(input.ProgramCBOR)
	if err != nil {
		return protocol.NewError(protocol.ErrorInvalidHashEncoding, err)
	}
	verified, err := program.VerifyProgramObject(streamID, programBytes)
	if err != nil {
		return err
	}
	if len(input.Nodes) != len(input.NodeIDs) || len(input.Nodes) != len(input.NodeSeedHashes) {
		return protocol.NewError(protocol.ErrorInvalidLength, fmt.Errorf("nodes, node_ids and node_seed_hashes must have equal length"))
	}
	for index, nodeHex := range input.Nodes {
		object, err := hex.DecodeString(nodeHex)
		if err != nil {
			return protocol.NewError(protocol.ErrorInvalidHashEncoding, err)
		}
		seedHash, err := protocol.ParseDigestHex(input.NodeSeedHashes[index])
		if err != nil {
			return err
		}
		nodeID, err := strconv.ParseUint(input.NodeIDs[index], 10, 64)
		if err != nil {
			return protocol.NewError(protocol.ErrorInvalidLength, err)
		}
		if _, err := node.VerifyNodeObject(object, seedHash, protocol.NodeID(nodeID), verified); err != nil {
			return err
		}
	}
	return nil
}

func resolveFixture(input request, streaming bool) error {
	streamID, err := protocol.ParseStreamIDHex(input.StreamID)
	if err != nil {
		return err
	}
	object, err := hex.DecodeString(input.ProgramCBOR)
	if err != nil {
		return protocol.NewError(protocol.ErrorInvalidHashEncoding, err)
	}
	maxBytes := input.MaxBytes
	if maxBytes == 0 {
		maxBytes = protocol.MaxProgramObjectSize
	}
	if streaming {
		_, err = program.ResolveProgramReader(context.Background(), streamID, func(context.Context, protocol.Digest) (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(object)), nil
		}, maxBytes)
		return err
	}
	_, err = program.ResolveProgramWithMaxBytes(context.Background(), streamID, func(context.Context, protocol.Digest) ([]byte, error) {
		return append([]byte(nil), object...), nil
	}, maxBytes)
	return err
}

func routeFixture(input request) (response, error) {
	object, err := hex.DecodeString(input.NodeCBOR)
	if err != nil {
		return response{}, protocol.NewError(protocol.ErrorInvalidHashEncoding, err)
	}
	artifact, err := wire.Parse(object)
	if err != nil {
		return response{}, err
	}
	return response{Kind: uint64(artifact.Kind)}, nil
}

func inspectFixture(input request) (response, error) {
	object, err := hex.DecodeString(input.NodeCBOR)
	if err != nil {
		return response{}, protocol.NewError(protocol.ErrorInvalidHashEncoding, err)
	}
	decoded, err := node.DecodeNode(object)
	if err != nil {
		return response{}, err
	}
	signingInput, err := node.BuildNodeSignatureInput(decoded.Kind(), decoded.DocumentBytes())
	if err != nil {
		return response{}, err
	}
	refs := make([]refJSON, 0, len(decoded.Document().Refs))
	for _, ref := range decoded.Document().Refs {
		refs = append(refs, refJSON{NodeID: strconv.FormatUint(uint64(ref.NodeID), 10), SeedHash: ref.SeedHash.Hex()})
	}
	return response{
		NodeDocumentCBOR:       hex.EncodeToString(decoded.DocumentBytes()),
		NodeSignatureInput:     hex.EncodeToString(signingInput),
		PublisherNodeSignature: hex.EncodeToString(decoded.Signature().Bytes()),
		MediaContainerCBOR:     hex.EncodeToString(decoded.MediaContainer()),
		PayloadHash:            decoded.Document().PayloadHash.Hex(),
		Refs:                   refs,
	}, nil
}

type controlVector struct {
	Version          uint64 `json:"version"`
	SellerPrivateKey string `json:"seller_private_key"`
	BuyerPrivateKey  string `json:"buyer_private_key"`
	Messages         []struct {
		Kind uint64 `json:"kind"`
		CBOR string `json:"cbor"`
	} `json:"messages"`
}

type controlTestSigner struct {
	key *secp256k1.PrivateKey
}

func (s controlTestSigner) PublicKey() protocol.ChannelPublicKey {
	key, _ := protocol.NewChannelPublicKey(s.key.PubKey().SerializeCompressed())
	return key
}

func (s controlTestSigner) SignDigest(_ context.Context, digest []byte) ([]byte, error) {
	return ecdsa.Sign(s.key, digest).Serialize(), nil
}

func controlFixture() (response, error) {
	_, source, _, _ := runtime.Caller(0)
	path := os.Getenv("STREAMSEED_CONTROL_VECTORS")
	if path == "" {
		path = filepath.Join(filepath.Dir(source), "..", "..", "testdata", "v1", "control-vectors.json")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return response{}, err
	}
	var fixture controlVector
	if err := json.Unmarshal(data, &fixture); err != nil {
		return response{}, err
	}
	seller := controlTestSigner{key: secp256k1.PrivKeyFromBytes(mustDecodeHex(fixture.SellerPrivateKey))}
	buyer := controlTestSigner{key: secp256k1.PrivKeyFromBytes(mustDecodeHex(fixture.BuyerPrivateKey))}
	output := response{ControlMessages: make([]string, 0, len(fixture.Messages))}
	for _, expected := range fixture.Messages {
		decoded, err := control.Decode(mustDecodeHex(expected.CBOR))
		if err != nil {
			return response{}, err
		}
		var built control.Message
		switch decoded.Kind() {
		case control.KindProgramQuote:
			built, err = control.BuildProgramQuote(context.Background(), decoded.Quote(), seller)
		case control.KindNodeRequest:
			built, err = control.BuildNodeRequest(context.Background(), decoded.Request(), buyer)
		case control.KindControlError:
			built, err = control.BuildControlError(context.Background(), decoded.ErrorBody(), seller)
		}
		if err != nil {
			return response{}, err
		}
		output.ControlMessages = append(output.ControlMessages, hex.EncodeToString(built.Bytes()))
	}
	return output, nil
}

func controlVerify(input request) error {
	remoteKey, err := protocol.NewChannelPublicKey(mustDecodeHex(input.RemoteKey))
	if err != nil {
		return err
	}
	_, err = control.Verify(mustDecodeHex(input.ControlCBOR), control.Kind(input.ControlKind), remoteKey)
	return err
}

func controlInspect(input request) (response, error) {
	decoded, err := control.Decode(mustDecodeHex(input.ControlCBOR))
	if err != nil {
		return response{}, err
	}
	remoteKey := decoded.Quote().SellerPublicKey
	switch decoded.Kind() {
	case control.KindProgramQuote:
		remoteKey = decoded.Quote().SellerPublicKey
	case control.KindNodeRequest:
		remoteKey = decoded.Request().BuyerPublicKey
	case control.KindControlError:
		remoteKey = decoded.ErrorBody().SellerPublicKey
	}
	verified, err := control.Verify(mustDecodeHex(input.ControlCBOR), decoded.Kind(), remoteKey)
	if err != nil {
		return response{}, err
	}
	signatureInput, err := control.SignatureInput(verified.Kind(), verified.BodyBytes())
	if err != nil {
		return response{}, err
	}
	return response{
		ControlCBOR:           hex.EncodeToString(verified.Bytes()),
		ControlBodyCBOR:       hex.EncodeToString(verified.BodyBytes()),
		ControlSignatureInput: hex.EncodeToString(signatureInput),
		ControlSignature:      hex.EncodeToString(verified.Signature()),
		ControlRemoteKey:      remoteKey.Hex(),
	}, nil
}

func loadVector() (vector, error) {
	_, _, _, ok := runtime.Caller(0)
	if !ok {
		return vector{}, fmt.Errorf("cannot locate interop runner")
	}
	data, err := os.ReadFile(vectorPath())
	if err != nil {
		return vector{}, err
	}
	var output vector
	if err := json.Unmarshal(data, &output); err != nil {
		return vector{}, err
	}
	return output, nil
}

func vectorPath() string {
	if override := os.Getenv("STREAMSEED_VECTORS"); override != "" {
		return override
	}
	_, source, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(source), "..", "..", "testdata", "v1", "vectors.json")
}

func runnerErrorCode(err error) string {
	if code := control.CodeOf(err); code != "" {
		return string(code)
	}
	return string(protocol.CodeOf(err))
}

func mustDecodeHex(value string) []byte {
	decoded, err := hex.DecodeString(value)
	if err != nil {
		panic(err)
	}
	return decoded
}
