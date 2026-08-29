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

	"github.com/bsv8/StreamSeed/node"
	"github.com/bsv8/StreamSeed/program"
	"github.com/bsv8/StreamSeed/protocol"
	"github.com/bsv8/StreamSeed/wire"
)

type request struct {
	// Op 是 runner 操作名：fixture、verify、resolver、resolver_reader 或 router。
	Op string `json:"op"`
	// ProgramCBOR 是完整 ProgramInfo deterministic-CBOR 的 hex。
	ProgramCBOR string `json:"program_cbor,omitempty"`
	// StreamID 是目标 stream ID 的 64 字符 hex。
	StreamID string `json:"stream_id,omitempty"`
	// Nodes 是完整 Node CBOR 的 hex 列表。
	Nodes []string `json:"nodes,omitempty"`
	// NodeCBOR 是 router 待读取的完整对象 hex。
	NodeCBOR string `json:"node_cbor,omitempty"`
	// MaxBytes 是 resolver 的受限读取字节上限。
	MaxBytes int `json:"max_bytes,omitempty"`
}

type response struct {
	// OK 表示操作成功；失败时省略该字段并返回 Code。
	OK bool `json:"ok,omitempty"`
	// Code 是跨语言比较用的稳定错误代码。
	Code string `json:"code,omitempty"`
	// ProgramCBOR 是 fixture 生成的 ProgramInfo hex。
	ProgramCBOR string `json:"program_cbor,omitempty"`
	// StreamID 是 fixture 生成的 stream ID hex。
	StreamID string `json:"stream_id,omitempty"`
	// Nodes 是 fixture 生成的 Node hex 列表。
	Nodes []string `json:"nodes,omitempty"`
	// Kind 是 router 识别出的 wire Kind。
	Kind uint64 `json:"kind,omitempty"`
}

type vector struct {
	Seed    string `json:"seed"`
	Program struct {
		Name          string `json:"name"`
		PublishedAtMS string `json:"published_at_ms"`
		Description   string `json:"description"`
		CoverSeedHash string `json:"cover_seed_hash"`
		ReleaseSalt   string `json:"release_salt"`
	} `json:"program"`
	Nodes []struct {
		Kind    uint64 `json:"kind"`
		Payload string `json:"payload"`
	} `json:"nodes"`
}

func main() {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 1024), 4*1024*1024)
	encoder := json.NewEncoder(os.Stdout)
	for scanner.Scan() {
		var input request
		if err := json.Unmarshal(scanner.Bytes(), &input); err != nil {
			_ = encoder.Encode(response{Code: string(protocol.ErrorInvalidCBOR)})
			continue
		}
		output, err := handle(input)
		if err != nil {
			_ = encoder.Encode(response{Code: string(protocol.CodeOf(err))})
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
	cover, err := protocol.NewDigest(mustDecodeHex(fixture.Program.CoverSeedHash))
	if err != nil {
		return response{}, err
	}
	salt, err := protocol.NewReleaseSalt(mustDecodeHex(fixture.Program.ReleaseSalt))
	if err != nil {
		return response{}, err
	}
	var publishedAt uint64
	if _, err := fmt.Sscan(fixture.Program.PublishedAtMS, &publishedAt); err != nil {
		return response{}, err
	}
	object, err := program.BuildProgramObject(program.ProgramInfo{
		Name:               fixture.Program.Name,
		PublishedAtMS:      publishedAt,
		PublisherPublicKey: signer.PublicKey(),
		Description:        fixture.Program.Description,
		CoverSeedHash:      cover,
		ReleaseSalt:        salt,
	})
	if err != nil {
		return response{}, err
	}
	builder, err := node.NewNodeBuilder(object.StreamID, signer)
	if err != nil {
		return response{}, err
	}
	output := response{
		ProgramCBOR: hex.EncodeToString(object.Bytes()),
		StreamID:    object.StreamID.Hex(),
		Nodes:       make([]string, 0, len(fixture.Nodes)),
	}
	for _, expected := range fixture.Nodes {
		var built node.BuiltNode
		if expected.Kind == uint64(protocol.KindDataNode) {
			built, err = builder.BuildNextData(context.Background(), mustDecodeHex(expected.Payload))
		} else {
			built, err = builder.BuildEnd(context.Background())
		}
		if err != nil {
			return response{}, err
		}
		output.Nodes = append(output.Nodes, hex.EncodeToString(built.ObjectBytes()))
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
	for _, nodeHex := range input.Nodes {
		object, err := hex.DecodeString(nodeHex)
		if err != nil {
			return protocol.NewError(protocol.ErrorInvalidHashEncoding, err)
		}
		if _, err := node.VerifyNode(object, streamID, verified); err != nil {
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

func loadVector() (vector, error) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		return vector{}, fmt.Errorf("cannot locate interop runner")
	}
	data, err := os.ReadFile(filepath.Join(filepath.Dir(source), "..", "..", "testdata", "v1", "vectors.json"))
	if err != nil {
		return vector{}, err
	}
	var output vector
	if err := json.Unmarshal(data, &output); err != nil {
		return vector{}, err
	}
	return output, nil
}

func mustDecodeHex(value string) []byte {
	decoded, err := hex.DecodeString(value)
	if err != nil {
		panic(err)
	}
	return decoded
}
