package main

import (
	"context"
	"encoding/hex"
	"fmt"

	"github.com/bsv8/StreamSeed/node"
	"github.com/bsv8/StreamSeed/program"
	"github.com/bsv8/StreamSeed/protocol"
)

func main() {
	// 仅为可重复演示；生产代码应使用 GenerateLocalNodeSigner 或外部密钥托管。
	seed, err := hex.DecodeString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	if err != nil {
		panic(err)
	}
	signer, err := node.NewLocalNodeSignerFromSeed(seed)
	if err != nil {
		panic(err)
	}
	salt, err := protocol.GenerateReleaseSalt()
	if err != nil {
		panic(err)
	}
	channelKey, err := protocol.NewChannelPublicKey(mustHex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"))
	if err != nil {
		panic(err)
	}
	info := program.ProgramInfo{
		Name:                "StreamSeed 示例节目",
		PublishedAtMS:       1,
		NodePublisherKey:    signer.PublicKey(),
		Description:         "媒体块由应用自行解释",
		CoverMediaType:      "image/jpeg",
		CoverBytes:          mustHex("ffd8ffe000104a46494600010100000100010000ffd9"),
		ReleaseSalt:         salt,
		ChannelPublisherKey: channelKey,
	}
	object, err := program.BuildProgramObject(info)
	if err != nil {
		panic(err)
	}
	ctx := context.Background()
	fetchProgram := func(_ context.Context, id protocol.Digest) ([]byte, error) {
		if !id.Equal(protocol.Digest(object.StreamID())) {
			return nil, fmt.Errorf("unknown hash")
		}
		return object.Bytes(), nil
	}
	verifiedProgram, err := program.ResolveProgram(ctx, object.StreamID(), fetchProgram)
	if err != nil {
		panic(err)
	}
	builder, err := node.NewNodeBuilder(object.StreamID(), signer)
	if err != nil {
		panic(err)
	}
	if _, err := builder.BuildNextData(ctx, [][]byte{[]byte("node 0")}); err != nil {
		panic(err)
	}
	node1, err := builder.BuildNextData(ctx, [][]byte{[]byte("node 1"), {0x00, 0x01, 0xfe, 0xff}})
	if err != nil {
		panic(err)
	}
	checked, err := node.VerifyNodeObject(node1.ObjectBytes(), node1.SeedHash(), node1.Document().NodeID, verifiedProgram)
	if err != nil {
		panic(err)
	}
	mediaBytes := 0
	for _, block := range checked.MediaBlocks() {
		mediaBytes += len(block)
	}
	fmt.Printf("stream_id=%s node_id=%d media_blocks=%d media_bytes=%d\n",
		object.StreamID().Hex(), checked.Document().NodeID, len(checked.MediaBlocks()), mediaBytes)
}

func mustHex(value string) []byte {
	decoded, err := hex.DecodeString(value)
	if err != nil {
		panic(err)
	}
	return decoded
}
