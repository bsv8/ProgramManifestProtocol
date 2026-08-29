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
	seed, _ := hex.DecodeString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	signer, err := node.NewLocalNodeSignerFromSeed(seed)
	if err != nil {
		panic(err)
	}
	salt, err := protocol.GenerateReleaseSalt()
	if err != nil {
		panic(err)
	}
	coverHash, _ := protocol.NewDigest(make([]byte, 32))
	info := program.ProgramInfo{
		Name:               "StreamSeed 示例节目",
		PublishedAtMS:      1,
		PublisherPublicKey: signer.PublicKey(),
		Description:        "payload 由应用自行解释",
		CoverSeedHash:      coverHash,
		ReleaseSalt:        salt,
	}
	object, err := program.BuildProgramObject(info)
	if err != nil {
		panic(err)
	}
	fetchProgram := func(_ context.Context, id protocol.Digest) ([]byte, error) {
		if !id.Equal(protocol.Digest(object.StreamID)) {
			return nil, fmt.Errorf("unknown hash")
		}
		return object.BytesCopy(), nil
	}
	verifiedProgram, err := program.ResolveProgram(context.Background(), object.StreamID, fetchProgram)
	if err != nil {
		panic(err)
	}
	builder, err := node.NewNodeBuilder(object.StreamID, signer)
	if err != nil {
		panic(err)
	}
	_, _ = builder.BuildNextData(context.Background(), []byte("node 0"))
	node1, err := builder.BuildNextData(context.Background(), []byte("node 1"))
	if err != nil {
		panic(err)
	}
	checked, err := node.VerifyNode(node1.ObjectBytes(), object.StreamID, verifiedProgram)
	if err != nil {
		panic(err)
	}
	fmt.Printf("stream_id=%s node_id=%d payload_bytes=%d\n", object.StreamID.Hex(), checked.Document.NodeID, len(checked.Payload()))

}
