// Package streamseed 是 StreamSeed V1 Go SDK 的易用 facade。
package streamseed

import (
	"github.com/bsv8/StreamSeed/node"
	"github.com/bsv8/StreamSeed/program"
	"github.com/bsv8/StreamSeed/protocol"
	"github.com/bsv8/StreamSeed/wire"
)

// 常量别名让常见场景无需导入多个子包；唯一 wire 定义仍在 spec/v1。
const (
	WireVersion                 = protocol.WireVersion
	KindProgramInfo             = protocol.KindProgramInfo
	KindDataNode                = protocol.KindDataNode
	KindEndNode                 = protocol.KindEndNode
	MaxProgramObjectSize        = protocol.MaxProgramObjectSize
	MaxPayloadBytes             = protocol.MaxPayloadBytes
	ErrorUnsupportedVersion     = protocol.ErrorUnsupportedVersion
	ErrorUnsupportedKind        = protocol.ErrorUnsupportedKind
	ErrorInvalidLength          = protocol.ErrorInvalidLength
	ErrorFieldTooLarge          = protocol.ErrorFieldTooLarge
	ErrorInvalidCBOR            = protocol.ErrorInvalidCBOR
	ErrorNonCanonicalCBOR       = protocol.ErrorNonCanonicalCBOR
	ErrorInvalidUTF8            = protocol.ErrorInvalidUTF8
	ErrorNonCanonicalText       = protocol.ErrorNonCanonicalText
	ErrorInvalidHashEncoding    = protocol.ErrorInvalidHashEncoding
	ErrorInvalidPublicKey       = protocol.ErrorInvalidPublicKey
	ErrorInvalidSignature       = protocol.ErrorInvalidSignature
	ErrorInvalidVerifiedProgram = protocol.ErrorInvalidVerifiedProgram
	ErrorStreamIDMismatch       = protocol.ErrorStreamIDMismatch
	ErrorPublisherKeyMismatch   = protocol.ErrorPublisherKeyMismatch
	ErrorPayloadHashMismatch    = protocol.ErrorPayloadHashMismatch
	ErrorSignatureMismatch      = protocol.ErrorSignatureMismatch
	ErrorInvalidNodeSequence    = protocol.ErrorInvalidNodeSequence
	ErrorNodeIDOverflow         = protocol.ErrorNodeIDOverflow
	ErrorTrailingData           = protocol.ErrorTrailingData
	ErrorRandomSourceFailure    = protocol.ErrorRandomSourceFailure
	ErrorReadFailure            = protocol.ErrorReadFailure
	ErrorWriteFailure           = protocol.ErrorWriteFailure
	ErrorSignerFailure          = protocol.ErrorSignerFailure
	ErrorCancelled              = protocol.ErrorCancelled
)

// 公共类型别名保持子包与 facade 语义一致。
type (
	ErrorCode         = protocol.ErrorCode
	Error             = protocol.Error
	Digest            = protocol.Digest
	StreamID          = protocol.StreamID
	PublicKey         = protocol.PublicKey
	Signature         = protocol.Signature
	ReleaseSalt       = protocol.ReleaseSalt
	NodeID            = protocol.NodeID
	Kind              = protocol.Kind
	ProgramInfo       = program.ProgramInfo
	ProgramObject     = program.ProgramObject
	DecodedProgram    = program.DecodedProgram
	VerifiedProgram   = program.VerifiedProgram
	GetByHash         = program.GetByHash
	GetByHashReader   = program.GetByHashReader
	NodeFields        = node.NodeFields
	NodeDocument      = node.NodeDocument
	NodeSigningFields = node.NodeSigningFields
	NodeSigner        = node.NodeSigner
	DecodedNode       = node.DecodedNode
	BuiltNode         = node.BuiltNode
	VerifiedNode      = node.VerifiedNode
	NodeBuilder       = node.NodeBuilder
	Artifact          = wire.Artifact
)

var (
	NewDigest                  = protocol.NewDigest
	NewStreamID                = protocol.NewStreamID
	NewPublicKey               = protocol.NewPublicKey
	NewSignature               = protocol.NewSignature
	NewReleaseSalt             = protocol.NewReleaseSalt
	GenerateReleaseSalt        = protocol.GenerateReleaseSalt
	GenerateReleaseSaltFrom    = protocol.GenerateReleaseSaltFrom
	ParseDigestHex             = protocol.ParseDigestHex
	ParseStreamIDHex           = protocol.ParseStreamIDHex
	ParseStreamID              = protocol.ParseStreamID
	NextNodeID                 = protocol.NextNodeID
	BuildProgramObject         = program.BuildProgramObject
	EncodeProgramInfo          = program.EncodeProgramInfo
	DecodeProgramObject        = program.DecodeProgramObject
	VerifyProgramObject        = program.VerifyProgramObject
	ResolveProgram             = program.ResolveProgram
	ResolveProgramWithGetter   = program.ResolveProgramWithGetter
	ResolveProgramWithMaxBytes = program.ResolveProgramWithMaxBytes
	ResolveProgramReader       = program.ResolveProgramReader
	BuildDataNode              = node.BuildDataNode
	BuildEndNode               = node.BuildEndNode
	EncodeNodeDocument         = node.EncodeNodeDocument
	DecodeNodeDocument         = node.DecodeNodeDocument
	BuildNodeSignatureInput    = node.BuildNodeSignatureInput
	EncodeDataNode             = node.EncodeDataNode
	EncodeEndNode              = node.EncodeEndNode
	EncodeNode                 = node.EncodeNode
	DecodeNode                 = node.DecodeNode
	VerifyNode                 = node.VerifyNode
	NewLocalNodeSigner         = node.NewLocalNodeSigner
	NewLocalNodeSignerFromSeed = node.NewLocalNodeSignerFromSeed
	GenerateLocalNodeSigner    = node.GenerateLocalNodeSigner
	NewNodeBuilder             = node.NewNodeBuilder
	ParseArtifact              = wire.Parse
	ParseArtifactAs            = wire.ParseAs
	ReadVersionKind            = wire.ReadVersionKind
	ErrorCodeOf                = protocol.CodeOf
	IsErrorCode                = protocol.IsCode
)

// EmptyPayloadHash 返回 END Node 使用的 SHA-256(empty) 值副本。
func EmptyPayloadHash() [protocol.DigestSize]byte { return protocol.EmptyPayloadHash() }
