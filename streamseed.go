// Package streamseed 是 StreamSeed V1 Go SDK 的易用 facade。
package streamseed

import (
	"github.com/bsv8/StreamSeed/control"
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
	MaxCoverBytes               = protocol.MaxCoverBytes
	MaxProgramObjectSize        = protocol.MaxProgramObjectSize
	MaxMediaContainerBytes      = protocol.MaxMediaContainerBytes
	MaxMediaBlocks              = protocol.MaxMediaBlocks
	MaxReferences               = protocol.MaxReferences
	DefaultReferenceCount       = protocol.DefaultReferenceCount
	ControlProtocolID           = control.ProtocolID
	ControlSignatureDomain      = control.SignatureDomain
	ControlKindProgramQuote     = control.KindProgramQuote
	ControlKindNodeRequest      = control.KindNodeRequest
	ControlKindControlError     = control.KindControlError
	MaxNodeObjectSize           = protocol.MaxNodeObjectSize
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
	ErrorSeedHashMismatch       = protocol.ErrorSeedHashMismatch
	ErrorSeedHashFailure        = protocol.ErrorSeedHashFailure
	ErrorStreamIDMismatch       = protocol.ErrorStreamIDMismatch
	ErrorPublisherKeyMismatch   = protocol.ErrorPublisherKeyMismatch
	ErrorPayloadHashMismatch    = protocol.ErrorPayloadHashMismatch
	ErrorSignatureMismatch      = protocol.ErrorSignatureMismatch
	ErrorNodeIDMismatch         = protocol.ErrorNodeIDMismatch
	ErrorInvalidNodeSequence    = protocol.ErrorInvalidNodeSequence
	ErrorInvalidReference       = protocol.ErrorInvalidReference
	ErrorInvalidMediaContainer  = protocol.ErrorInvalidMediaContainer
	ErrorUnsupportedMediaType   = protocol.ErrorUnsupportedMediaType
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
	ChannelPublicKey  = protocol.ChannelPublicKey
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
	NodeRef           = node.NodeRef
	NodeFields        = node.NodeFields
	NodeDocument      = node.NodeDocument
	NodeSigningFields = node.NodeSigningFields
	NodeSigner        = node.NodeSigner
	DecodedNode       = node.DecodedNode
	BuiltNode         = node.BuiltNode
	VerifiedNode      = node.VerifiedNode
	NodeBuilder       = node.NodeBuilder
	NodeBuilderState  = node.NodeBuilderState
	Artifact          = wire.Artifact
	ControlKind       = control.Kind
	ControlErrorCode  = control.ErrorCode
	ControlSigner     = control.Signer
	ProgramQuoteBody  = control.ProgramQuoteBody
	NodeRequestBody   = control.NodeRequestBody
	ControlErrorBody  = control.ControlErrorBody
	ControlMessage    = control.Message
)

var (
	NewDigest                            = protocol.NewDigest
	NewStreamID                          = protocol.NewStreamID
	NewPublicKey                         = protocol.NewPublicKey
	NewChannelPublicKey                  = protocol.NewChannelPublicKey
	NewSignature                         = protocol.NewSignature
	NewReleaseSalt                       = protocol.NewReleaseSalt
	GenerateReleaseSalt                  = protocol.GenerateReleaseSalt
	GenerateReleaseSaltFrom              = protocol.GenerateReleaseSaltFrom
	ParseDigestHex                       = protocol.ParseDigestHex
	ParseStreamIDHex                     = protocol.ParseStreamIDHex
	ParseStreamID                        = protocol.ParseStreamID
	NextNodeID                           = protocol.NextNodeID
	MasterSeedHash                       = protocol.MasterSeedHash
	BuildProgramObject                   = program.BuildProgramObject
	EncodeProgramInfo                    = program.EncodeProgramInfo
	DecodeProgramObject                  = program.DecodeProgramObject
	VerifyProgramObject                  = program.VerifyProgramObject
	VerifyProgramObjectContext           = program.VerifyProgramObjectContext
	ResolveProgram                       = program.ResolveProgram
	ResolveProgramWithGetter             = program.ResolveProgramWithGetter
	ResolveProgramWithMaxBytes           = program.ResolveProgramWithMaxBytes
	ResolveProgramReader                 = program.ResolveProgramReader
	BuildDataNode                        = node.BuildDataNode
	BuildEndNode                         = node.BuildEndNode
	EncodeNodeDocument                   = node.EncodeNodeDocument
	DecodeNodeDocument                   = node.DecodeNodeDocument
	BuildNodeSignatureInput              = node.BuildNodeSignatureInput
	EncodeDataNode                       = node.EncodeDataNode
	EncodeEndNode                        = node.EncodeEndNode
	EncodeNode                           = node.EncodeNode
	DecodeNode                           = node.DecodeNode
	VerifyNodeObject                     = node.VerifyNodeObject
	VerifyNodeObjectWithSeedHash         = node.VerifyNodeObjectWithSeedHash
	NewLocalNodeSigner                   = node.NewLocalNodeSigner
	NewLocalNodeSignerFromSeed           = node.NewLocalNodeSignerFromSeed
	GenerateLocalNodeSigner              = node.GenerateLocalNodeSigner
	NewNodeBuilder                       = node.NewNodeBuilder
	NewNodeBuilderWithReferenceCount     = node.NewNodeBuilderWithReferenceCount
	RestoreNodeBuilder                   = node.RestoreNodeBuilder
	RestoreNodeBuilderWithReferenceCount = node.RestoreNodeBuilderWithReferenceCount
	ParseArtifact                        = wire.Parse
	ParseArtifactAs                      = wire.ParseAs
	ReadVersionKind                      = wire.ReadVersionKind
	BuildProgramQuote                    = control.BuildProgramQuote
	BuildNodeRequest                     = control.BuildNodeRequest
	BuildControlError                    = control.BuildControlError
	DecodeControl                        = control.Decode
	VerifyControl                        = control.Verify
	ControlSignatureInput                = control.SignatureInput
	ControlErrorCodeOf                   = control.CodeOf
	ErrorCodeOf                          = protocol.CodeOf
	IsErrorCode                          = protocol.IsCode
)

// EmptyPayloadHash 返回 END Node 使用的 SHA-256(empty) 值副本。
func EmptyPayloadHash() [protocol.DigestSize]byte { return protocol.EmptyPayloadHash() }
