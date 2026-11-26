package program

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/bsv8/StreamSeed/protocol"
)

// GetByHash 是调用方提供的内容寻址获取函数；它不规定网络、缓存或重试。
//
// 该接口返回 []byte，因此供应商在回调内部如何分配内存不受 SDK 控制；需要在
// 读取过程中限制内存时，请使用 GetByHashReader 和 ResolveProgramReader。
type GetByHash func(ctx context.Context, hash protocol.Digest) ([]byte, error)

// GetByHashReader 是流式内容寻址读取函数。SDK 会最多读取 maxBytes+1 字节，
// 超限后立即停止，避免供应商返回超大 ProgramInfo 导致 SDK 继续分配内存。
type GetByHashReader func(ctx context.Context, hash protocol.Digest) (io.ReadCloser, error)

// Getter 是实现 GetByHash 方法的便利接口。
type Getter interface {
	GetByHash(ctx context.Context, hash protocol.Digest) ([]byte, error)
}

// ResolveProgram 按 stream ID 获取 exact ProgramInfo bytes，并先做 hash 再解析。
// 默认使用协议允许的最大 ProgramInfo 大小；普通 GetByHash 只能在回调返回后检查大小。
func ResolveProgram(ctx context.Context, streamID protocol.StreamID, getter GetByHash) (VerifiedProgram, error) {
	return ResolveProgramWithMaxBytes(ctx, streamID, getter, protocol.MaxProgramObjectSize)
}

// ResolveProgramWithMaxBytes 为 []byte getter 增加调用方大小上限。
// 该上限保护 SDK 的 hash/解析阶段；若要限制供应商读取阶段的内存，请使用 ResolveProgramReader。
func ResolveProgramWithMaxBytes(ctx context.Context, streamID protocol.StreamID, getter GetByHash, maxBytes int) (VerifiedProgram, error) {
	if err := validateMaxBytes(maxBytes); err != nil {
		return VerifiedProgram{}, err
	}
	if err := contextError(ctx); err != nil {
		return VerifiedProgram{}, err
	}
	if getter == nil {
		return VerifiedProgram{}, protocol.NewError(protocol.ErrorReadFailure, fmt.Errorf("nil GetByHash callback"))
	}
	object, err := getter(ctx, protocol.Digest(streamID))
	if err != nil {
		return VerifiedProgram{}, mapReadError(ctx, err)
	}
	if err := contextError(ctx); err != nil {
		return VerifiedProgram{}, err
	}
	if len(object) > maxBytes {
		return VerifiedProgram{}, protocol.NewError(protocol.ErrorFieldTooLarge, fmt.Errorf("program object size %d exceeds %d", len(object), maxBytes))
	}
	return VerifyProgramObjectContext(ctx, streamID, object)
}

// ResolveProgramReader 流式获取并验证 ProgramInfo。
//
// 读取缓冲区最多为 maxBytes+1；一旦读到第 maxBytes+1 个字节即返回 FIELD_TOO_LARGE。
// reader 必须由 getter 返回，SDK 会负责关闭它。
func ResolveProgramReader(ctx context.Context, streamID protocol.StreamID, getter GetByHashReader, maxBytes int) (VerifiedProgram, error) {
	if err := validateMaxBytes(maxBytes); err != nil {
		return VerifiedProgram{}, err
	}
	if err := contextError(ctx); err != nil {
		return VerifiedProgram{}, err
	}
	if getter == nil {
		return VerifiedProgram{}, protocol.NewError(protocol.ErrorReadFailure, fmt.Errorf("nil GetByHashReader callback"))
	}
	reader, err := getter(ctx, protocol.Digest(streamID))
	if err != nil {
		return VerifiedProgram{}, mapReadError(ctx, err)
	}
	if reader == nil {
		return VerifiedProgram{}, protocol.NewError(protocol.ErrorReadFailure, fmt.Errorf("GetByHashReader returned nil reader"))
	}
	defer reader.Close()
	object, err := io.ReadAll(io.LimitReader(reader, int64(maxBytes)+1))
	if err != nil {
		return VerifiedProgram{}, mapReadError(ctx, err)
	}
	if err := contextError(ctx); err != nil {
		return VerifiedProgram{}, err
	}
	if len(object) > maxBytes {
		return VerifiedProgram{}, protocol.NewError(protocol.ErrorFieldTooLarge, fmt.Errorf("program object size exceeds %d", maxBytes))
	}
	return VerifyProgramObjectContext(ctx, streamID, object)
}

// ResolveProgramWithGetter 适配实现 Getter 接口的对象。
func ResolveProgramWithGetter(ctx context.Context, streamID protocol.StreamID, getter Getter) (VerifiedProgram, error) {
	if getter == nil {
		return VerifiedProgram{}, protocol.NewError(protocol.ErrorReadFailure, fmt.Errorf("nil Getter"))
	}
	return ResolveProgram(ctx, streamID, getter.GetByHash)
}

func validateMaxBytes(maxBytes int) error {
	if maxBytes <= 0 || maxBytes > protocol.MaxProgramObjectSize {
		return protocol.NewError(protocol.ErrorInvalidLength, fmt.Errorf("maxBytes must be between 1 and %d", protocol.MaxProgramObjectSize))
	}
	return nil
}

func mapReadError(ctx context.Context, err error) error {
	if contextErr := contextError(ctx); contextErr != nil {
		return contextErr
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return protocol.NewError(protocol.ErrorCancelled, err)
	}
	if protocol.CodeOf(err) != "" {
		return err
	}
	return protocol.NewError(protocol.ErrorReadFailure, err)
}

func contextError(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return protocol.NewError(protocol.ErrorCancelled, err)
	}
	return nil
}
