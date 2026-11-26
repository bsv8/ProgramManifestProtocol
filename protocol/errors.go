package protocol

import (
	"errors"
	"fmt"
)

// ErrorCode 是跨 Go/TypeScript 稳定的机器可读错误分类。
type ErrorCode string

const (
	ErrorUnsupportedVersion     ErrorCode = "UNSUPPORTED_VERSION"
	ErrorUnsupportedKind        ErrorCode = "UNSUPPORTED_KIND"
	ErrorInvalidLength          ErrorCode = "INVALID_LENGTH"
	ErrorFieldTooLarge          ErrorCode = "FIELD_TOO_LARGE"
	ErrorInvalidCBOR            ErrorCode = "INVALID_CBOR"
	ErrorNonCanonicalCBOR       ErrorCode = "NON_CANONICAL_CBOR"
	ErrorInvalidUTF8            ErrorCode = "INVALID_UTF8"
	ErrorNonCanonicalText       ErrorCode = "NON_CANONICAL_TEXT"
	ErrorInvalidHashEncoding    ErrorCode = "INVALID_HASH_ENCODING"
	ErrorInvalidPublicKey       ErrorCode = "INVALID_PUBLIC_KEY"
	ErrorInvalidSignature       ErrorCode = "INVALID_SIGNATURE_ENCODING"
	ErrorInvalidVerifiedProgram ErrorCode = "INVALID_VERIFIED_PROGRAM"
	ErrorSeedHashMismatch       ErrorCode = "SEED_HASH_MISMATCH"
	ErrorSeedHashFailure        ErrorCode = "SEED_HASH_FAILURE"
	ErrorStreamIDMismatch       ErrorCode = "STREAM_ID_MISMATCH"
	ErrorPublisherKeyMismatch   ErrorCode = "PUBLISHER_KEY_MISMATCH"
	ErrorPayloadHashMismatch    ErrorCode = "PAYLOAD_HASH_MISMATCH"
	ErrorSignatureMismatch      ErrorCode = "SIGNATURE_MISMATCH"
	ErrorNodeIDMismatch         ErrorCode = "NODE_ID_MISMATCH"
	ErrorInvalidNodeSequence    ErrorCode = "INVALID_NODE_SEQUENCE"
	ErrorInvalidReference       ErrorCode = "INVALID_REFERENCE"
	ErrorInvalidMediaContainer  ErrorCode = "INVALID_MEDIA_CONTAINER"
	ErrorUnsupportedMediaType   ErrorCode = "UNSUPPORTED_MEDIA_TYPE"
	ErrorNodeIDOverflow         ErrorCode = "NODE_ID_OVERFLOW"
	ErrorTrailingData           ErrorCode = "TRAILING_DATA"
	ErrorRandomSourceFailure    ErrorCode = "RANDOM_SOURCE_FAILURE"
	ErrorReadFailure            ErrorCode = "READ_FAILURE"
	ErrorWriteFailure           ErrorCode = "WRITE_FAILURE"
	ErrorSignerFailure          ErrorCode = "SIGNER_FAILURE"
	ErrorCancelled              ErrorCode = "CANCELLED"
)

// Error 是 SDK 对外返回的带稳定 Code 的错误。
type Error struct {
	// Code 是调用方应判断的机器可读错误代码。
	Code ErrorCode
	// Err 是底层原因；其自然语言内容不属于协议 API。
	Err error
}

func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Err == nil {
		return string(e.Code)
	}
	return fmt.Sprintf("%s: %v", e.Code, e.Err)
}

func (e *Error) Unwrap() error { return e.Err }

// NewError 创建带稳定错误代码的错误。
func NewError(code ErrorCode, err error) *Error {
	return &Error{Code: code, Err: err}
}

// CodeOf 返回错误的稳定代码；未知错误返回空字符串。
func CodeOf(err error) ErrorCode {
	var coded *Error
	if errors.As(err, &coded) {
		return coded.Code
	}
	return ""
}

// IsCode 判断错误是否属于指定稳定代码。
func IsCode(err error, code ErrorCode) bool { return CodeOf(err) == code }
