package manifest

import (
	"errors"
	"fmt"
)

// ErrorCode 是节目单 SDK 的稳定机器可读错误分类。
type ErrorCode string

const (
	ErrorInvalidCBOR        ErrorCode = "INVALID_CBOR"
	ErrorInvalidSchema      ErrorCode = "INVALID_SCHEMA"
	ErrorUnsupportedVersion ErrorCode = "UNSUPPORTED_VERSION"
	ErrorInvalidLanguage    ErrorCode = "INVALID_LANGUAGE"
	ErrorNonCanonical       ErrorCode = "NON_CANONICAL"
)

// Error 包含稳定错误码和 RFC 6901 JSON Pointer。文件整体错误的 Path 为空字符串。
type Error struct {
	Code ErrorCode
	Path string
	Err  error
}

func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Err == nil {
		return string(e.Code)
	}
	return fmt.Sprintf("%s at %s: %v", e.Code, e.Path, e.Err)
}

func (e *Error) Unwrap() error { return e.Err }

func newError(code ErrorCode, path string, format string, args ...any) *Error {
	return &Error{Code: code, Path: path, Err: fmt.Errorf(format, args...)}
}

// CodeOf 返回节目单错误的稳定代码；未知错误返回空字符串。
func CodeOf(err error) ErrorCode {
	var coded *Error
	if errors.As(err, &coded) {
		return coded.Code
	}
	return ""
}

// PathOf 返回节目单错误的 JSON Pointer；未知错误返回空字符串。
func PathOf(err error) string {
	var coded *Error
	if errors.As(err, &coded) {
		return coded.Path
	}
	return ""
}
