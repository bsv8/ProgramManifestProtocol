// Package cborcodec 提供 StreamSeed V1 使用的严格 RFC 8949 core CBOR 小工具。
//
// 这里故意不知道 ProgramInfo、Node 或其他业务字段；业务层负责固定数组的字段顺序、
// 语义限制以及解码后重编码比较。
package cborcodec

import (
	"encoding/binary"
	"fmt"
	"math"
	"unicode/utf8"

	"github.com/bsv8/StreamSeed/protocol"
)

// Encoder 是只输出 definite-length、最短头部编码的 CBOR encoder。
type Encoder struct {
	data []byte
}

// NewEncoder 创建一个带建议容量的 encoder。
func NewEncoder(capacity int) *Encoder {
	if capacity < 0 {
		capacity = 0
	}
	return &Encoder{data: make([]byte, 0, capacity)}
}

// Array 写入固定长度数组头。
func (e *Encoder) Array(length int) {
	if length < 0 {
		return
	}
	e.writeHead(4, uint64(length))
}

// Uint 写入无符号整数的最短 CBOR 编码。
func (e *Encoder) Uint(value uint64) { e.writeHead(0, value) }

// Bytes 写入 definite-length byte string，并复制内容到结果缓冲区。
func (e *Encoder) Bytes(value []byte) {
	e.writeHead(2, uint64(len(value)))
	e.data = append(e.data, value...)
}

// Text 写入 UTF-8 definite-length text string。调用方应在业务层先完成 UTF-8/NFC 校验。
func (e *Encoder) Text(value string) {
	e.writeHead(3, uint64(len(value)))
	e.data = append(e.data, value...)
}

// Raw 追加已经编码的 CBOR 字节；业务层只应传入已严格校验的 exact bytes。
func (e *Encoder) Raw(value []byte) { e.data = append(e.data, value...) }

// BytesCopy 返回独立的完整 CBOR 字节。
func (e *Encoder) BytesCopy() []byte { return append([]byte(nil), e.data...) }

func (e *Encoder) writeHead(major byte, value uint64) {
	const (
		aiOne   = 24
		aiTwo   = 25
		aiFour  = 26
		aiEight = 27
	)
	switch {
	case value < 24:
		e.data = append(e.data, major<<5|byte(value))
	case value <= math.MaxUint8:
		e.data = append(e.data, major<<5|aiOne, byte(value))
	case value <= math.MaxUint16:
		e.data = append(e.data, major<<5|aiTwo, 0, 0)
		binary.BigEndian.PutUint16(e.data[len(e.data)-2:], uint16(value))
	case value <= math.MaxUint32:
		e.data = append(e.data, major<<5|aiFour, 0, 0, 0, 0)
		binary.BigEndian.PutUint32(e.data[len(e.data)-4:], uint32(value))
	default:
		e.data = append(e.data, major<<5|aiEight, 0, 0, 0, 0, 0, 0, 0, 0)
		binary.BigEndian.PutUint64(e.data[len(e.data)-8:], value)
	}
}

// Decoder 是拒绝 indefinite-length、map、tag、float、simple value 和非最短头部的 decoder。
type Decoder struct {
	data    []byte
	pos     int
	maxItem uint64
}

// NewDecoder 创建 decoder。maxItem 限制单个 byte/text string 的长度，0 表示不额外限制。
func NewDecoder(data []byte, maxItem uint64) *Decoder {
	return &Decoder{data: data, maxItem: maxItem}
}

// ReadArray 读取 definite-length array，并返回元素数；不会为元素分配内存。
func (d *Decoder) ReadArray() (int, error) {
	major, value, err := d.readHead()
	if err != nil {
		return 0, err
	}
	if major != 4 {
		return 0, protocol.NewError(protocol.ErrorInvalidCBOR, fmt.Errorf("expected array, got major type %d", major))
	}
	if value > uint64(math.MaxInt) {
		return 0, protocol.NewError(protocol.ErrorInvalidLength, fmt.Errorf("array length %d overflows int", value))
	}
	return int(value), nil
}

// ReadUint 读取无符号整数。
func (d *Decoder) ReadUint() (uint64, error) {
	major, value, err := d.readHead()
	if err != nil {
		return 0, err
	}
	if major != 0 {
		return 0, protocol.NewError(protocol.ErrorInvalidCBOR, fmt.Errorf("expected uint, got major type %d", major))
	}
	return value, nil
}

// ReadBytes 读取 byte string，并返回副本。
func (d *Decoder) ReadBytes() ([]byte, error) {
	return d.ReadBytesMax(0)
}

// ReadBytesMax 读取 byte string，并在分配前应用更小的字段上限；0 表示使用 decoder 默认上限。
func (d *Decoder) ReadBytesMax(maxItem uint64) ([]byte, error) {
	major, length, err := d.readHead()
	if err != nil {
		return nil, err
	}
	if major != 2 {
		return nil, protocol.NewError(protocol.ErrorInvalidCBOR, fmt.Errorf("expected byte string, got major type %d", major))
	}
	return d.readStringBytes(length, maxItem)
}

// ReadText 读取 UTF-8 text string。返回 Go string 的独立值。
func (d *Decoder) ReadText() (string, error) {
	return d.ReadTextMax(0)
}

// ReadTextMax 读取 text string，并在分配前应用更小的字段上限；0 表示使用 decoder 默认上限。
func (d *Decoder) ReadTextMax(maxItem uint64) (string, error) {
	major, length, err := d.readHead()
	if err != nil {
		return "", err
	}
	if major != 3 {
		return "", protocol.NewError(protocol.ErrorInvalidCBOR, fmt.Errorf("expected text string, got major type %d", major))
	}
	value, err := d.readStringBytes(length, maxItem)
	if err != nil {
		return "", err
	}
	if !utf8.Valid(value) {
		return "", protocol.NewError(protocol.ErrorInvalidUTF8, fmt.Errorf("text string is not valid UTF-8"))
	}
	return string(value), nil
}

// RequireEOF 要求 decoder 恰好消费完整输入，拒绝尾随字节。
func (d *Decoder) RequireEOF() error {
	if d.pos != len(d.data) {
		return protocol.NewError(protocol.ErrorTrailingData, fmt.Errorf("%d trailing bytes", len(d.data)-d.pos))
	}
	return nil
}

// Position 返回已消费字节数，供顶层路由读取 version/kind。
func (d *Decoder) Position() int { return d.pos }

func (d *Decoder) readHead() (major byte, value uint64, err error) {
	if d.pos >= len(d.data) {
		return 0, 0, protocol.NewError(protocol.ErrorInvalidCBOR, fmt.Errorf("unexpected end of input"))
	}
	first := d.data[d.pos]
	d.pos++
	major = first >> 5
	ai := first & 0x1f
	switch {
	case ai < 24:
		value = uint64(ai)
	case ai == 24:
		value, err = d.readUintN(1)
		if err != nil {
			return 0, 0, err
		}
		if value < 24 {
			return 0, 0, protocol.NewError(protocol.ErrorNonCanonicalCBOR, fmt.Errorf("non-shortest one-byte argument"))
		}
	case ai == 25:
		value, err = d.readUintN(2)
		if err != nil {
			return 0, 0, err
		}
		if value <= math.MaxUint8 {
			return 0, 0, protocol.NewError(protocol.ErrorNonCanonicalCBOR, fmt.Errorf("non-shortest two-byte argument"))
		}
	case ai == 26:
		value, err = d.readUintN(4)
		if err != nil {
			return 0, 0, err
		}
		if value <= math.MaxUint16 {
			return 0, 0, protocol.NewError(protocol.ErrorNonCanonicalCBOR, fmt.Errorf("non-shortest four-byte argument"))
		}
	case ai == 27:
		value, err = d.readUintN(8)
		if err != nil {
			return 0, 0, err
		}
		if value <= math.MaxUint32 {
			return 0, 0, protocol.NewError(protocol.ErrorNonCanonicalCBOR, fmt.Errorf("non-shortest eight-byte argument"))
		}
	case ai == 31:
		return 0, 0, protocol.NewError(protocol.ErrorNonCanonicalCBOR, fmt.Errorf("indefinite-length item is forbidden"))
	default:
		return 0, 0, protocol.NewError(protocol.ErrorInvalidCBOR, fmt.Errorf("reserved additional information %d", ai))
	}
	return major, value, nil
}

func (d *Decoder) readUintN(size int) (uint64, error) {
	if size <= 0 || size > 8 || len(d.data)-d.pos < size {
		return 0, protocol.NewError(protocol.ErrorInvalidCBOR, fmt.Errorf("truncated CBOR argument"))
	}
	start := d.pos
	d.pos += size
	switch size {
	case 1:
		return uint64(d.data[start]), nil
	case 2:
		return uint64(binary.BigEndian.Uint16(d.data[start:d.pos])), nil
	case 4:
		return uint64(binary.BigEndian.Uint32(d.data[start:d.pos])), nil
	case 8:
		return binary.BigEndian.Uint64(d.data[start:d.pos]), nil
	default:
		return 0, protocol.NewError(protocol.ErrorInvalidCBOR, fmt.Errorf("unsupported argument size %d", size))
	}
}

func (d *Decoder) readStringBytes(length uint64, requestedMax uint64) ([]byte, error) {
	limit := d.maxItem
	if requestedMax != 0 && (limit == 0 || requestedMax < limit) {
		limit = requestedMax
	}
	if limit != 0 && length > limit {
		return nil, protocol.NewError(protocol.ErrorFieldTooLarge, fmt.Errorf("item length %d exceeds %d", length, limit))
	}
	if length > uint64(len(d.data)-d.pos) {
		return nil, protocol.NewError(protocol.ErrorInvalidCBOR, fmt.Errorf("truncated string or byte string"))
	}
	start := d.pos
	d.pos += int(length)
	return append([]byte(nil), d.data[start:d.pos]...), nil
}
