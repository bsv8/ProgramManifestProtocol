package manifest

import (
	"bytes"
	"encoding/binary"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

type cborKind uint8

const (
	cborUint cborKind = iota
	cborNegative
	cborBytes
	cborText
	cborArray
	cborMapKind
	cborOther
)

type cborMapEntry struct {
	key      string
	keyBytes []byte
	value    *cborValue
}

type cborMap struct {
	entries []cborMapEntry
	index   map[string]int
}

type cborValue struct {
	kind       cborKind
	uint       uint64
	bytes      []byte
	text       string
	array      []*cborValue
	object     *cborMap
	indefinite bool
	declared   uint64
}

type cborPathNode struct {
	parent  *cborPathNode
	segment string
}

func childPath(parent *cborPathNode, segment string) *cborPathNode {
	return &cborPathNode{parent: parent, segment: segment}
}

func renderPath(node *cborPathNode) string {
	if node == nil {
		return ""
	}
	segments := make([]string, 0, 8)
	for current := node; current != nil; current = current.parent {
		segments = append(segments, current.segment)
	}
	var builder strings.Builder
	for index := len(segments) - 1; index >= 0; index-- {
		builder.WriteByte('/')
		builder.WriteString(strings.ReplaceAll(strings.ReplaceAll(segments[index], "~", "~0"), "/", "~1"))
	}
	return builder.String()
}

func pointerChild(path, segment string) string {
	return path + "/" + strings.ReplaceAll(strings.ReplaceAll(segment, "~", "~0"), "/", "~1")
}

type cborParser struct {
	data         []byte
	pos          int
	nonCanonical bool
}

type cborFrame struct {
	value            *cborValue
	path             *cborPathNode
	state            uint8
	indefinite       bool
	remaining        uint64
	pendingKey       string
	pendingKeyBytes  []byte
	previousKeyBytes []byte
	index            int
}

func newCBORFrame(value *cborValue, path *cborPathNode) cborFrame {
	return cborFrame{value: value, path: path, indefinite: value.indefinite, remaining: value.declared}
}

func parseCBORDocument(data []byte) (*cborValue, bool, error) {
	parser := cborParser{data: data}
	if len(data) == 0 {
		return nil, false, newError(ErrorInvalidCBOR, "", "empty CBOR document")
	}
	root, err := parser.readValue(nil)
	if err != nil {
		return nil, false, err
	}
	stack := make([]cborFrame, 0, 16)
	if root.kind == cborArray || root.kind == cborMapKind {
		stack = append(stack, newCBORFrame(root, nil))
	}
	for len(stack) > 0 {
		top := &stack[len(stack)-1]
		if top.value.kind == cborArray {
			if top.indefinite {
				if parser.takeBreak() {
					stack = stack[:len(stack)-1]
					continue
				}
			} else if top.remaining == 0 {
				stack = stack[:len(stack)-1]
				continue
			}
			path := childPath(top.path, strconv.Itoa(top.index))
			child, err := parser.readValue(path)
			if err != nil {
				return nil, false, err
			}
			top.value.array = append(top.value.array, child)
			top.index++
			if !top.indefinite {
				top.remaining--
			}
			if child.kind == cborArray || child.kind == cborMapKind {
				stack = append(stack, newCBORFrame(child, path))
			}
			continue
		}

		if top.state == 0 {
			if top.indefinite {
				if parser.takeBreak() {
					stack = stack[:len(stack)-1]
					continue
				}
			} else if top.remaining == 0 {
				stack = stack[:len(stack)-1]
				continue
			}
			keyValue, err := parser.readValue(top.path)
			if err != nil {
				return nil, false, err
			}
			if keyValue.kind != cborText {
				return nil, false, newError(ErrorInvalidCBOR, renderPath(top.path), "CBOR map keys must be text strings")
			}
			keyBytes := canonicalCBOR(keyValue)
			keyPath := childPath(top.path, keyValue.text)
			if _, exists := top.value.object.index[keyValue.text]; exists {
				return nil, false, newError(ErrorInvalidCBOR, renderPath(keyPath), "duplicate CBOR map key")
			}
			if top.previousKeyBytes != nil && bytes.Compare(top.previousKeyBytes, keyBytes) > 0 {
				parser.nonCanonical = true
			}
			top.pendingKey = keyValue.text
			top.pendingKeyBytes = keyBytes
			top.previousKeyBytes = keyBytes
			top.state = 1
			continue
		}

		path := childPath(top.path, top.pendingKey)
		child, err := parser.readValue(path)
		if err != nil {
			return nil, false, err
		}
		top.value.object.index[top.pendingKey] = len(top.value.object.entries)
		top.value.object.entries = append(top.value.object.entries, cborMapEntry{
			key: top.pendingKey, keyBytes: top.pendingKeyBytes, value: child,
		})
		top.pendingKey = ""
		top.pendingKeyBytes = nil
		top.state = 0
		if !top.indefinite {
			top.remaining--
		}
		if child.kind == cborArray || child.kind == cborMapKind {
			stack = append(stack, newCBORFrame(child, path))
		}
	}
	if parser.pos != len(data) {
		return nil, false, newError(ErrorInvalidCBOR, "", "trailing bytes after root CBOR value")
	}
	return root, parser.nonCanonical, nil
}

func (p *cborParser) readValue(path *cborPathNode) (*cborValue, error) {
	if p.pos >= len(p.data) {
		return nil, newError(ErrorInvalidCBOR, renderPath(path), "unexpected end of input")
	}
	major, argument, indefinite, err := p.readHead()
	if err != nil {
		return nil, newError(ErrorInvalidCBOR, renderPath(path), "%v", err)
	}
	switch major {
	case 0:
		return &cborValue{kind: cborUint, uint: argument}, nil
	case 1:
		return &cborValue{kind: cborNegative, uint: argument}, nil
	case 2:
		if indefinite {
			p.nonCanonical = true
			value, err := p.readIndefiniteBytes(path, false)
			if err != nil {
				return nil, err
			}
			return &cborValue{kind: cborBytes, bytes: value}, nil
		}
		value, err := p.readStringBytes(argument, path)
		if err != nil {
			return nil, err
		}
		return &cborValue{kind: cborBytes, bytes: value}, nil
	case 3:
		if indefinite {
			p.nonCanonical = true
			value, err := p.readIndefiniteBytes(path, true)
			if err != nil {
				return nil, err
			}
			return &cborValue{kind: cborText, text: string(value)}, nil
		}
		value, err := p.readStringBytes(argument, path)
		if err != nil {
			return nil, err
		}
		if !utf8.Valid(value) {
			return nil, newError(ErrorInvalidCBOR, renderPath(path), "CBOR text string is not valid UTF-8")
		}
		return &cborValue{kind: cborText, text: string(value)}, nil
	case 4:
		p.markIndefinite(indefinite)
		return &cborValue{kind: cborArray, array: make([]*cborValue, 0), indefinite: indefinite, declared: argument}, nil
	case 5:
		p.markIndefinite(indefinite)
		return &cborValue{kind: cborMapKind, object: &cborMap{index: make(map[string]int)}, indefinite: indefinite, declared: argument}, nil
	case 6:
		return nil, newError(ErrorInvalidCBOR, renderPath(path), "CBOR tags are not allowed")
	case 7:
		if indefinite {
			return nil, newError(ErrorInvalidCBOR, renderPath(path), "unexpected CBOR break")
		}
		return &cborValue{kind: cborOther}, nil
	default:
		return nil, newError(ErrorInvalidCBOR, renderPath(path), "unsupported CBOR major type")
	}
}

func (p *cborParser) readHead() (major byte, argument uint64, indefinite bool, err error) {
	first := p.data[p.pos]
	p.pos++
	major = first >> 5
	additional := first & 0x1f
	switch {
	case additional < 24:
		return major, uint64(additional), false, nil
	case additional == 24:
		argument, err = p.readUintN(1)
		if argument < 24 {
			p.nonCanonical = true
		}
	case additional == 25:
		argument, err = p.readUintN(2)
		if major != 7 && argument <= math.MaxUint8 {
			p.nonCanonical = true
		}
	case additional == 26:
		argument, err = p.readUintN(4)
		if major != 7 && argument <= math.MaxUint16 {
			p.nonCanonical = true
		}
	case additional == 27:
		argument, err = p.readUintN(8)
		if major != 7 && argument <= math.MaxUint32 {
			p.nonCanonical = true
		}
	case additional == 31:
		if major < 2 || major > 5 {
			return 0, 0, false, newError(ErrorInvalidCBOR, "", "indefinite-length header is only valid for byte strings, text strings, arrays and maps")
		}
		return major, 0, true, nil
	default:
		return 0, 0, false, newError(ErrorInvalidCBOR, "", "reserved CBOR additional information")
	}
	return major, argument, false, err
}

func (p *cborParser) markIndefinite(indefinite bool) {
	if indefinite {
		p.nonCanonical = true
	}
}

func (p *cborParser) readUintN(size int) (uint64, error) {
	if len(p.data)-p.pos < size {
		return 0, newError(ErrorInvalidCBOR, "", "truncated CBOR argument")
	}
	start := p.pos
	p.pos += size
	switch size {
	case 1:
		return uint64(p.data[start]), nil
	case 2:
		return uint64(binary.BigEndian.Uint16(p.data[start:p.pos])), nil
	case 4:
		return uint64(binary.BigEndian.Uint32(p.data[start:p.pos])), nil
	case 8:
		return binary.BigEndian.Uint64(p.data[start:p.pos]), nil
	default:
		return 0, newError(ErrorInvalidCBOR, "", "unsupported CBOR argument size")
	}
}

func (p *cborParser) readStringBytes(length uint64, path *cborPathNode) ([]byte, error) {
	if length > uint64(len(p.data)-p.pos) {
		return nil, newError(ErrorInvalidCBOR, renderPath(path), "truncated CBOR byte or text string")
	}
	start := p.pos
	p.pos += int(length)
	return append([]byte(nil), p.data[start:p.pos]...), nil
}

func (p *cborParser) readIndefiniteBytes(path *cborPathNode, text bool) ([]byte, error) {
	var output bytes.Buffer
	for {
		if p.pos >= len(p.data) {
			return nil, newError(ErrorInvalidCBOR, renderPath(path), "unterminated indefinite CBOR string")
		}
		if p.takeBreak() {
			return output.Bytes(), nil
		}
		major, length, indefinite, err := p.readHead()
		if err != nil {
			return nil, newError(ErrorInvalidCBOR, renderPath(path), "%v", err)
		}
		expected := byte(2)
		if text {
			expected = 3
		}
		if major != expected || indefinite {
			return nil, newError(ErrorInvalidCBOR, renderPath(path), "invalid indefinite CBOR string chunk")
		}
		chunk, err := p.readStringBytes(length, path)
		if err != nil {
			return nil, err
		}
		if text && !utf8.Valid(chunk) {
			return nil, newError(ErrorInvalidCBOR, renderPath(path), "CBOR text chunk is not valid UTF-8")
		}
		output.Write(chunk)
	}
}

func (p *cborParser) takeBreak() bool {
	if p.pos < len(p.data) && p.data[p.pos] == 0xff {
		p.pos++
		return true
	}
	return false
}

func canonicalCBOR(value *cborValue) []byte {
	var output bytes.Buffer
	appendCanonicalCBOR(&output, value)
	return output.Bytes()
}

func appendCanonicalCBOR(output *bytes.Buffer, value *cborValue) {
	switch value.kind {
	case cborUint:
		appendCBORHead(output, 0, value.uint)
	case cborBytes:
		appendCBORHead(output, 2, uint64(len(value.bytes)))
		output.Write(value.bytes)
	case cborText:
		appendCBORHead(output, 3, uint64(len(value.text)))
		output.WriteString(value.text)
	case cborArray:
		appendCBORHead(output, 4, uint64(len(value.array)))
		for _, child := range value.array {
			appendCanonicalCBOR(output, child)
		}
	case cborMapKind:
		entries := append([]cborMapEntry(nil), value.object.entries...)
		sort.Slice(entries, func(left, right int) bool {
			return bytes.Compare(entries[left].keyBytes, entries[right].keyBytes) < 0
		})
		appendCBORHead(output, 5, uint64(len(entries)))
		for _, entry := range entries {
			output.Write(entry.keyBytes)
			appendCanonicalCBOR(output, entry.value)
		}
	}
}

func appendCBORHead(output *bytes.Buffer, major byte, value uint64) {
	switch {
	case value < 24:
		output.WriteByte(major<<5 | byte(value))
	case value <= math.MaxUint8:
		output.WriteByte(major<<5 | 24)
		output.WriteByte(byte(value))
	case value <= math.MaxUint16:
		output.WriteByte(major<<5 | 25)
		var encoded [2]byte
		binary.BigEndian.PutUint16(encoded[:], uint16(value))
		output.Write(encoded[:])
	case value <= math.MaxUint32:
		output.WriteByte(major<<5 | 26)
		var encoded [4]byte
		binary.BigEndian.PutUint32(encoded[:], uint32(value))
		output.Write(encoded[:])
	default:
		output.WriteByte(major<<5 | 27)
		var encoded [8]byte
		binary.BigEndian.PutUint64(encoded[:], value)
		output.Write(encoded[:])
	}
}

func cborMapValue(object map[string]*cborValue) *cborValue {
	value := &cborValue{kind: cborMapKind, object: &cborMap{index: make(map[string]int, len(object))}}
	for key, child := range object {
		keyValue := &cborValue{kind: cborText, text: key}
		value.object.index[key] = len(value.object.entries)
		value.object.entries = append(value.object.entries, cborMapEntry{key: key, keyBytes: canonicalCBOR(keyValue), value: child})
	}
	return value
}

func cborTextValue(value string) *cborValue {
	return &cborValue{kind: cborText, text: value}
}

func cborUintValue(value uint64) *cborValue {
	return &cborValue{kind: cborUint, uint: value}
}

func cborBytesValue(value []byte) *cborValue {
	return &cborValue{kind: cborBytes, bytes: append([]byte(nil), value...)}
}
