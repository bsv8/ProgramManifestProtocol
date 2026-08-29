package program

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"unicode/utf8"

	"github.com/bsv8/StreamSeed/internal/cborcodec"
	"github.com/bsv8/StreamSeed/internal/ed25519strict"
	"github.com/bsv8/StreamSeed/protocol"
	"golang.org/x/text/unicode/norm"
)

// BuildProgramObject 规范化并编码 ProgramInfo，同时计算 stream ID。
func BuildProgramObject(info ProgramInfo) (ProgramObject, error) {
	normalized, err := normalizeForBuild(info)
	if err != nil {
		return ProgramObject{}, err
	}
	encoded := encodeProgramInfo(normalized)
	digest := sha256.Sum256(encoded)
	streamID, err := protocol.NewStreamID(digest[:])
	if err != nil {
		return ProgramObject{}, err
	}
	return ProgramObject{
		ProgramInfo: normalized,
		StreamID:    streamID,
		bytes:       append([]byte(nil), encoded...),
	}, nil
}

// EncodeProgramInfo 将 ProgramInfo 编码为唯一的 V1 deterministic-CBOR。
// 该函数会做与构造器相同的 NFC 和字段约束检查，但不会计算 stream ID。
func EncodeProgramInfo(info ProgramInfo) ([]byte, error) {
	normalized, err := normalizeForBuild(info)
	if err != nil {
		return nil, err
	}
	return encodeProgramInfo(normalized), nil
}

// DecodeProgramObject 只做严格结构解析，不建立 stream ID 或发布者信任。
func DecodeProgramObject(data []byte) (DecodedProgram, error) {
	if len(data) > protocol.MaxProgramObjectSize {
		return DecodedProgram{}, protocol.NewError(protocol.ErrorFieldTooLarge, fmt.Errorf("program object size %d exceeds %d", len(data), protocol.MaxProgramObjectSize))
	}
	info, err := decodeProgramInfo(data)
	if err != nil {
		return DecodedProgram{}, err
	}
	return DecodedProgram{ProgramInfo: info, objectBytes: append([]byte(nil), data...)}, nil
}

// VerifyProgramObject 先验证完整对象的 SHA-256，再严格解析并返回 VerifiedProgram。
func VerifyProgramObject(expectedID protocol.StreamID, data []byte) (VerifiedProgram, error) {
	if len(data) > protocol.MaxProgramObjectSize {
		return VerifiedProgram{}, protocol.NewError(protocol.ErrorFieldTooLarge, fmt.Errorf("program object size %d exceeds %d", len(data), protocol.MaxProgramObjectSize))
	}
	digest := sha256.Sum256(data)
	if !bytes.Equal(digest[:], expectedID[:]) {
		return VerifiedProgram{}, protocol.NewError(protocol.ErrorStreamIDMismatch, fmt.Errorf("program object hash does not match expected stream ID"))
	}
	decoded, err := DecodeProgramObject(data)
	if err != nil {
		return VerifiedProgram{}, err
	}
	return newVerifiedProgram(decoded.ProgramInfo, expectedID, data), nil
}

func encodeProgramInfo(info ProgramInfo) []byte {
	encoder := cborcodec.NewEncoder(256)
	encoder.Array(protocol.ProgramInfoArrayLength)
	encoder.Uint(protocol.WireVersion)
	encoder.Uint(uint64(protocol.KindProgramInfo))
	encoder.Text(info.Name)
	encoder.Uint(info.PublishedAtMS)
	encoder.Bytes(info.PublisherPublicKey[:])
	encoder.Text(info.Description)
	encoder.Bytes(info.CoverSeedHash[:])
	encoder.Bytes(info.ReleaseSalt[:])
	return encoder.BytesCopy()
}

func decodeProgramInfo(data []byte) (ProgramInfo, error) {
	decoder := cborcodec.NewDecoder(data, protocol.MaxProgramObjectSize)
	length, err := decoder.ReadArray()
	if err != nil {
		return ProgramInfo{}, err
	}
	if length != protocol.ProgramInfoArrayLength {
		return ProgramInfo{}, protocol.NewError(protocol.ErrorInvalidLength, fmt.Errorf("ProgramInfo array length %d", length))
	}
	version, err := decoder.ReadUint()
	if err != nil {
		return ProgramInfo{}, err
	}
	if version != protocol.WireVersion {
		return ProgramInfo{}, protocol.NewError(protocol.ErrorUnsupportedVersion, fmt.Errorf("wire version %d", version))
	}
	kind, err := decoder.ReadUint()
	if err != nil {
		return ProgramInfo{}, err
	}
	if kind != uint64(protocol.KindProgramInfo) {
		return ProgramInfo{}, protocol.NewError(protocol.ErrorUnsupportedKind, fmt.Errorf("ProgramInfo kind %d", kind))
	}
	name, err := decoder.ReadTextMax(protocol.MaxNameBytes)
	if err != nil {
		return ProgramInfo{}, err
	}
	publishedAtMS, err := decoder.ReadUint()
	if err != nil {
		return ProgramInfo{}, err
	}
	publicKeyBytes, err := decoder.ReadBytesMax(protocol.DigestSize)
	if err != nil {
		return ProgramInfo{}, err
	}
	publicKey, err := protocol.NewPublicKey(publicKeyBytes)
	if err != nil {
		return ProgramInfo{}, protocol.NewError(protocol.ErrorInvalidPublicKey, err)
	}
	if !ed25519strict.IsValidPublicKey(publicKey[:]) {
		return ProgramInfo{}, protocol.NewError(protocol.ErrorInvalidPublicKey, fmt.Errorf("public key is not a strict Ed25519 point"))
	}
	description, err := decoder.ReadTextMax(protocol.MaxDescriptionBytes)
	if err != nil {
		return ProgramInfo{}, err
	}
	coverBytes, err := decoder.ReadBytesMax(protocol.DigestSize)
	if err != nil {
		return ProgramInfo{}, err
	}
	coverHash, err := protocol.NewDigest(coverBytes)
	if err != nil {
		return ProgramInfo{}, err
	}
	saltBytes, err := decoder.ReadBytesMax(protocol.DigestSize)
	if err != nil {
		return ProgramInfo{}, err
	}
	salt, err := protocol.NewReleaseSalt(saltBytes)
	if err != nil {
		return ProgramInfo{}, err
	}
	if err := decoder.RequireEOF(); err != nil {
		return ProgramInfo{}, err
	}
	info := ProgramInfo{
		Name:               name,
		PublishedAtMS:      publishedAtMS,
		PublisherPublicKey: publicKey,
		Description:        description,
		CoverSeedHash:      coverHash,
		ReleaseSalt:        salt,
	}
	if err := validateCanonicalText(info.Name, protocol.MaxNameBytes, false); err != nil {
		return ProgramInfo{}, err
	}
	if err := validateCanonicalText(info.Description, protocol.MaxDescriptionBytes, true); err != nil {
		return ProgramInfo{}, err
	}
	canonical := encodeProgramInfo(info)
	if !bytes.Equal(canonical, data) {
		return ProgramInfo{}, protocol.NewError(protocol.ErrorNonCanonicalCBOR, fmt.Errorf("ProgramInfo does not re-encode byte-for-byte"))
	}
	return info, nil
}

func normalizeForBuild(info ProgramInfo) (ProgramInfo, error) {
	var err error
	info.Name, err = normalizeText(info.Name, protocol.MaxNameBytes, false)
	if err != nil {
		return ProgramInfo{}, err
	}
	info.Description, err = normalizeText(info.Description, protocol.MaxDescriptionBytes, true)
	if err != nil {
		return ProgramInfo{}, err
	}
	if !ed25519strict.IsValidPublicKey(info.PublisherPublicKey[:]) {
		return ProgramInfo{}, protocol.NewError(protocol.ErrorInvalidPublicKey, fmt.Errorf("public key is not a strict Ed25519 point"))
	}
	if info.ReleaseSalt.IsZero() {
		return ProgramInfo{}, protocol.NewError(protocol.ErrorInvalidLength, fmt.Errorf("release salt must not be all zero"))
	}
	return info, nil
}

func normalizeText(value string, limit int, allowEmpty bool) (string, error) {
	if !utf8.ValidString(value) {
		return "", protocol.NewError(protocol.ErrorInvalidUTF8, fmt.Errorf("text is not valid UTF-8"))
	}
	value = norm.NFC.String(value)
	if err := validateCanonicalText(value, limit, allowEmpty); err != nil {
		return "", err
	}
	return value, nil
}

func validateCanonicalText(value string, limit int, allowEmpty bool) error {
	if !utf8.ValidString(value) {
		return protocol.NewError(protocol.ErrorInvalidUTF8, fmt.Errorf("text is not valid UTF-8"))
	}
	if norm.NFC.String(value) != value {
		return protocol.NewError(protocol.ErrorNonCanonicalText, fmt.Errorf("text is not Unicode NFC"))
	}
	length := len([]byte(value))
	if (!allowEmpty && length == 0) || length > limit {
		return protocol.NewError(protocol.ErrorInvalidLength, fmt.Errorf("text UTF-8 length %d outside allowed range", length))
	}
	return nil
}
