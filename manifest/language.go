package manifest

import (
	"regexp"
	"strings"
)

const manifestSchema = "bsv8.program-manifest"

var (
	languagePattern   = regexp.MustCompile(`^[A-Za-z]{2,3}(?:-[A-Za-z]{4})?(?:-(?:[A-Za-z]{2}|[0-9]{3}))?$`)
	identifierPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	seedHashPattern   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	sessionIDPattern  = regexp.MustCompile(`^live_[A-Za-z0-9_-]{1,96}$`)
)

// NormalizeLanguageTag 校验 v1 语言结构并统一大小写。无效结构返回 INVALID_LANGUAGE，Path 为空字符串。
func NormalizeLanguageTag(tag string) (string, error) {
	normalized, ok := normalizeLanguageTag(tag)
	if !ok {
		return "", newError(ErrorInvalidLanguage, "", "invalid v1 language tag")
	}
	return normalized, nil
}

func normalizeLanguageTag(tag string) (string, bool) {
	if !languagePattern.MatchString(tag) {
		return "", false
	}
	parts := strings.Split(tag, "-")
	primary := strings.ToLower(parts[0])
	if primary == "und" && len(parts) != 1 {
		return "", false
	}
	var builder strings.Builder
	builder.WriteString(primary)
	for index := 1; index < len(parts); index++ {
		part := parts[index]
		builder.WriteByte('-')
		switch {
		case len(part) == 4:
			builder.WriteString(strings.ToUpper(part[:1]))
			builder.WriteString(strings.ToLower(part[1:]))
		case len(part) == 2:
			builder.WriteString(strings.ToUpper(part))
		default:
			builder.WriteString(part)
		}
	}
	return builder.String(), true
}
