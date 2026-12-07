package agentpki

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	// MaxSlugLen is the maximum length of an agent workspace slug in ASCII bytes.
	MaxSlugLen = 40
	// NameSeqDigits is the fixed decimal width of gateway-assigned name digits.
	NameSeqDigits = 8
	// MaxNameSeq is the highest counter value representable in NameSeqDigits.
	MaxNameSeq uint32 = 99_999_999
	// DefaultSlug is used when normalization produces an empty string.
	DefaultSlug = "agent"
)

// NormalizeSlug maps an arbitrary workspace basename to a valid slug:
// ASCII letters are lowercased, non-[a-z0-9] bytes become hyphens, repeated
// hyphens are collapsed, leading/trailing hyphens are trimmed, and names over
// 40 bytes prefer the last segment boundary at or before 40 bytes (otherwise
// cut at 40 and trimmed). An empty result becomes "agent".
func NormalizeSlug(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	prevHyphen := true // suppresses leading hyphens
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c >= 'A' && c <= 'Z':
			b.WriteByte(c - 'A' + 'a')
			prevHyphen = false
		case (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'):
			b.WriteByte(c)
			prevHyphen = false
		default:
			if !prevHyphen {
				b.WriteByte('-')
				prevHyphen = true
			}
		}
	}
	s := strings.Trim(b.String(), "-")
	if len(s) > MaxSlugLen {
		if s[MaxSlugLen] == '-' {
			s = s[:MaxSlugLen]
		} else if idx := strings.LastIndexByte(s[:MaxSlugLen], '-'); idx > 0 {
			s = s[:idx]
		} else {
			s = strings.TrimRight(s[:MaxSlugLen], "-")
		}
	}
	if s == "" {
		return DefaultSlug
	}
	return s
}

// ValidateSlug checks that slug matches ^[a-z0-9]+(-[a-z0-9]+)*$ and is 1..40
// ASCII bytes.
func ValidateSlug(slug string) error {
	if len(slug) == 0 || len(slug) > MaxSlugLen {
		return fmt.Errorf("agentpki: slug must be 1..%d ASCII bytes (got %d)", MaxSlugLen, len(slug))
	}
	prevHyphen := true
	for i := 0; i < len(slug); i++ {
		c := slug[i]
		switch {
		case (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'):
			prevHyphen = false
		case c == '-':
			if prevHyphen {
				return fmt.Errorf("agentpki: invalid slug %q", slug)
			}
			prevHyphen = true
		default:
			return fmt.Errorf("agentpki: invalid slug %q", slug)
		}
	}
	if prevHyphen {
		return fmt.Errorf("agentpki: invalid slug %q", slug)
	}
	return nil
}

// FormatName constructs the canonical "<slug>-<8 ASCII decimal digits>" name.
func FormatName(slug string, seq uint32) (string, error) {
	if err := ValidateSlug(slug); err != nil {
		return "", err
	}
	if seq > MaxNameSeq {
		return "", fmt.Errorf("agentpki: sequence %d exceeds max %d", seq, MaxNameSeq)
	}
	return fmt.Sprintf("%s-%08d", slug, seq), nil
}

// ValidateName parses and validates a canonical "<slug>-<8 ASCII decimal digits>"
// enrollment name.
func ValidateName(name string) (slug string, seq uint32, err error) {
	minLen := 1 + 1 + NameSeqDigits
	maxLen := MaxSlugLen + 1 + NameSeqDigits
	if len(name) < minLen || len(name) > maxLen {
		return "", 0, errors.New("agentpki: invalid enrollment name length")
	}
	sepIdx := len(name) - NameSeqDigits - 1
	if name[sepIdx] != '-' {
		return "", 0, errors.New("agentpki: enrollment name must end with -<8 digits>")
	}
	slug = name[:sepIdx]
	if err := ValidateSlug(slug); err != nil {
		return "", 0, err
	}
	digits := name[sepIdx+1:]
	for i := 0; i < NameSeqDigits; i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return "", 0, errors.New("agentpki: enrollment name suffix must be 8 ASCII digits")
		}
	}
	n, err := strconv.ParseUint(digits, 10, 32)
	if err != nil || n > uint64(MaxNameSeq) {
		return "", 0, errors.New("agentpki: invalid enrollment name sequence")
	}
	return slug, uint32(n), nil
}
