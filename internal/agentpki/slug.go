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
	// MaxNameSeq is the highest 0-based counter value allocated per slug
	// (up to 100,000,000 enrollments: bare slug, then slug-2 through slug-100000000).
	MaxNameSeq uint32 = 99_999_999
	// DefaultSlug is used when normalization produces an empty string.
	DefaultSlug = "agent"
	// SlugFormatHint describes the exact workspace slug grammar for CLI and API diagnostics.
	SlugFormatHint = "lowercase letters and digits in nonempty segments separated by single hyphens, max 40 chars, cannot end in -<digits>"
)

var (
	// ErrInvalidSlug reports a workspace slug that violates length, character, or suffix rules.
	ErrInvalidSlug = errors.New("agentpki: invalid slug")
	// ErrInvalidName reports an enrollment name that does not match the canonical grammar.
	ErrInvalidName = errors.New("agentpki: invalid enrollment name")
)

// NormalizeSlug maps an arbitrary workspace basename to a valid slug:
// ASCII letters are lowercased, non-[a-z0-9] bytes become hyphens, repeated
// hyphens are collapsed, leading/trailing hyphens are trimmed, names over
// 40 bytes prefer the last segment boundary at or before 40 bytes (otherwise
// cut at 40 and trimmed), and trailing -<digits> segments are stripped. An
// empty result becomes "agent".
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
	for {
		prefix, _, ok := splitDigitSuffix(s)
		if !ok {
			break
		}
		s = prefix
	}
	if s == "" {
		return DefaultSlug
	}
	return s
}

func splitDigitSuffix(s string) (prefix, digits string, ok bool) {
	idx := strings.LastIndexByte(s, '-')
	if idx <= 0 || idx == len(s)-1 {
		return "", "", false
	}
	suffix := s[idx+1:]
	for i := 0; i < len(suffix); i++ {
		if suffix[i] < '0' || suffix[i] > '9' {
			return "", "", false
		}
	}
	return s[:idx], suffix, true
}

// ValidateSlug checks that slug matches ^[a-z0-9]+(-[a-z0-9]+)*$, is 1..40
// ASCII bytes, and does not end in -<digits> (reserved for sequence suffixes
// such as slug-2, slug-3).
func ValidateSlug(slug string) error {
	if len(slug) == 0 || len(slug) > MaxSlugLen {
		return fmt.Errorf("%w: must be 1..%d ASCII bytes (got %d)", ErrInvalidSlug, MaxSlugLen, len(slug))
	}
	prevHyphen := true
	for i := 0; i < len(slug); i++ {
		c := slug[i]
		switch {
		case (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'):
			prevHyphen = false
		case c == '-':
			if prevHyphen {
				return fmt.Errorf("%w: %q", ErrInvalidSlug, slug)
			}
			prevHyphen = true
		default:
			return fmt.Errorf("%w: %q", ErrInvalidSlug, slug)
		}
	}
	if prevHyphen {
		return fmt.Errorf("%w: %q", ErrInvalidSlug, slug)
	}
	if _, _, ok := splitDigitSuffix(slug); ok {
		return fmt.Errorf("%w: %q cannot end with -<digits>", ErrInvalidSlug, slug)
	}
	return nil
}

// FormatName constructs the canonical enrollment name for a slug and 0-based
// sequence number: the first enrollment (seq == 0) gets the bare slug, and
// subsequent enrollments (seq >= 1) get "<slug>-<seq+1>" (e.g. slug-2, slug-3).
func FormatName(slug string, seq uint32) (string, error) {
	if err := ValidateSlug(slug); err != nil {
		return "", err
	}
	if seq > MaxNameSeq {
		return "", fmt.Errorf("%w: sequence %d exceeds max %d", ErrInvalidName, seq, MaxNameSeq)
	}
	if seq == 0 {
		return slug, nil
	}
	return fmt.Sprintf("%s-%d", slug, uint64(seq)+1), nil
}

// ValidateName parses and validates an enrollment name:
//
//   - Bare form: "<slug>" with ValidateSlug(slug) == nil (seq == 0).
//   - Suffixed form: "<slug>-<n>" with ValidateSlug(slug) == nil, no leading
//     zero on n, and 2 <= n <= MaxNameSeq+1 (seq == n-1).
func ValidateName(name string) (slug string, seq uint32, err error) {
	if name == "" {
		return "", 0, fmt.Errorf("%w: empty name", ErrInvalidName)
	}
	prefix, digits, hasDigits := splitDigitSuffix(name)
	if !hasDigits {
		if err := ValidateSlug(name); err != nil {
			return "", 0, fmt.Errorf("%w: %w", ErrInvalidName, err)
		}
		return name, 0, nil
	}
	if digits[0] == '0' {
		return "", 0, fmt.Errorf("%w: %q", ErrInvalidName, name)
	}
	if err := ValidateSlug(prefix); err != nil {
		return "", 0, fmt.Errorf("%w: %q", ErrInvalidName, name)
	}
	n, parseErr := strconv.ParseUint(digits, 10, 64)
	if parseErr == nil && n >= 2 && n <= uint64(MaxNameSeq)+1 {
		return prefix, uint32(n - 1), nil
	}
	return "", 0, fmt.Errorf("%w: invalid sequence suffix %q", ErrInvalidName, digits)
}
