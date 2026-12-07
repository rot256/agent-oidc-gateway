package secretpolicy

import (
	"strings"
	"testing"
)

func TestValidateOwnTokenName(t *testing.T) {
	valid := []string{
		"a",
		"secret",
		"db-pass",
		"api-key-123",
		strings.Repeat("a", MaxOwnTokenNameLen),
	}
	for _, name := range valid {
		if err := ValidateOwnTokenName(name); err != nil {
			t.Errorf("ValidateOwnTokenName(%q) = %v, want nil", name, err)
		}
	}

	invalid := []string{
		"",
		"-a",
		"a-",
		"a--b",
		"Upper",
		"has_underscore",
		"has.dot",
		"has/slash",
		"has space",
		"a\x00b",
		strings.Repeat("a", MaxOwnTokenNameLen+1),
	}
	for _, name := range invalid {
		if err := ValidateOwnTokenName(name); err == nil {
			t.Errorf("ValidateOwnTokenName(%q) = nil, want error", name)
		}
	}
}

func TestValidateOwnTokenRef(t *testing.T) {
	hex32 := "0123456789abcdef0123456789abcdef"
	valid := []string{
		"secret-" + hex32,
		"a-" + hex32,
		"my-db-pass-2-" + hex32,
		strings.Repeat("a", MaxOwnTokenNameLen) + "-" + hex32,
	}
	for _, ref := range valid {
		if err := ValidateOwnTokenRef(ref); err != nil {
			t.Errorf("ValidateOwnTokenRef(%q) = %v, want nil", ref, err)
		}
	}

	invalid := []string{
		"",
		hex32,
		"-" + hex32,
		"secret-" + hex32[:31],
		"secret-" + hex32 + "0",
		"secret-" + strings.ToUpper(hex32),
		"secret-" + strings.Repeat("g", 32),
		"Secret-" + hex32,
		"secret--" + hex32,
		"secret-" + hex32 + "#gr_" + strings.Repeat("a", 64),
		"secret-" + hex32 + "/extra",
		"gwref:own/secret-" + hex32,
		strings.Repeat("a", MaxOwnTokenNameLen+1) + "-" + hex32,
	}
	for _, ref := range invalid {
		if err := ValidateOwnTokenRef(ref); err == nil {
			t.Errorf("ValidateOwnTokenRef(%q) = nil, want error", ref)
		}
	}
}
