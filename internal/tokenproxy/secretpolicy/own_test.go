package secretpolicy

import (
	"strings"
	"testing"
)

func TestValidateOwnTokenRef(t *testing.T) {
	hex32 := "0123456789abcdef0123456789abcdef"
	valid := []string{
		hex32,
		strings.Repeat("0", OwnTokenIDHexLen),
		strings.Repeat("f", OwnTokenIDHexLen),
	}
	for _, ref := range valid {
		if err := ValidateOwnTokenRef(ref); err != nil {
			t.Errorf("ValidateOwnTokenRef(%q) = %v, want nil", ref, err)
		}
	}

	invalid := []string{
		"",
		hex32[:31],
		hex32 + "0",
		strings.ToUpper(hex32),
		strings.Repeat("g", OwnTokenIDHexLen),
		"-" + hex32,
		"a-" + hex32,
		"secret-" + hex32,
		"my-db-pass-2-" + hex32,
		hex32 + "#gr_" + strings.Repeat("a", 64),
		hex32 + "/extra",
		"gwref:own/" + hex32,
		"gwref:own/secret-" + hex32,
	}
	for _, ref := range invalid {
		if err := ValidateOwnTokenRef(ref); err == nil {
			t.Errorf("ValidateOwnTokenRef(%q) = nil, want error", ref)
		}
	}
}
