package gwclient

import "testing"

func TestParseUserNamespace(t *testing.T) {
	cases := []struct {
		name   string
		uidMap string
		want   bool
	}{
		{"initial namespace", "         0          0 4294967295\n", false},
		{"bubblewrap maps only the caller", "      1000       1000          1\n", true},
		{"caller mapped to root inside", "         0       1000          1\n", true},
		{"nested: parent root mapped to caller", "      1000          0          1\n", true},
		{"root mapped as root", "0 0 1\n1000 1000 1\n", false},
		{"overflow uid mapped", "1000 1000 1\n65534 1001 1\n", false},
		{"empty", "", false},
		{"malformed", "1000 1000\n", false},
	}
	for _, tc := range cases {
		if got := parseUserNamespace(tc.uidMap, 65534).rootUnmapped; got != tc.want {
			t.Errorf("%s: rootUnmapped = %v, want %v", tc.name, got, tc.want)
		}
	}
}
