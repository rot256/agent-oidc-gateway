package gwclient

import (
	"errors"
	"syscall"
	"testing"
)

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
		{"root mapped as root on a later line", "1000 1000 1\n0 0 1\n", false},
		{"root mapped elsewhere", "5 0 1\n", true},
		{"range ending just below overflow", "65000 2000 534\n", true},
		{"range covering overflow", "65000 2000 535\n", false},
		{"zero count", "65534 1001 0\n", true},
		{"outside beyond 32 bits", "1000 4294967296 1\n", false},
		{"CRLF and trailing blank line", "1000 1000 1\r\n\n", true},
		{"empty", "", false},
		{"malformed", "1000 1000\n", false},
	}
	for _, tc := range cases {
		if got := parseUserNamespace(tc.uidMap, 65534).rootUnmapped; got != tc.want {
			t.Errorf("%s: rootUnmapped = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestOverflowOwnerTrustedOnlyWhenRootUnmapped(t *testing.T) {
	orig := userNamespaceOf
	t.Cleanup(func() { userNamespaceOf = orig })
	const euid = 1000
	dir := syscall.Stat_t{Uid: 65534, Mode: syscall.S_IFDIR | 0o755}
	sticky := syscall.Stat_t{Uid: 65534, Mode: syscall.S_IFDIR | syscall.S_ISVTX | 0o777}
	exe := syscall.Stat_t{Uid: 65534, Mode: syscall.S_IFREG | 0o755}
	for _, tc := range []struct {
		name string
		ns   userNamespace
		want bool
	}{
		{"initial namespace", userNamespace{}, false},
		{"sandbox", userNamespace{rootUnmapped: true, overflowUID: 65534}, true},
		{"sandbox with another overflow uid", userNamespace{rootUnmapped: true, overflowUID: 65000}, false},
	} {
		userNamespaceOf = func() userNamespace { return tc.ns }
		check := func(what string, err error) {
			if (err == nil) != tc.want {
				t.Errorf("%s: %s accepted=%v, want %v (%v)", tc.name, what, err == nil, tc.want, err)
			}
		}
		check("ancestor", checkAncestorSafe("/", dir, euid, euid, false))
		check("sticky ancestor", checkAncestorSafe("/tmp", sticky, euid, euid, false))
		check("executable", validateExecutableStat("/usr/bin/git", exe, euid))
	}
	userNamespaceOf = func() userNamespace { return userNamespace{rootUnmapped: true, overflowUID: 65534} }
	if err := checkAncestorSafe("/tmp", sticky, euid, 2000, false); err == nil {
		t.Error("overflow-owned sticky ancestor accepted for another user's child")
	}
	writable := syscall.Stat_t{Uid: 65534, Mode: syscall.S_IFREG | 0o775}
	if err := validateExecutableStat("/usr/bin/git", writable, euid); err == nil {
		t.Error("group-writable overflow-owned executable accepted")
	}
}

func TestCallerOwnedStickyAncestor(t *testing.T) {
	const euid = 1000
	callerSticky := syscall.Stat_t{Uid: euid, Mode: syscall.S_IFDIR | syscall.S_ISVTX | 0o777}
	callerStickyGroup := syscall.Stat_t{Uid: euid, Mode: syscall.S_IFDIR | syscall.S_ISVTX | 0o775}
	callerWorldWritable := syscall.Stat_t{Uid: euid, Mode: syscall.S_IFDIR | 0o777}
	callerGroupWritable := syscall.Stat_t{Uid: euid, Mode: syscall.S_IFDIR | 0o775}

	if err := checkAncestorSafe("/tmp", callerSticky, euid, euid, false); err != nil {
		t.Errorf("caller-owned 1777 dir with caller-owned child rejected: %v", err)
	}
	if err := checkAncestorSafe("/tmp", callerSticky, euid, 2000, true); err != nil {
		t.Errorf("caller-owned 1777 dir with creatingLeaf=true rejected: %v", err)
	}
	if err := checkAncestorSafe("/tmp", callerStickyGroup, euid, euid, false); err != nil {
		t.Errorf("caller-owned 1775 dir with caller-owned child rejected: %v", err)
	}
	if err := checkAncestorSafe("/tmp", callerWorldWritable, euid, euid, false); !errors.Is(err, ErrPathRejected) {
		t.Errorf("caller-owned 0777 dir without sticky: got %v, want ErrPathRejected", err)
	}
	if err := checkAncestorSafe("/tmp", callerWorldWritable, euid, euid, true); !errors.Is(err, ErrPathRejected) {
		t.Errorf("caller-owned 0777 dir without sticky (creatingLeaf): got %v, want ErrPathRejected", err)
	}
	if err := checkAncestorSafe("/tmp", callerGroupWritable, euid, euid, false); !errors.Is(err, ErrPathRejected) {
		t.Errorf("caller-owned 0775 dir without sticky: got %v, want ErrPathRejected", err)
	}
	if err := checkAncestorSafe("/tmp", callerSticky, euid, 2000, false); !errors.Is(err, ErrPathRejected) {
		t.Errorf("caller-owned 1777 dir with another user's child: got %v, want ErrPathRejected", err)
	}
}
