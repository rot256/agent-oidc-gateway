package gwclient

import (
	"os"
	"strconv"
	"strings"
	"sync"
)

// userNamespace describes how the current process's user namespace maps uids.
type userNamespace struct {
	rootUnmapped bool
	overflowUID  uint32
}

// userNamespaceOf is replaced in tests.
var userNamespaceOf = func() userNamespace { return currentUserNamespace() }

// currentUserNamespace is read once from /proc. Any read or parse failure
// leaves rootUnmapped false, so ownership checks fail closed.
var currentUserNamespace = sync.OnceValue(func() userNamespace {
	uidMap, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		return userNamespace{}
	}
	overflow, err := os.ReadFile("/proc/sys/kernel/overflowuid")
	if err != nil {
		return userNamespace{}
	}
	uid, err := strconv.ParseUint(strings.TrimSpace(string(overflow)), 10, 32)
	if err != nil {
		return userNamespace{}
	}
	return parseUserNamespace(string(uidMap), uint32(uid))
})

// parseUserNamespace reports root as unmapped unless the parent's root is
// mapped straight through as uid 0 or the overflow uid is itself mapped. The
// parent may itself be a nested namespace, so a range mapping parent uid 0 to
// another uid (for example "1000 0 1") does not show that the real root is
// visible. When neither holds, a file shown as owned by the overflow uid can
// only be owned by a uid that is unmapped here. A map such as "1000 0 1"
// whose parent is the initial namespace does map the real root, so trusting
// the overflow uid gains nothing there; it is accepted knowingly because a
// nested parent cannot be told apart from inside.
func parseUserNamespace(uidMap string, overflowUID uint32) userNamespace {
	lines := strings.Split(strings.TrimSpace(uidMap), "\n")
	if len(lines) == 0 || lines[0] == "" {
		return userNamespace{}
	}
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) != 3 {
			return userNamespace{}
		}
		var v [3]uint64
		for i, f := range fields {
			n, err := strconv.ParseUint(f, 10, 32)
			if err != nil {
				return userNamespace{}
			}
			v[i] = n
		}
		inside, outside, count := v[0], v[1], v[2]
		if inside == 0 && outside == 0 && count > 0 {
			return userNamespace{}
		}
		if uint64(overflowUID) >= inside && uint64(overflowUID) < inside+count {
			return userNamespace{}
		}
	}
	return userNamespace{rootUnmapped: true, overflowUID: overflowUID}
}

// rootOwned reports whether uid identifies a root-owned file. Inside a user
// namespace that does not map host root (for example a bubblewrap sandbox
// that maps only the caller), root-owned files appear owned by the kernel's
// overflow uid. Nothing inside such a namespace can create or chown files to
// an unmapped owner, so this is treated like root. Files of other unmapped
// host users look the same, so on shared hosts this trusts them like root.
func rootOwned(uid uint32) bool {
	if uid == 0 {
		return true
	}
	ns := userNamespaceOf()
	return ns.rootUnmapped && uid == ns.overflowUID
}
