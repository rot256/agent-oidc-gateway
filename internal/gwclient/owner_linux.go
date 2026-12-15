//go:build linux

package gwclient

import (
	"os"
	"strconv"
	"strings"
	"sync"
)

// currentUserNamespace is read once from /proc on Linux. Any read or parse
// failure leaves rootUnmapped false, so ownership checks fail closed.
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
