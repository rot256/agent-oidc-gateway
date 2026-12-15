//go:build !linux

package gwclient

// currentUserNamespace reports no unmapped root on non-Linux platforms (macOS
// has no Linux user namespaces or /proc).
func currentUserNamespace() userNamespace {
	return userNamespace{}
}
