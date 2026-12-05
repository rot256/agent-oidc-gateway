// Package secretpolicy is the tokenized-secret backend's policy surface that
// the core calls by name: the token:use permission and target grammar, the
// `secrets` configuration, credential group rules, and the capability, status
// and approve-page descriptions of registered secrets. It also holds the
// hooks credservice calls (Resolve for /fwd authorization, GrantDefaults,
// CatalogSecrets), the MCP capabilities text renderer (RenderCapabilities)
// and the helpers the forward proxy runtime imports (ParseInjectHeader,
// CanonicalHTTPSOrigin). Resolve runs under the credservice core lock, so
// these hooks must stay pure: no locks, no I/O. It imports only the shared
// grantval and cfgval leaves, never grants, config, credservice, mcpserver,
// statuspage, docs, idp or a backend runtime package, so the core can call it
// by name; the forward proxy runtime lives in package tokenproxy.
package secretpolicy

// PermTokenUse is the permission for using a registered tokenized secret
// through the forward proxy.
const PermTokenUse = "token:use"

// PermissionDescription and TargetFormat describe token:use in the
// capabilities permission list.
const (
	PermissionDescription = "Use a registered tokenized secret bound to an approved destination"
	TargetFormat          = "https://host[:port] or <secret>@https://host[:port]"
)

// IsPermission reports whether perm is a tokenized-secret permission.
func IsPermission(perm string) bool {
	return perm == PermTokenUse
}
