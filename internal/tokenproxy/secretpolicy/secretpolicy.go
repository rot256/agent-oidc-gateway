// Package secretpolicy is the tokenized-secret backend's policy surface that
// the core calls by name: the token:use and token:raw target grammar, the
// `secrets` configuration, credential group rules, and the capability, status
// and approve-page descriptions of registered secrets. It also holds the
// hooks credservice calls (Resolve for /fwd authorization,
// CatalogSecrets)
// and the helpers the forward proxy runtime imports (ParseInjectHeader,
// CanonicalHTTPSOrigin). Resolve runs under the credservice core lock, so
// these hooks must stay pure: no locks, no I/O. It imports only the shared
// grantval and cfgval leaves, never grants, config, credservice,
// statuspage, docs, idp or a backend runtime package, so the core can call it
// by name; the forward proxy runtime lives in package tokenproxy.
package secretpolicy

import "github.com/rot256/agent-oidc-gateway/internal/grants/grantval"

// PermTokenUse is the permission for using a registered tokenized secret
// through the forward proxy.
const PermTokenUse = "token:use"

// PermTokenRaw is the unsafe permission for receiving the actual secret value.
const PermTokenRaw = "token:raw"

// PermissionCapabilities describes the secret permissions.
func PermissionCapabilities() []grantval.PermissionCapability {
	return []grantval.PermissionCapability{{
		Permission:   PermTokenUse,
		Description:  "Use a registered tokenized secret bound to an approved destination",
		TargetFormat: "https://host[:port] or <secret>@https://host[:port]",
		TargetKind:   grantval.CapabilityTargetKindRequired,
		TargetSyntax: "<secret>@https://<host>",
		TargetNote:   "https://host[:port] or <secret>@https://host[:port]",
	}, {
		Permission:   PermTokenRaw,
		Description:  "Receive a raw-enabled secret value.",
		TargetFormat: "SECRET",
		TargetKind:   grantval.CapabilityTargetKindRequired,
		TargetSyntax: "<secret>",
	}, {
		Permission:   PermTokenRedeem,
		Description:  "Receive the value of a secret stored with bx tokenize.",
		TargetFormat: "bxref:stored/<id>",
		TargetKind:   grantval.CapabilityTargetKindRequired,
		TargetSyntax: "bxref:stored/<stored-secret-id>",
	}, {
		Permission:   PermTokenDelete,
		Description:  "Delete a secret stored with bx tokenize.",
		TargetFormat: "bxref:stored/<id>",
		TargetKind:   grantval.CapabilityTargetKindRequired,
		TargetSyntax: "bxref:stored/<stored-secret-id>",
	}}
}
