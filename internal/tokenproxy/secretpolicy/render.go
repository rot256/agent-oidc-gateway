package secretpolicy

import (
	"fmt"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// RenderCapabilities writes the registered secrets section of the
// capabilities text, if there are any secrets. writeDescription writes a
// multi-line description with the given indent.
func RenderCapabilities(b *strings.Builder, secrets []SecretCapability, writeDescription func(b *strings.Builder, desc, indent string)) {
	if len(secrets) > 0 {
		b.WriteString("\nRegistered tokenized secrets:\n")
		for _, sec := range secrets {
			if sec.Upgrade {
				fmt.Fprintf(b, "  - %s -> %s (upgrade)\n", sec.Name, strings.Join(sec.Destinations, ", "))
			} else {
				fmt.Fprintf(b, "  - %s -> %s\n", sec.Name, strings.Join(sec.Destinations, ", "))
			}
			writeDescription(b, sec.Description, "    ")
		}
	}
}

// UILogEvents are the forward proxy audit event names allowlisted on the
// status page's /log; other proxy events are not shown.
var UILogEvents = []string{
	"token_destination_mismatch",
	"token_proxy_denied",
	"token_proxy_panic",
	"token_proxy_request",
}

// PermLabel is the approve-page label of PermTokenUse.
const PermLabel = "api key"

// ApproveRow returns the canonical destination target, including the secret
// name when one was specified.
func ApproveRow(t grantval.Target) string {
	return t.String()
}
