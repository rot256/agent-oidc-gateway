package sshpolicy

import (
	"fmt"
	"strings"
)

// RenderBoxes writes the configured boxes section of the capabilities text,
// if there are any boxes. writeDescription writes a multi-line description
// with the given indent.
func RenderBoxes(b *strings.Builder, boxes []BoxCapability, writeDescription func(b *strings.Builder, desc, indent string)) {
	if len(boxes) > 0 {
		b.WriteString("\nConfigured boxes:\n")
		for _, box := range boxes {
			if box.Host != "" {
				fmt.Fprintf(b, "  - %s -> %s (accounts: %s)\n", box.Name, box.Host, strings.Join(box.Accounts, ", "))
			} else {
				fmt.Fprintf(b, "  - %s (accounts: %s)\n", box.Name, strings.Join(box.Accounts, ", "))
			}
			writeDescription(b, box.Description, "    ")
		}
	}
}

// RenderSigningPublicKey writes the commit signing public key section of the
// capabilities text, if signing is configured.
func RenderSigningPublicKey(b *strings.Builder, signingPublicKey string) {
	if signingPublicKey != "" {
		fmt.Fprintf(b, "\nCommit signing public key:\n  %s\n", signingPublicKey)
	}
}
