package hetznerpolicy

import (
	"fmt"
	"strings"
)

// RenderCapabilities writes the configured Hetzner projects section of the
// capabilities text, if there are any projects. writeDescription writes a
// multi-line description with the given indent.
func RenderCapabilities(b *strings.Builder, projects []HetznerProjectCapability, writeDescription func(b *strings.Builder, desc, indent string)) {
	if len(projects) > 0 {
		b.WriteString("\nConfigured Hetzner projects:\n")
		for _, proj := range projects {
			fmt.Fprintf(b, "  - %s (endpoints: %s, %s)\n", proj.Name, CloudEndpoint(proj.Name), StorageEndpoint(proj.Name))
			writeDescription(b, proj.Description, "    ")
		}
	}
}
