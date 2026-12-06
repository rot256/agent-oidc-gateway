package docs

import (
	"cmp"
	"embed"
	"fmt"
	"slices"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

//go:embed content/*.md
var contentFS embed.FS

// Topics lists all static documentation topics exposed to agents (§10a).
var Topics = []string{
	"index",
	"recipes",
	"setup",
	"tools",
	"permissions",
	"flow",
	"errors",
	"limits",
}

// SecretDoc describes one registered tokenized secret for dynamic docs topics.
type SecretDoc struct {
	Name         string
	Destinations []string
	Description  string
}

// BoxDoc describes one configured SSH box for dynamic docs topics.
type BoxDoc struct {
	Name        string
	Host        string
	Accounts    []string
	Description string
}

// HetznerProjectDoc describes one configured Hetzner project for dynamic docs topics.
type HetznerProjectDoc struct {
	Name        string
	Description string
}

// Catalog holds the instance's configured credentials for dynamic docs topics.
type Catalog struct {
	Secrets         []SecretDoc
	Boxes           []BoxDoc
	AWSTemplates    []aws.TemplateDescription
	HetznerProjects []HetznerProjectDoc
	// Cloudflare is the rendered "cloudflare" topic, empty when not configured.
	Cloudflare string
}

// Instructions returns the static MCP server instructions built into the binary.
func Instructions() string {
	b, err := contentFS.ReadFile("content/instructions.md")
	if err != nil {
		panic("embedded instructions.md missing: " + err.Error())
	}
	return strings.TrimSpace(string(b))
}

// NeedsCatalog reports whether resolving topic requires the instance's
// credential catalog (index, secret:<name>, box:<name>, or unknown topics).
func NeedsCatalog(topic string) bool {
	t := strings.ToLower(strings.TrimSpace(topic))
	if t == "" || t == "index" {
		return true
	}
	return !slices.Contains(Topics, t)
}

// Topic returns the static markdown document for topic (defaults to "index" when empty).
func Topic(topic string) (string, error) {
	t := strings.ToLower(strings.TrimSpace(topic))
	if t == "" {
		t = "index"
	}
	if !slices.Contains(Topics, t) {
		return "", fmt.Errorf("unknown docs topic %q (available: %s)", topic, strings.Join(Topics, ", "))
	}
	b, err := contentFS.ReadFile("content/" + t + ".md")
	if err != nil {
		return "", fmt.Errorf("read embedded docs topic %q: %w", t, err)
	}
	return strings.TrimSpace(string(b)), nil
}

// TopicWithCatalog returns documentation for either a static topic or a
// per-credential topic ("secret:<name>" or "box:<name>"). When topic is empty
// or "index", configured credential topics are listed in the index.
func TopicWithCatalog(topic string, cat Catalog) (string, error) {
	raw := strings.TrimSpace(topic)
	lower := strings.ToLower(raw)
	if raw == "" || lower == "index" {
		base, err := Topic("index")
		if err != nil {
			return "", err
		}
		return renderIndexWithCatalog(base, cat), nil
	}
	if slices.Contains(Topics, lower) {
		return Topic(lower)
	}
	if lower == cloudflare.DocsTopic && cat.Cloudflare != "" {
		return cat.Cloudflare, nil
	}
	if strings.HasPrefix(lower, aws.DocsTopicPrefix) {
		if doc, ok := aws.LookupDocs(raw[len(aws.DocsTopicPrefix):], cat.AWSTemplates); ok {
			return doc, nil
		}
		return "", fmt.Errorf("unknown docs topic %q (available: %s)", topic, strings.Join(availableTopics(cat), ", "))
	}
	if strings.HasPrefix(lower, "secret:") {
		name := raw[len("secret:"):]
		for _, sec := range cat.Secrets {
			if sec.Name == name {
				return renderSecretDoc(sec), nil
			}
		}
		return "", fmt.Errorf("unknown docs topic %q (available: %s)", topic, strings.Join(availableTopics(cat), ", "))
	}
	if strings.HasPrefix(lower, "box:") {
		name := raw[len("box:"):]
		for _, box := range cat.Boxes {
			if box.Name == name {
				return renderBoxDoc(box), nil
			}
		}
		return "", fmt.Errorf("unknown docs topic %q (available: %s)", topic, strings.Join(availableTopics(cat), ", "))
	}
	if strings.HasPrefix(lower, "hetzner:") {
		name := raw[len("hetzner:"):]
		for _, proj := range cat.HetznerProjects {
			if proj.Name == name {
				return renderHetznerProjectDoc(proj), nil
			}
		}
		return "", fmt.Errorf("unknown docs topic %q (available: %s)", topic, strings.Join(availableTopics(cat), ", "))
	}
	return "", fmt.Errorf("unknown docs topic %q (available: %s)", topic, strings.Join(availableTopics(cat), ", "))
}

func availableTopics(cat Catalog) []string {
	out := append([]string(nil), Topics...)
	if cat.Cloudflare != "" {
		out = append(out, cloudflare.DocsTopic)
	}
	for _, sec := range sortedSecrets(cat.Secrets) {
		out = append(out, "secret:"+sec.Name)
	}
	for _, box := range sortedBoxes(cat.Boxes) {
		out = append(out, "box:"+box.Name)
	}
	out = append(out, aws.DocsTopics(cat.AWSTemplates)...)
	for _, proj := range sortedHetznerProjects(cat.HetznerProjects) {
		out = append(out, "hetzner:"+proj.Name)
	}
	return out
}

func renderIndexWithCatalog(base string, cat Catalog) string {
	secrets := sortedSecrets(cat.Secrets)
	boxes := sortedBoxes(cat.Boxes)
	projects := sortedHetznerProjects(cat.HetznerProjects)
	if len(secrets) == 0 && len(boxes) == 0 && len(cat.AWSTemplates) == 0 && cat.Cloudflare == "" && len(projects) == 0 {
		return base
	}
	var b strings.Builder
	b.WriteString(base)
	if cat.Cloudflare != "" {
		cloudflare.RenderDocsIndex(&b)
	}
	if len(secrets) > 0 {
		b.WriteString("\n\n## Registered Secrets\n")
		for _, sec := range secrets {
			dests := sortedCopy(sec.Destinations)
			if len(dests) > 0 {
				fmt.Fprintf(&b, "\n- `secret:%s`: %s", sec.Name, formatCodeList(dests))
			} else {
				fmt.Fprintf(&b, "\n- `secret:%s`", sec.Name)
			}
		}
	}
	if len(boxes) > 0 {
		b.WriteString("\n\n## Configured Boxes\n")
		for _, box := range boxes {
			accts := sortedCopy(box.Accounts)
			fmt.Fprintf(&b, "\n- `box:%s`", box.Name)
			if box.Host != "" {
				fmt.Fprintf(&b, ": `%s`", box.Host)
			}
			if len(accts) > 0 {
				fmt.Fprintf(&b, " (accounts: %s)", formatCodeList(accts))
			}
		}
	}
	aws.RenderDocsIndex(&b, cat.AWSTemplates)
	if len(projects) > 0 {
		b.WriteString("\n\n## Configured Hetzner Projects\n")
		for _, proj := range projects {
			fmt.Fprintf(&b, "\n- `hetzner:%s`: `%s`, `%s`", proj.Name, hetznerpolicy.CloudEndpoint(proj.Name), hetznerpolicy.StorageEndpoint(proj.Name))
		}
	}
	return b.String()
}

func renderSecretDoc(sec SecretDoc) string {
	dests := sortedCopy(sec.Destinations)
	var b strings.Builder
	fmt.Fprintf(&b, "# Secret: %s\n\n", sec.Name)
	fmt.Fprintf(&b, "- **Name:** `%s`\n", sec.Name)
	if len(dests) > 0 {
		fmt.Fprintf(&b, "- **Destinations:** %s\n", formatCodeList(dests))
	}
	switch len(dests) {
	case 0:
		fmt.Fprintf(&b, "- **Request:** permission `%s`, target `%s@https://host[:port]`\n", secretpolicy.PermTokenUse, sec.Name)
	case 1:
		fmt.Fprintf(&b, "- **Request:** permission `%s`, target `%s@%s`\n", secretpolicy.PermTokenUse, sec.Name, dests[0])
	default:
		fmt.Fprintf(&b, "- **Request:** permission `%s`, target `%s@https://host[:port]` (e.g. `%s@%s`)\n", secretpolicy.PermTokenUse, sec.Name, sec.Name, dests[0])
	}
	if desc := strings.TrimRight(sec.Description, "\r\n"); strings.TrimSpace(desc) != "" {
		fmt.Fprintf(&b, "\n## Description\n\n%s\n", desc)
	}
	return strings.TrimRight(b.String(), "\n")
}

func renderBoxDoc(box BoxDoc) string {
	accts := sortedCopy(box.Accounts)
	var b strings.Builder
	fmt.Fprintf(&b, "# Box: %s\n\n", box.Name)
	fmt.Fprintf(&b, "- **Name:** `%s`\n", box.Name)
	if box.Host != "" {
		fmt.Fprintf(&b, "- **Host:** `%s`\n", box.Host)
	}
	if len(accts) > 0 {
		fmt.Fprintf(&b, "- **Accounts:** %s\n", formatCodeList(accts))
		fmt.Fprintf(&b, "- **Request:** permission `ssh:%s:<account>` (or `:exec` / `:sftp`, e.g. `ssh:%s:%s`), target `%s`\n", box.Name, box.Name, accts[0], box.Name)
	} else {
		fmt.Fprintf(&b, "- **Request:** permission `ssh:%s:<account>` (or `:exec` / `:sftp`), target `%s`\n", box.Name, box.Name)
	}
	example := "<account>"
	if len(accts) > 0 {
		example = accts[0]
	}
	fmt.Fprintf(&b, "- **Connect:** the SSH user name is `%s+%s`, for example `ssh -T -F /work/.gw/ssh_config %s+%s@gateway.internal <command>` (see `recipes` and `setup` for the SSH config; the remote command's exit status is returned unchanged)\n", box.Name, example, box.Name, example)
	if desc := strings.TrimRight(box.Description, "\r\n"); strings.TrimSpace(desc) != "" {
		fmt.Fprintf(&b, "\n## Description\n\n%s\n", desc)
	}
	return strings.TrimRight(b.String(), "\n")
}

func renderHetznerProjectDoc(proj HetznerProjectDoc) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Hetzner Project: %s\n\n", proj.Name)
	fmt.Fprintf(&b, "- **Name:** `%s`\n", proj.Name)
	fmt.Fprintf(&b, "- **Cloud API endpoint:** `%s`\n", hetznerpolicy.CloudEndpoint(proj.Name))
	fmt.Fprintf(&b, "- **Hetzner API (Storage Boxes) endpoint:** `%s`\n", hetznerpolicy.StorageEndpoint(proj.Name))
	n := proj.Name
	fmt.Fprintf(&b, "- **Permissions:** `%s %s`, `%s %s` (or `%s[<label>=<value>]`), `%s %s` (or `%s[<label>=<value>]`), `%s %s/<zone>` (or `%s/<zone>/<record-name>`), `%s %s`, `%s %s` (or `%s[<label>=<value>]`), `%s %s` (or `%s[<label>=<value>]`)\n",
		hetznerpolicy.PermHCloudRead, n,
		hetznerpolicy.PermHCloudWrite, n, n,
		hetznerpolicy.PermHCloudDangerous, n, n,
		hetznerpolicy.PermHCloudDNS, n, n,
		hetznerpolicy.PermHetznerStorageRead, n,
		hetznerpolicy.PermHetznerStorageWrite, n, n,
		hetznerpolicy.PermHetznerStorageDangerous, n, n)
	if desc := strings.TrimRight(proj.Description, "\r\n"); strings.TrimSpace(desc) != "" {
		fmt.Fprintf(&b, "\n## Description\n\n%s\n", desc)
	}
	return strings.TrimRight(b.String(), "\n")
}

func sortedHetznerProjects(in []HetznerProjectDoc) []HetznerProjectDoc {
	out := append([]HetznerProjectDoc(nil), in...)
	slices.SortFunc(out, func(a, b HetznerProjectDoc) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return out
}

func sortedSecrets(in []SecretDoc) []SecretDoc {
	out := append([]SecretDoc(nil), in...)
	slices.SortFunc(out, func(a, b SecretDoc) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return out
}

func sortedBoxes(in []BoxDoc) []BoxDoc {
	out := append([]BoxDoc(nil), in...)
	slices.SortFunc(out, func(a, b BoxDoc) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return out
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	slices.Sort(out)
	return out
}

func formatCodeList(items []string) string {
	parts := make([]string, len(items))
	for i, item := range items {
		parts[i] = "`" + item + "`"
	}
	return strings.Join(parts, ", ")
}
