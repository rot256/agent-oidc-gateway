// Package logscrub removes credentials from CI failure artifacts.
package logscrub

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
)

const wrap = `(?:\r?\n[ \t]{0,8})?`
const alphabet = "[A-Za-z0-9_-]"

type format struct {
	prefix  string
	wrapped *regexp.Regexp
}

func wrappedFormat(prefix string, length int) format {
	// Bound the match by the known credential length so adjacent log fields
	// are preserved. Each break may include indentation from the log writer.
	pattern := strings.Join(strings.Split(strings.TrimSuffix(prefix, "_"), ""), wrap)
	pattern += wrap + "(?:_|%5[fF])" + wrap
	pattern += "(?:" + alphabet + wrap + "){" + strconv.Itoa(length-len(prefix)-1) + "}" + alphabet + "+"
	return format{prefix, regexp.MustCompile(pattern)}
}

var gateway = []format{
	wrappedFormat(bearer.BootstrapPrefix, bearer.BootstrapLength),
	wrappedFormat(bearer.ForwardPrefix, bearer.ForwardLength),
	wrappedFormat(bearer.HetznerPrefix, bearer.HetznerLength),
}

var (
	// A shorter contiguous fragment can also be sensitive, even when the log
	// did not retain the full value.
	fragment = regexp.MustCompile(`(gwc|gwd|gwh|cfat)(?:_|%5[fF])[A-Za-z0-9_-]{8,}`)
	ageKey   = regexp.MustCompile(`AGE-SECRET-KEY-[A-Z0-9]+`)
	pemKey   = regexp.MustCompile(`(?s)-----BEGIN (?:[A-Z0-9-]+ )*PRIVATE KEY-----.*?-----END (?:[A-Z0-9-]+ )*PRIVATE KEY-----`)
	fixture  = regexp.MustCompile(`e2e-(?:pocketid|kc|sym)-[A-Za-z0-9-]+`)
)

func Scrub(raw string) string {
	for _, f := range gateway {
		// Redact the whole wrapped bearer before masking contiguous fragments.
		raw = f.wrapped.ReplaceAllString(raw, f.prefix+"[REDACTED]")
	}
	raw = fragment.ReplaceAllString(raw, "${1}_[REDACTED]")
	raw = ageKey.ReplaceAllString(raw, "AGE-SECRET-KEY-[REDACTED]")
	raw = pemKey.ReplaceAllString(raw, "[REDACTED PRIVATE KEY]")
	return fixture.ReplaceAllString(raw, "[REDACTED]")
}
