package aws

import (
	"strings"
)

// The pinned SDK's commercial SigV4 endpoints. A client supplies a lookup
// key and region. No client-controlled hostname reaches the signer.
type endpoint struct {
	host, signer, signingRegion string
}

func (e endpoint) resolve(region string) (string, string) {
	if e.signingRegion != "" {
		region = e.signingRegion
	}
	host := strings.Replace(e.host, "{region}", region, 1)
	if host == "sdb.us-east-1.amazonaws.com" {
		host = "sdb.amazonaws.com"
	}
	return host, region
}

// A few SDK clients sign for the same service but use different hosts.
// Give these clients a distinct path on the same local listener.
const endpointPrefix = "/_bx/aws/"

func ServiceEndpoints(origin string) []string {
	env := make([]string, 0, len(endpointOverrides))
	for _, pair := range endpointOverrides {
		env = append(env, pair[0]+"="+origin+endpointPrefix+pair[1])
	}
	return env
}

func localRoute(signer, path string) (string, string, bool) {
	if rest, ok := strings.CutPrefix(path, endpointPrefix); ok {
		key, suffix, _ := strings.Cut(rest, "/")
		if e, known := endpoints[key]; known && e.signer == signer && key != signer {
			return key, "/" + suffix, true
		}
		return "", "", false
	}
	e, ok := endpoints[signer]
	return signer, path, ok && e.signer == signer
}
