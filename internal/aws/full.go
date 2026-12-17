package aws

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/aws/smithy-go/encoding/httpbinding"
)

// ParseCall prefers a scoped action. Preserve the bytes consumed by the
// bounded API parsers for an unmodeled call. S3 uploads stay streaming.
func (cfg Config) ParseCall(r *http.Request) (*Call, error) {
	if cfg.FullRoleARN == "" {
		return cfg.parseScoped(r)
	}
	if cfg.RoleARN != "" {
		probe := r.Clone(r.Context())
		var read bytes.Buffer
		if !strings.HasPrefix(r.URL.Path, ProxyRoute+"s3/") || r.ContentLength < 0 {
			probe.Body = io.NopCloser(io.TeeReader(r.Body, &read))
		}
		if c, err := cfg.parseScoped(probe); err == nil {
			return c, nil
		}
		if read.Len() > 0 {
			r = r.Clone(r.Context())
			r.Body = io.NopCloser(io.MultiReader(&read, r.Body))
		}
	}
	raw, ok := strings.CutPrefix(r.URL.Path, ProxyRoute)
	parts := strings.SplitN(raw, "/", 3)
	if !ok || len(parts) != 3 || !commercialRegion.MatchString(parts[1]) || len(r.Trailer) > 0 || r.URL.User != nil || r.URL.ForceQuery {
		return nil, errRequest
	}
	ep, ok := endpoints[parts[0]]
	if !ok {
		return nil, errRequest
	}
	switch r.Method {
	case "GET", "HEAD", "PUT", "POST", "DELETE", "PATCH":
	default:
		return nil, errRequest
	}
	host, region := ep.resolve(parts[1])
	path := "/" + parts[2]
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, errRequest
	}
	for k := range query {
		switch strings.ToLower(k) {
		case "x-amz-credential", "x-amz-signature", "x-amz-security-token", "awsaccesskeyid", "signature":
			return nil, errRequest
		}
	}
	req := &http.Request{Method: r.Method, URL: &url.URL{Scheme: "https", Host: host, Path: path, RawPath: httpbinding.EscapePath(path, false), RawQuery: query.Encode()}, Header: make(http.Header)}
	for k, vs := range r.Header {
		name := http.CanonicalHeaderKey(k)
		switch name {
		case "Authorization", "X-Amz-Security-Token", "X-Amz-Date", "X-Amz-Content-Sha256", "Proxy-Authorization", "X-Amz-Region-Set", "X-Amz-Trailer":
			return nil, errRequest
		case "Content-Type", "Content-Md5", "Content-Disposition", "Content-Encoding", "Content-Language", "Range", "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since", "Accept", "Cache-Control", "Expires":
		default:
			if !strings.HasPrefix(name, "X-Amz") {
				continue
			}
		}
		req.Header[name] = vs
	}
	c := &Call{request: req, service: ep.signer, region: region, Scope: Scope{Permission: PermFull}}
	if ep.signer == "s3" && r.ContentLength >= 0 {
		if r.ContentLength > 5<<30 {
			return nil, errRequest
		}
		if r.ContentLength > 0 {
			req.Body = r.Body
			req.ContentLength = r.ContentLength
		}
		c.hash = "UNSIGNED-PAYLOAD"
		req.Header.Set("X-Amz-Content-Sha256", c.hash)
	} else {
		const maxBody = 70 << 20
		if r.ContentLength > maxBody {
			return nil, errRequest
		}
		b, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
		if err != nil || len(b) > maxBody {
			return nil, errRequest
		}
		if len(b) > 0 {
			req.Body = io.NopCloser(bytes.NewReader(b))
			req.ContentLength = int64(len(b))
		}
		sum := sha256.Sum256(b)
		c.hash = hex.EncodeToString(sum[:])
	}
	return c, nil
}

// Operation excludes paths, query strings, headers and bodies.
func (c *Call) Operation() string { return c.request.Method + " " + c.request.URL.Host }

// UseFull switches a validated call to a separately authorized role.
func (c *Call) UseFull() {
	c.Scope = Scope{Permission: PermFull}
	c.Additional = nil
}
