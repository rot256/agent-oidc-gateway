package aws

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/aws/smithy-go/encoding/httpbinding"
)

// ProxyRoute carries SERVICE/REGION/PATH on the mTLS listener.
const ProxyRoute = "/gw/v1/aws/relay/"

// ProxyPath constructs a request path for the local CLI relay. ParseCall
// independently checks the same fields on the authenticated server.
func ProxyPath(service, region, path string) (string, error) {
	if !commercialRegion.MatchString(region) || !strings.HasPrefix(path, "/") {
		return "", errRequest
	}
	service, path, ok := localRoute(service, path)
	if !ok {
		return "", errRequest
	}
	return ProxyRoute + service + "/" + region + path, nil
}

var errRequest = errors.New("unsupported AWS operation, target or request options")

// Scope describes one independently authorized IAM action and target.
type Scope struct {
	Permission string
	Target     Target
}

// Call describes the one unsigned upstream request from which the permission
// and target were derived. Never accept an action or an ARN from the client.
type Call struct {
	Scope
	Additional []Scope
	request    *http.Request
	service    string
	region     string
	hash       string
}

// parseScoped recognizes CLI and SDK requests. The upstream authority and the
// signing name come from the same validated service and region.
func (cfg Config) parseScoped(r *http.Request) (*Call, error) {
	raw, ok := strings.CutPrefix(r.URL.Path, ProxyRoute)
	parts := strings.SplitN(raw, "/", 3)
	if !ok || len(parts) != 3 || !commercialRegion.MatchString(parts[1]) || r.URL.ForceQuery || len(r.Trailer) > 0 || len(r.Header.Values("Authorization")) > 0 || r.URL.User != nil {
		return nil, errRequest
	}
	service, region, path := parts[0], parts[1], "/"+parts[2]
	c := &Call{service: service, region: region, request: &http.Request{Method: r.Method, Header: make(http.Header), URL: &url.URL{
		Scheme: "https", Host: service + "." + region + ".amazonaws.com", Path: path,
	}}}
	c.Target.Region = region
	switch service {
	case "sqs", "lambda":
		if err := c.jsonAPI(r, cfg.Account()); err != nil {
			return nil, err
		}
	case "sts", "ec2":
		if err := c.queryAPI(r); err != nil {
			return nil, err
		}
	case "s3":
		var err error
		c.Target.Resource, err = c.s3(r)
		if err != nil {
			return nil, err
		}
	default:
		return nil, errRequest
	}
	if !c.Scope.valid() {
		return nil, errRequest
	}
	for _, s := range c.Additional {
		if s.Target.Region != region || !s.valid() {
			return nil, errRequest
		}
	}
	return c, nil
}

func (s Scope) valid() bool {
	t, err := ParseTarget(s.Permission, s.Target.String())
	return err == nil && s.Target == t
}

var ec2Field = regexp.MustCompile(`^(NextToken|MaxResults|DryRun|AllRegions|AllAvailabilityZones|IncludeManagedResources|IncludeAllInstances|Filter\.[1-9][0-9]*\.(Name|Value\.[1-9][0-9]*)|(InstanceId|RegionName|ZoneName|ZoneId|GroupName|GroupId|SubnetId|VolumeId|VpcId)\.[1-9][0-9]*)$`)

// Query APIs put the action in a bounded form. Re-encode the validated fields
// so the signer and AWS see exactly the operation we authorized.
func (c *Call) queryAPI(r *http.Request) error {
	content, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || content != "application/x-www-form-urlencoded" || r.Method != http.MethodPost || c.request.URL.Path != "/" || r.URL.RawQuery != "" || r.Header.Get("Content-Encoding") != "" {
		return errRequest
	}
	const limit = 1 << 20
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil || len(body) > limit {
		return errRequest
	}
	values, err := url.ParseQuery(string(body))
	if err != nil {
		return errRequest
	}
	for k, v := range values {
		if len(v) != 1 || (k != "Action" && k != "Version" && (c.service != "ec2" || !ec2Field.MatchString(k))) {
			return errRequest
		}
	}
	version := "2016-11-15"
	if c.service == "sts" {
		version = "2011-06-15"
	}
	c.Permission = "aws:" + c.service + ":" + values.Get("Action")
	if values.Get("Version") != version || !IsPermission(c.Permission) {
		return errRequest
	}
	for k := range r.Header {
		if strings.HasPrefix(strings.ToLower(k), "x-amz-") {
			return errRequest
		}
	}
	data := []byte(values.Encode())
	c.request.Header.Set("Content-Type", content)
	c.request.Body = io.NopCloser(bytes.NewReader(data))
	c.request.ContentLength = int64(len(data))
	sum := sha256.Sum256(data)
	c.hash = hex.EncodeToString(sum[:])
	return nil
}

func (c *Call) s3(r *http.Request) (string, error) {
	path := c.request.URL.Path
	name, key, _ := strings.Cut(path[1:], "/")
	if (name == "" && path != "/") || (name != "" && !validBucket(name)) {
		return "", errRequest
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return "", errRequest
	}
	for _, vs := range q {
		if len(vs) != 1 {
			return "", errRequest
		}
	}
	action := s3Action(r.Method, name, key, q)
	if action == "" {
		return "", errRequest
	}
	c.Permission = "aws:s3:" + action
	// HTTP/3 does not require Content-Length on a bodyless request. Confirm
	// EOF before treating an unspecified length as zero. Never buffer uploads.
	if r.ContentLength < 0 {
		var b [1]byte
		if _, err := io.ReadFull(r.Body, b[:]); err != io.EOF {
			return "", errRequest
		}
		r.ContentLength = 0
	}
	if r.Method == http.MethodPut || r.Method == http.MethodPost && q.Has("uploadId") {
		// Stream single uploads and multipart parts. SigV4 authenticates the
		// request over HTTPS without reading an entire object into memory.
		if r.ContentLength > 5<<30 || r.Method == http.MethodPost && (r.ContentLength == 0 || r.ContentLength > 5<<20) {
			return "", errRequest
		}
		if r.ContentLength > 0 {
			c.request.Body = r.Body
			c.request.ContentLength = r.ContentLength
		}
	} else if r.ContentLength != 0 {
		return "", errRequest
	}
	for name, values := range r.Header {
		name = http.CanonicalHeaderKey(name)
		switch name {
		case "X-Amz-Mp-Object-Size":
			if r.Method != http.MethodPost || !q.Has("uploadId") || len(values) != 1 {
				return "", errRequest
			}
			if _, err := strconv.ParseUint(values[0], 10, 63); err != nil {
				return "", errRequest
			}
			c.request.Header.Set(name, values[0])
		case "Content-Type", "Content-Md5", "Content-Disposition", "Content-Language", "Cache-Control", "Expires", "Range", "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since", "X-Amz-Expected-Bucket-Owner":
			if len(values) != 1 {
				return "", errRequest
			}
			c.request.Header.Set(name, values[0])
		default:
			// No copy-source, ACL, tagging, encryption keys or signed subrequests.
			if strings.HasPrefix(name, "X-Amz-") || name == "Content-Encoding" {
				return "", errRequest
			}
		}
	}
	c.hash = "UNSIGNED-PAYLOAD"
	c.request.Header.Set("X-Amz-Content-Sha256", c.hash)
	c.request.URL.RawPath = httpbinding.EscapePath(path, false)
	c.request.URL.RawQuery = q.Encode()
	if name == "" {
		return "", nil
	}
	resource := "arn:aws:s3:::" + name
	if key != "" {
		resource += "/" + key
	}
	return resource, nil
}

// S3 uses the same verb and path for different permissions. Admit only the
// query shapes for the supported operations, including multipart uploads.
func s3Action(method, name, key string, q url.Values) string {
	only := func(keys ...string) bool {
		for k := range q {
			if !slices.Contains(keys, k) {
				return false
			}
		}
		return true
	}
	switch {
	case name == "":
		if method == "GET" && only("max-buckets", "continuation-token", "prefix", "bucket-region") {
			return "ListAllMyBuckets"
		}
	case key == "":
		if method == "GET" && len(q) == 1 && q.Has("location") && q.Get("location") == "" {
			return "GetBucketLocation"
		}
		if method == "HEAD" && len(q) == 0 || method == "GET" && only("list-type", "prefix", "delimiter", "encoding-type", "max-keys", "marker", "start-after", "continuation-token", "fetch-owner") {
			return "ListBucket"
		}
	default:
		switch method {
		case "HEAD", "GET":
			if only("partNumber") {
				return "GetObject"
			}
		case "PUT":
			if len(q) == 0 || len(q) == 2 && q.Get("uploadId") != "" && q.Get("partNumber") != "" {
				return "PutObject"
			}
		case "POST":
			if len(q) == 1 && (q.Has("uploads") && q.Get("uploads") == "" || q.Get("uploadId") != "") {
				return "PutObject"
			}
		case "DELETE":
			if len(q) == 1 && q.Get("uploadId") != "" {
				return "AbortMultipartUpload"
			}
			if len(q) == 0 {
				return "DeleteObject"
			}
		}
	}
	return ""
}
