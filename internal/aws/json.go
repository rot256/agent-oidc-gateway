package aws

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"github.com/aws/smithy-go/encoding/httpbinding"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
)

// Generated from the pinned SDK models. Only selectors and grant fields
// have semantics here. AWS validates the service-specific payload.
type jsonRoute struct {
	permission, fields, query, headers string
}

type restRoute struct {
	pattern string
	jsonRoute
}

func listed(names, key string) bool {
	for entry := range strings.FieldsSeq(names) {
		if entry == key {
			return true
		}
	}
	return false
}

// A match requires an exact method, API version and path. Restrict path
// labels before reconstructing the upstream request from the decoded path.
func matchLambda(method, path string) (jsonRoute, map[string]string, bool) {
	parts := strings.Split(method+" "+path, "/")
next:
	for _, route := range lambdaRoutes {
		pattern := strings.Split(route.pattern, "/")
		if len(pattern) != len(parts) {
			continue
		}
		params := map[string]string{}
		for i, token := range pattern {
			if strings.HasPrefix(token, "{") {
				value := parts[i]
				if value == "" || value == "." || value == ".." || strings.ContainsAny(value, "%\\?#") {
					continue next
				}
				params[token[1:len(token)-1]] = value
			} else if parts[i] != token {
				continue next
			}
		}
		return route.jsonRoute, params, true
	}
	return jsonRoute{}, nil, false
}

func (c *Call) jsonAPI(r *http.Request, accountID string) error {
	if accountID == "" || len(r.Header.Values("Content-Type")) > 1 || len(r.Header.Values("Content-Encoding")) != 0 {
		return errRequest
	}
	var route jsonRoute
	var params map[string]string
	var ok bool
	headers := c.request.Header
	path := c.request.URL.Path
	if c.service == "sqs" {
		target := r.Header.Get("X-Amz-Target")
		route, ok = sqsRoutes[target]
		if !ok || r.Method != "POST" || path != "/" || len(r.Header.Values("X-Amz-Target")) != 1 {
			return errRequest
		}
		headers.Set("X-Amz-Target", target)
		headers.Set("X-Amzn-Query-Mode", "true")
	} else {
		route, params, ok = matchLambda(r.Method, path)
		if !ok {
			return errRequest
		}
		c.request.URL.RawPath = httpbinding.EscapePath(path, false)
	}
	c.Permission = route.permission
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return errRequest
	}
	for key, values := range query {
		if !listed(route.query, key) || len(values) != 1 && key != "tagKeys" || key == "Qualifier" && values[0] == "" {
			return errRequest
		}
	}
	c.request.URL.RawQuery = query.Encode()
	for k, values := range r.Header {
		name := http.CanonicalHeaderKey(k)
		if !strings.HasPrefix(name, "X-Amz-") || c.service == "sqs" && name == "X-Amz-Target" {
			continue
		}
		if len(values) != 1 || !listed(route.headers, name) {
			return errRequest
		}
		headers.Set(name, values[0])
	}
	// The SQS JSON envelope may escape an entire 1 MiB message. Lambda code
	// uploads include up to 50 MiB of ZIP data encoded as base64.
	limit := int64(8 << 20)
	switch c.Permission {
	case "aws:lambda:CreateFunction", "aws:lambda:UpdateFunctionCode":
		limit = 70 << 20
	case "aws:lambda:InvokeFunction":
		limit = 6 << 20
	}
	if r.Method == "GET" || r.Method == "DELETE" {
		limit = 0
	}
	if r.ContentLength > limit {
		return errRequest
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil || int64(len(data)) > limit {
		return errRequest
	}
	var body map[string]json.RawMessage
	if c.Permission == "aws:lambda:InvokeFunction" {
		// Invocation bytes are application data, never API parameters.
		if content := r.Header.Get("Content-Type"); content != "" {
			headers.Set("Content-Type", content)
		}
	} else if limit > 0 {
		content, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		want := "application/json"
		if c.service == "sqs" {
			want = "application/x-amz-json-1.0"
		}
		if err != nil || content != want || strictjson.Unmarshal(data, &body) != nil || body == nil {
			return errRequest
		}
		for name := range body {
			if !listed(route.fields, name) {
				return errRequest
			}
		}
		headers.Set("Content-Type", content)
	}
	if len(data) > 0 {
		c.request.Body = io.NopCloser(bytes.NewReader(data))
		c.request.ContentLength = int64(len(data))
	}
	sum := sha256.Sum256(data)
	c.hash = hex.EncodeToString(sum[:])
	if c.service == "sqs" {
		return c.sqsScope(accountID, body)
	}
	return c.lambdaScope(accountID, params, query, body)
}

func field(body map[string]json.RawMessage, key string) string {
	var s string
	if strictjson.Unmarshal(body[key], &s) != nil {
		return ""
	}
	return s
}

func (c *Call) require(permission, arn string) {
	c.Additional = append(c.Additional, Scope{permission, Target{Region: c.Target.Region, Resource: arn}})
}

func (c *Call) sqsScope(accountID string, body map[string]json.RawMessage) error {
	if actions[c.Permission].resource == account {
		return nil
	}
	var name string
	if _, ok := body["QueueName"]; ok {
		name = field(body, "QueueName")
		if _, ok := body["QueueOwnerAWSAccountId"]; ok && field(body, "QueueOwnerAWSAccountId") != accountID {
			return errRequest
		}
	} else {
		// QueueUrl is an identifier. The upstream host is always the
		// service endpoint selected by Baxter, even for follow-up calls.
		var ok bool
		name, ok = strings.CutPrefix(field(body, "QueueUrl"), "https://"+c.request.URL.Host+"/"+accountID+"/")
		if !ok {
			return errRequest
		}
	}
	if !validQueue(name) {
		return errRequest
	}
	c.Target.Resource = "arn:aws:sqs:" + c.Target.Region + ":" + accountID + ":" + name
	if _, tagged := body["tags"]; tagged {
		c.require("aws:sqs:TagQueue", c.Target.Resource)
	}
	return nil
}

func functionResource(prefix, name, qualifier string) string {
	if name == "" {
		return ""
	}
	if !strings.HasPrefix(name, "arn:") {
		name = prefix + "function:" + name
	}
	if qualifier != "" {
		name += ":" + qualifier
	}
	if !strings.HasPrefix(name, prefix) {
		return ""
	}
	return name
}

func (c *Call) lambdaScope(accountID string, params map[string]string, q url.Values, body map[string]json.RawMessage) error {
	prefix := "arn:aws:lambda:" + c.Target.Region + ":" + accountID + ":"
	switch actions[c.Permission].resource {
	case account:
		return nil
	case function:
		name := params["FunctionName"]
		if name == "" {
			name = field(body, "FunctionName")
		}
		c.Target.Resource = functionResource(prefix, name, q.Get("Qualifier"))
		if _, ok := body["Role"]; ok || c.Permission == "aws:lambda:CreateFunction" {
			arn := field(body, "Role")
			if !strings.HasPrefix(arn, "arn:aws:iam::"+accountID+":role/") {
				return errRequest
			}
			c.require("aws:iam:PassRole", arn)
		}
		if _, tagged := body["Tags"]; tagged {
			c.require("aws:lambda:TagResource", c.Target.Resource)
		}
	case lambdaResource:
		c.Target.Resource = params["Resource"]
		if !strings.HasPrefix(c.Target.Resource, prefix) {
			return errRequest
		}
	case eventMapping, eventSource:
		if actions[c.Permission].resource == eventSource {
			c.Target.Resource = field(body, "EventSourceArn")
			_, owner, _ := splitARN(c.Target.Resource, c.Target.Region)
			if owner != accountID || body["Tags"] != nil || body["SelfManagedEventSource"] != nil {
				return errRequest
			}
		} else {
			c.Target.Resource = prefix + "event-source-mapping:" + params["UUID"]
		}
		if _, ok := body["FunctionName"]; ok {
			c.Target.FunctionARN = functionResource(prefix, field(body, "FunctionName"), "")
			if c.Target.FunctionARN == "" {
				return errRequest
			}
		}
	default:
		return errRequest
	}
	return nil
}
