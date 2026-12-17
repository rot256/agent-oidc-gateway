package aws

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
)

// AdviceHeader carries an agent-safe explanation for HEAD, which has no body.
const AdviceHeader = "Baxter-AWS-Advice"

// Forward sends a signed call. RoundTrip never follows redirects.
// Neither the upstream request nor its signature is returned to the caller.
func (c *Call) Forward(ctx context.Context, w http.ResponseWriter, rt http.RoundTripper) int {
	req := c.request.WithContext(ctx)
	if req.Header.Get("Authorization") == "" {
		return WriteProxyError(w, c.service, http.StatusBadGateway, "Baxter could not sign this AWS request.")
	}
	if ctx.Err() != nil {
		return WriteProxyError(w, c.service, http.StatusForbidden, "Baxter access ended.")
	}
	resp, err := rt.RoundTrip(req)
	if err == nil {
		defer resp.Body.Close()
	}
	if ctx.Err() != nil {
		return WriteProxyError(w, c.service, http.StatusForbidden, "Baxter access ended.")
	}
	if err != nil {
		return WriteProxyError(w, c.service, http.StatusBadGateway, "Baxter could not reach AWS.")
	}

	// Error documents can contain a signed request, including its session token.
	// Pass through a known error code and a validated region hint only.
	if hint := resp.Header.Get("X-Amz-Bucket-Region"); c.service == "s3" && commercialRegion.MatchString(hint) {
		w.Header().Set("X-Amz-Bucket-Region", hint)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotModified {
		var e struct {
			Code    string
			STSCode string `xml:"Error>Code"`
			EC2Code string `xml:"Errors>Error>Code"`
		}
		limited := io.LimitReader(resp.Body, 64<<10)
		if c.service == "sqs" || c.service == "lambda" {
			var doc struct {
				Type string `json:"__type"`
				Code string
			}
			_ = json.NewDecoder(limited).Decode(&doc)
			e.Code = resp.Header.Get("X-Amzn-Errortype")
			if e.Code == "" {
				e.Code = doc.Type
			}
			if e.Code == "" {
				e.Code = doc.Code
			}
			if _, name, ok := strings.Cut(e.Code, "#"); ok {
				e.Code = name
			}
			e.Code, _, _ = strings.Cut(e.Code, ":")
		} else {
			_ = xml.NewDecoder(limited).Decode(&e)
		}
		switch c.service {
		case "sts":
			e.Code = e.STSCode
		case "ec2":
			e.Code = e.EC2Code
		}
		code := "AWSRequestFailed"
		switch e.Code {
		case "AccessDenied", "NoSuchBucket", "NoSuchKey", "NoSuchUpload", "SlowDown", "InvalidRange", "PreconditionFailed", "PermanentRedirect", "AuthorizationHeaderMalformed", "RequestLimitExceeded", "UnauthorizedOperation", "InvalidInstanceID.NotFound", "InvalidInstanceID.Malformed", "ExpiredToken", "InvalidObjectState", "InvalidPart", "BadDigest",
			"AccessDeniedException", "InvalidParameterValueException", "ResourceNotFoundException", "ResourceConflictException", "TooManyRequestsException", "ServiceException", "PreconditionFailedException", "QueueDoesNotExist", "AWS.SimpleQueueService.NonExistentQueue", "QueueDeletedRecently", "QueueNameExists", "PurgeQueueInProgress", "ReceiptHandleIsInvalid", "InvalidAttributeName", "InvalidAttributeValue", "RequestThrottled":
			code = e.Code
		}
		return writeError(w, c.service, resp.StatusCode, code, "AWS refused this request.")
	}
	if c.service == "lambda" && c.Permission != "aws:lambda:InvokeFunction" && resp.StatusCode != http.StatusNoContent {
		return lambdaMetadata(w, resp)
	}
	for _, k := range []string{"X-Amz-Function-Error", "X-Amz-Log-Result", "X-Amz-Executed-Version", "X-Amzn-Requestid", "Content-Type", "Content-Length", "Content-Encoding", "Content-Range", "Content-Disposition", "Accept-Ranges", "ETag", "Last-Modified", "X-Amz-Version-Id", "X-Amz-Delete-Marker", "X-Amz-Storage-Class", "X-Amz-Server-Side-Encryption", "X-Amz-Request-Id"} {
		if v := resp.Header.Get(k); v != "" {
			w.Header().Set(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	if req.Method != http.MethodHead {
		if _, err := io.Copy(w, resp.Body); err != nil {
			panic(http.ErrAbortHandler)
		}
	}
	return resp.StatusCode
}

// Lambda returns environment values in configuration responses and a
// pre-signed download URL in GetFunction. Neither belongs in a metadata grant.
func lambdaMetadata(w http.ResponseWriter, resp *http.Response) int {
	const limit = 8 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err == nil && len(body) == 0 {
		w.WriteHeader(resp.StatusCode)
		return resp.StatusCode
	}
	var result map[string]any
	if err != nil || len(body) > limit || strictjson.Unmarshal(body, &result) != nil || result == nil {
		return WriteProxyError(w, "lambda", http.StatusBadGateway, "Invalid Lambda metadata response.")
	}
	delete(result, "Environment")
	if conf, ok := result["Configuration"].(map[string]any); ok {
		delete(conf, "Environment")
	}
	if code, ok := result["Code"].(map[string]any); ok {
		delete(code, "Location")
	}
	for _, key := range []string{"Functions", "Versions"} {
		rows, _ := result[key].([]any)
		for _, row := range rows {
			if conf, ok := row.(map[string]any); ok {
				delete(conf, "Environment")
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	if err := json.NewEncoder(w).Encode(result); err != nil {
		panic(http.ErrAbortHandler)
	}
	return resp.StatusCode
}

// WriteProxyError uses the service's error shape so the real CLI can render it.
// The message must be agent-safe, never a transport or AWS SDK error.
func WriteProxyError(w http.ResponseWriter, service string, status int, message string) int {
	w.Header().Set(AdviceHeader, message)
	return writeError(w, service, status, "Baxter", message)
}

func writeError(w http.ResponseWriter, service string, status int, code, message string) int {
	if service == "sqs" || service == "lambda" {
		content := "application/json"
		if service == "sqs" {
			content = "application/x-amz-json-1.0"
		}
		w.Header().Set("Content-Type", content)
		w.Header().Set("X-Amzn-Errortype", code)
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"__type": code, "message": message})
		return status
	}
	type Error struct{ Code, Message string }
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	// S3 expects the error itself. STS wraps it in ErrorResponse and
	// EC2 wraps it in Response/Errors. The CLI reports "Unknown" if
	// it cannot find Code and Message at the expected depth.
	e := Error{code, message}
	enc := xml.NewEncoder(w)
	switch service {
	case "sts":
		type ErrorResponse struct{ Error Error }
		_ = enc.Encode(ErrorResponse{e})
	case "ec2":
		type Response struct {
			Error Error `xml:"Errors>Error"`
		}
		_ = enc.Encode(Response{e})
	default:
		_ = enc.Encode(e)
	}
	return status
}
