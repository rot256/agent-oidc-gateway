package aws

import (
	"context"
	"encoding/xml"
	"io"
	"net/http"
)

// AdviceHeader carries an agent-safe explanation for HEAD, which has no body.
const AdviceHeader = "Baxter-AWS-Advice"

// Forward sends a signed call. RoundTrip never follows redirects.
// Neither the upstream request nor its signature is returned to the caller.
func (c *Call) Forward(ctx context.Context, w http.ResponseWriter, rt http.RoundTripper) int {
	req := c.request.WithContext(ctx)
	if req.Header.Get("Authorization") == "" {
		return WriteProxyError(w, http.StatusBadGateway, "Baxter could not sign this AWS request.")
	}
	if ctx.Err() != nil {
		return WriteProxyError(w, http.StatusForbidden, "Baxter access ended.")
	}
	resp, err := rt.RoundTrip(req)
	if err == nil {
		defer resp.Body.Close()
	}
	if ctx.Err() != nil {
		return WriteProxyError(w, http.StatusForbidden, "Baxter access ended.")
	}
	if err != nil {
		return WriteProxyError(w, http.StatusBadGateway, "Baxter could not reach AWS.")
	}

	// Error documents can contain a signed request, including its session token.
	// Pass through a known error code and a validated region hint only.
	if hint := resp.Header.Get("X-Amz-Bucket-Region"); c.service == "s3" && commercialRegion.MatchString(hint) {
		w.Header().Set("X-Amz-Bucket-Region", hint)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotModified {
		var e struct {
			Code      string
			QueryCode string `xml:"Errors>Error>Code"`
		}
		_ = xml.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&e)
		if e.Code == "" {
			e.Code = e.QueryCode
		}
		code := "AWSRequestFailed"
		switch e.Code {
		case "AccessDenied", "NoSuchBucket", "NoSuchKey", "NoSuchUpload", "SlowDown", "InvalidRange", "PreconditionFailed", "PermanentRedirect", "AuthorizationHeaderMalformed", "RequestLimitExceeded", "UnauthorizedOperation", "InvalidInstanceID.NotFound", "InvalidInstanceID.Malformed", "ExpiredToken", "InvalidObjectState", "InvalidPart", "BadDigest":
			code = e.Code
		}
		return writeError(w, resp.StatusCode, code, "AWS refused this request.")
	}
	for _, k := range []string{"Content-Type", "Content-Length", "Content-Encoding", "Content-Range", "Content-Disposition", "Accept-Ranges", "ETag", "Last-Modified", "X-Amz-Version-Id", "X-Amz-Delete-Marker", "X-Amz-Storage-Class", "X-Amz-Server-Side-Encryption", "X-Amz-Request-Id"} {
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

// WriteProxyError uses the AWS XML error shape so the real CLI can render it.
// The message must be agent-safe, never a transport or AWS SDK error.
func WriteProxyError(w http.ResponseWriter, status int, message string) int {
	w.Header().Set(AdviceHeader, message)
	return writeError(w, status, "Baxter", message)
}

func writeError(w http.ResponseWriter, status int, code, message string) int {
	type Error struct{ Code, Message string }
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_ = xml.NewEncoder(w).Encode(Error{code, message})
	return status
}
