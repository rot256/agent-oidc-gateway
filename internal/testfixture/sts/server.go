// Package sts provides a local AWS Query API test fixture.
package sts

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

// Call captures the request parameters and the credentials used to sign it.
type Call struct {
	Form          url.Values
	Authorization string
	SecurityToken string
}

// SignedBy checks which synthetic session supplied the SigV4 headers.
func (c Call) SignedBy(key, token string) bool {
	return strings.HasPrefix(c.Authorization, "AWS4-HMAC-SHA256 Credential="+key+"/") && c.SecurityToken == token
}

// Credentials identifies a synthetic role session.
type Credentials struct {
	AccessKeyID, SecretAccessKey, SessionToken string
}

// RoleCredentials returns the credentials for a 1-based AssumeRole request.
func RoleCredentials(sequence int) Credentials {
	suffix := "-" + strconv.Itoa(sequence)
	return Credentials{"role-access-key" + suffix, "role-secret-key" + suffix, "role-session-token" + suffix}
}

// NewServer handles AssumeRole. The callback can stop an in-flight call.
func NewServer(t *testing.T, clock func() time.Time, beforeResponse func(*http.Request, Call) bool) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(newHandler(t, clock, beforeResponse))
	t.Cleanup(server.Close)
	return server
}

var stsNamePattern = regexp.MustCompile(`^[\w+=,.@-]+$`)

func writeSTSError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "text/xml")
	w.WriteHeader(status)
	var escapedCode, escapedMsg strings.Builder
	_ = xml.EscapeText(&escapedCode, []byte(code))
	_ = xml.EscapeText(&escapedMsg, []byte(msg))
	fmt.Fprintf(w, `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>%s</Code><Message>%s</Message></Error><RequestId>fake-sts-request</RequestId></ErrorResponse>`,
		escapedCode.String(), escapedMsg.String())
}

func validatePolicyParam(policy string) error {
	if n := utf8.RuneCountInString(policy); n < 1 || n > 2048 {
		return fmt.Errorf("policy length %d outside 1..2048", n)
	}
	for _, r := range policy {
		if r != '\t' && r != '\n' && r != '\r' && (r < 0x20 || r > 0xFF) {
			return fmt.Errorf("policy contains disallowed character U+%04X", r)
		}
	}
	if !json.Valid([]byte(policy)) {
		return fmt.Errorf("policy is not valid JSON")
	}
	return nil
}

func newHandler(t *testing.T, clock func() time.Time, beforeResponse func(*http.Request, Call) bool) http.Handler {
	t.Helper()
	var sequence atomic.Int64
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error("parse STS request:", err)
			writeSTSError(w, http.StatusBadRequest, "ValidationError", "invalid form")
			return
		}
		call := Call{r.Form, r.Header.Get("Authorization"), r.Header.Get("X-Amz-Security-Token")}
		if !beforeResponse(r, call) {
			return
		}
		action := r.Form.Get("Action")
		duration := 0
		hasDuration := r.Form.Has("DurationSeconds")
		if hasDuration {
			var err error
			duration, err = strconv.Atoi(r.Form.Get("DurationSeconds"))
			if err != nil {
				writeSTSError(w, http.StatusBadRequest, "ValidationError", "invalid DurationSeconds")
				return
			}
		}
		if r.Form.Has("Policy") {
			if err := validatePolicyParam(r.Form.Get("Policy")); err != nil {
				writeSTSError(w, http.StatusBadRequest, "MalformedPolicyDocument", err.Error())
				return
			}
		}

		if action != "AssumeRole" {
			t.Error("unexpected STS operation")
			writeSTSError(w, http.StatusBadRequest, "InvalidAction", "unexpected STS operation")
			return
		}
		sessionName := r.Form.Get("RoleSessionName")
		if len(sessionName) < 2 || len(sessionName) > 64 || !stsNamePattern.MatchString(sessionName) {
			writeSTSError(w, http.StatusBadRequest, "ValidationError", "invalid RoleSessionName")
			return
		}
		srcID := r.Form.Get("SourceIdentity")
		if srcID != "" && (len(srcID) < 2 || len(srcID) > 64 || !stsNamePattern.MatchString(srcID) || strings.HasPrefix(strings.ToLower(srcID), "aws:")) {
			writeSTSError(w, http.StatusBadRequest, "ValidationError", "invalid SourceIdentity")
			return
		}
		if !hasDuration {
			duration = 3600
		} else if duration < 900 || duration > 43200 {
			writeSTSError(w, http.StatusBadRequest, "ValidationError", "invalid DurationSeconds")
			return
		}
		expiration := clock().Add(time.Duration(duration) * time.Second).Truncate(time.Second)
		creds := RoleCredentials(int(sequence.Add(1)))
		var srcXML string
		if srcID != "" {
			var esc strings.Builder
			_ = xml.EscapeText(&esc, []byte(srcID))
			srcXML = "<SourceIdentity>" + esc.String() + "</SourceIdentity>"
		}
		w.Header().Set("Content-Type", "text/xml")
		fmt.Fprintf(w, `<%[1]sResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><%[1]sResult><Credentials><AccessKeyId>%s</AccessKeyId><SecretAccessKey>%s</SecretAccessKey><SessionToken>%s</SessionToken><Expiration>%s</Expiration></Credentials>%s</%[1]sResult></%[1]sResponse>`,
			action, creds.AccessKeyID, creds.SecretAccessKey, creds.SessionToken, expiration.Format(time.RFC3339), srcXML)
	})
}
