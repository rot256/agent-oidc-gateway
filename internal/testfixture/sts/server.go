// Package sts provides a local AWS Query API test fixture.
package sts

import (
	"crypto/tls"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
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

// SignedBy checks the credential identity in the SigV4 headers. The fixture
// captures who signed each stage, not the cryptographic validity of the signature.
func (c Call) SignedBy(key, token string) bool {
	return strings.HasPrefix(c.Authorization, "AWS4-HMAC-SHA256 Credential="+key+"/") && c.SecurityToken == token
}

// Credentials identifies one credential in the fake chain.
type Credentials struct {
	AccessKeyID, SecretAccessKey, SessionToken string
}

// VendCredentials returns the fixture credentials for a 1-based AssumeRole
// sequence number and a stage ("parent", "base", or "scoped").
func VendCredentials(vend int, stage string) Credentials {
	suffix := "-" + strconv.Itoa(vend)
	return Credentials{stage + "-access-key" + suffix, stage + "-secret-key" + suffix, stage + "-session-token" + suffix}
}

// NewServer handles the AssumeRole and two GetScopedCredentials calls used to
// vend a credential. beforeResponse may return false to stop an in-flight call.
func NewServer(t *testing.T, clock func() time.Time, beforeResponse func(*http.Request, Call) bool) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(newHandler(t, clock, beforeResponse))
	t.Cleanup(server.Close)
	return server
}

// NewTLSServer starts an HTTPS STS fixture using cert.
func NewTLSServer(t *testing.T, cert tls.Certificate, clock func() time.Time, beforeResponse func(*http.Request, Call) bool) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(newHandler(t, clock, beforeResponse))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	server.StartTLS()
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
	type session struct {
		vend           int
		creds          Credentials
		expiration     time.Time
		sourceIdentity string
		nextStage      string
	}
	var mu sync.Mutex
	var vends int
	inputs := make(map[string]session)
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

		var vend int
		var stage, nextStage, srcID string
		now := clock()
		var expiration time.Time
		mu.Lock()
		switch action {
		case "AssumeRole":
			sessionName := r.Form.Get("RoleSessionName")
			if len(sessionName) < 2 || len(sessionName) > 64 || !stsNamePattern.MatchString(sessionName) {
				mu.Unlock()
				writeSTSError(w, http.StatusBadRequest, "ValidationError", "RoleSessionName must match [\\w+=,.@-]{2,64}")
				return
			}
			srcID = r.Form.Get("SourceIdentity")
			if srcID != "" {
				if len(srcID) < 2 || len(srcID) > 256 || !stsNamePattern.MatchString(srcID) || strings.HasPrefix(strings.ToLower(srcID), "aws:") {
					mu.Unlock()
					writeSTSError(w, http.StatusBadRequest, "ValidationError", "SourceIdentity must match [\\w+=,.@-]{2,256} and not start with aws:")
					return
				}
			}
			if !hasDuration {
				duration = 3600
			} else if duration < 900 || duration > 43200 {
				mu.Unlock()
				writeSTSError(w, http.StatusBadRequest, "ValidationError", "DurationSeconds for AssumeRole must be between 900 and 43200")
				return
			}
			expiration = now.Add(time.Duration(duration) * time.Second).Truncate(time.Second)
			vends++
			vend, stage, nextStage = vends, "parent", "base"
		case "GetScopedCredentials":
			auth := strings.TrimPrefix(call.Authorization, "AWS4-HMAC-SHA256 Credential=")
			key, _, _ := strings.Cut(auth, "/")
			in, ok := inputs[key]
			if !ok || !call.SignedBy(in.creds.AccessKeyID, in.creds.SessionToken) {
				mu.Unlock()
				t.Error("scope-down request did not use credentials from a previous STS stage")
				writeSTSError(w, http.StatusForbidden, "InvalidClientTokenId", "bad signer")
				return
			}
			if !r.Form.Has("Policy") && !hasDuration {
				mu.Unlock()
				writeSTSError(w, http.StatusBadRequest, "ValidationError", "Policy or DurationSeconds is required")
				return
			}
			vend, stage, srcID = in.vend, in.nextStage, in.sourceIdentity
			if stage == "base" {
				nextStage = "scoped"
			}
			if !hasDuration {
				expiration = in.expiration
			} else {
				if duration < 1 || duration > 129600 {
					mu.Unlock()
					writeSTSError(w, http.StatusBadRequest, "ValidationError", "DurationSeconds for GetScopedCredentials must be between 1 and 129600")
					return
				}
				expiration = now.Add(time.Duration(duration) * time.Second).Truncate(time.Second)
				if expiration.After(in.expiration) {
					mu.Unlock()
					writeSTSError(w, http.StatusBadRequest, "InsufficientSessionLifetime", "requested DurationSeconds exceeds calling session remaining lifetime")
					return
				}
			}
		default:
			mu.Unlock()
			t.Error("unexpected STS operation")
			writeSTSError(w, http.StatusBadRequest, "InvalidAction", "unexpected STS operation")
			return
		}
		creds := VendCredentials(vend, stage)
		if nextStage != "" {
			inputs[creds.AccessKeyID] = session{vend, creds, expiration, srcID, nextStage}
		}
		mu.Unlock()
		var srcXML string
		if srcID != "" {
			var esc strings.Builder
			_ = xml.EscapeText(&esc, []byte(srcID))
			srcXML = "<SourceIdentity>" + esc.String() + "</SourceIdentity>"
		}
		w.Header().Set("Content-Type", "text/xml")
		fmt.Fprintf(w, `<%[1]sResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><%[1]sResult><Credentials><AccessKeyId>%s</AccessKeyId><SecretAccessKey>%s</SecretAccessKey><SessionToken>%s</SessionToken><Expiration>%s</Expiration></Credentials>%s<SessionTokenUtilization>5</SessionTokenUtilization></%[1]sResult></%[1]sResponse>`,
			action, creds.AccessKeyID, creds.SecretAccessKey, creds.SessionToken, expiration.Format(time.RFC3339), srcXML)
	})
}
