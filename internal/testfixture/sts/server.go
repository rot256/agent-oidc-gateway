// Package sts provides a local AWS Query API test fixture.
package sts

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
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

func newHandler(t *testing.T, clock func() time.Time, beforeResponse func(*http.Request, Call) bool) http.Handler {
	t.Helper()
	type session struct {
		vend       int
		creds      Credentials
		expiration time.Time
		nextStage  string
	}
	var mu sync.Mutex
	var vends int
	inputs := make(map[string]session)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error("parse STS request:", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		call := Call{r.Form, r.Header.Get("Authorization"), r.Header.Get("X-Amz-Security-Token")}
		if !beforeResponse(r, call) {
			return
		}
		action := r.Form.Get("Action")
		duration := 0
		if raw := r.Form.Get("DurationSeconds"); raw != "" {
			var err error
			duration, err = strconv.Atoi(raw)
			if err != nil {
				t.Error("parse STS duration:", err)
				http.Error(w, "bad duration", http.StatusBadRequest)
				return
			}
		}

		var vend int
		var stage, nextStage string
		expiration := clock().Add(time.Duration(duration) * time.Second).Truncate(time.Second)
		mu.Lock()
		switch action {
		case "AssumeRole":
			vends++
			vend, stage, nextStage = vends, "parent", "base"
		case "GetScopedCredentials":
			auth := strings.TrimPrefix(call.Authorization, "AWS4-HMAC-SHA256 Credential=")
			key, _, _ := strings.Cut(auth, "/")
			in, ok := inputs[key]
			if !ok || !call.SignedBy(in.creds.AccessKeyID, in.creds.SessionToken) {
				mu.Unlock()
				t.Error("scope-down request did not use credentials from a previous STS stage")
				http.Error(w, "bad signer", http.StatusForbidden)
				return
			}
			vend, stage = in.vend, in.nextStage
			if stage == "base" {
				nextStage = "scoped"
			}
			if !r.Form.Has("DurationSeconds") {
				expiration = in.expiration
			}
		default:
			mu.Unlock()
			t.Error("unexpected STS operation")
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		creds := VendCredentials(vend, stage)
		if nextStage != "" {
			inputs[creds.AccessKeyID] = session{vend, creds, expiration, nextStage}
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "text/xml")
		fmt.Fprintf(w, `<%[1]sResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><%[1]sResult><Credentials><AccessKeyId>%s</AccessKeyId><SecretAccessKey>%s</SecretAccessKey><SessionToken>%s</SessionToken><Expiration>%s</Expiration></Credentials><SessionTokenUtilization>5</SessionTokenUtilization></%[1]sResult></%[1]sResponse>`,
			action, creds.AccessKeyID, creds.SecretAccessKey, creds.SessionToken, expiration.Format(time.RFC3339))
	})
}
