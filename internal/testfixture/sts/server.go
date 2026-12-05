// Package sts provides a local AWS Query API test fixture.
package sts

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// Call captures the request parameters and the credentials used to sign it.
type Call struct {
	Form          url.Values
	Authorization string
	SecurityToken string
}

// NewServer handles the AssumeRole and two GetScopedCredentials calls used to
// vend a credential. beforeResponse may return false to stop an in-flight call.
func NewServer(t *testing.T, clock func() time.Time, beforeResponse func(*http.Request, Call) bool) *httptest.Server {
	t.Helper()
	var parentDuration atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		duration := int(parentDuration.Load())
		if raw := r.Form.Get("DurationSeconds"); raw != "" {
			var err error
			duration, err = strconv.Atoi(raw)
			if err != nil {
				t.Error("parse STS duration:", err)
				http.Error(w, "bad duration", http.StatusBadRequest)
				return
			}
		}

		var key string
		switch action {
		case "AssumeRole":
			key = "parent"
			parentDuration.Store(int64(duration))
		case "GetScopedCredentials":
			key = "scoped"
			if r.Form.Get("DurationSeconds") == "" {
				key = "base"
			}
		default:
			t.Error("unexpected STS operation")
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/xml")
		fmt.Fprintf(w, `<%[1]sResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><%[1]sResult><Credentials><AccessKeyId>%[2]s-access-key</AccessKeyId><SecretAccessKey>%[2]s-secret-key</SecretAccessKey><SessionToken>%[2]s-session-token</SessionToken><Expiration>%[3]s</Expiration></Credentials><SessionTokenUtilization>5</SessionTokenUtilization></%[1]sResult></%[1]sResponse>`,
			action, key, clock().Add(time.Duration(duration)*time.Second).Format(time.RFC3339))
	}))
	t.Cleanup(server.Close)
	return server
}
