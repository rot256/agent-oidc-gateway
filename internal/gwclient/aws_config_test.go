package gwclient

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAWSProcessLauncher(t *testing.T) {
	sel := AWSSelection{Target: "read@arn:aws:s3:::example/key=a"}
	want := "/usr/bin/env '/abs/work space/.gw/gens/G/bin/gw-aws-credentials' 'read@arn:aws:s3:::example/key=a'"
	got, err := awsProcessLine("/abs/work space/.gw/gens/G/bin/gw-aws-credentials", sel)
	if err != nil || got != want {
		t.Fatalf("got %q, %v, want %q", got, err, want)
	}
	sel.SourceIP = "2606:4700:4700::1111"
	got, err = awsProcessLine("/abs/work space/.gw/gens/G/bin/gw-aws-credentials", sel)
	if err != nil || got != want+" '2606:4700:4700::1111'" {
		t.Fatalf("got %q, %v", got, err)
	}
	for _, path := range []string{"relative/bin", "/a=b/bin", "/a'b/bin", "/a\nb/bin", "/a\tb/bin", "/a#b/bin", "/a;b/bin", "/a\\b/bin"} {
		if got, err := awsProcessLine(path, sel); err == nil || got != "" {
			t.Errorf("path %q yielded %q, %v", path, got, err)
		}
	}
}

func TestAWSConflictDecodesAtResponseLimit(t *testing.T) {
	candidates := make([]AWSSelection, 64)
	for i := range candidates {
		candidates[i] = AWSSelection{
			Target: fmt.Sprintf("objects@arn:aws:s3:::example-bucket/%s%02d", strings.Repeat("a", 470), i), SourceIP: "93.184.216.10",
		}
	}
	encode := func(message string) []byte {
		t.Helper()
		body, err := json.Marshal(map[string]any{"error": map[string]any{
			"code": "aws_target_required", "message": message,
			"candidates": candidates, "omitted_candidates": 448,
		}})
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	body := encode(strings.Repeat("x", maxControlResponseBytes-len(encode(""))))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write(body)
	}))
	defer server.Close()
	s := GatewaySession{HTTPClient: server.Client()}
	s.Endpoint.Origin.Canonical = server.URL
	_, err := s.fetchAWSCredentials(t.Context(), AWSSelection{})
	if err == nil {
		t.Fatal("expected a target conflict")
	}
	for _, want := range []string{"GW_AWS_TARGET", candidates[0].Target, candidates[63].Target, "gw caps", "448 more choices"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("decoded conflict is missing %q", want)
		}
	}
}

func TestAWSConfigOnlyContainsGatewayProcess(t *testing.T) {
	if got := awsConfigContent(""); got != "[default]\n" {
		t.Fatalf("no selection config: %q", got)
	}
	process := "/usr/bin/env '/fixture/helper' 'team'"
	if got := awsConfigContent(process); got != "[default]\ncredential_process = "+process+"\n" {
		t.Fatalf("config: %q", got)
	}
}
