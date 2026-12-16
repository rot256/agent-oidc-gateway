package githubapi

import (
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
)

func TestCILogStopJSONRoundTripAndLenientCode(t *testing.T) {
	t.Parallel()

	// Zero Code is omitted on marshal.
	notFound := CILogStop{Reason: CILogStopLogNotFound, JobID: 7}
	raw, err := strictjson.Marshal(notFound)
	if err != nil {
		t.Fatalf("Marshal(notFound) = %v", err)
	}
	if string(raw) != `{"reason":"log_not_found","job_id":7}` {
		t.Fatalf("Marshal(notFound) = %s", raw)
	}
	var decoded CILogStop
	if err := strictjson.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("Unmarshal(notFound) = %v", err)
	}
	if decoded != notFound {
		t.Fatalf("decoded = %+v, want %+v", decoded, notFound)
	}

	// Registered Code round-trips as errcode.Code.
	gwStop := CILogStop{
		Reason:     CILogStopGatewayError,
		JobID:      9,
		Status:     429,
		Code:       errcode.RateLimited,
		RetryAfter: 12,
	}
	raw, err = strictjson.Marshal(gwStop)
	if err != nil {
		t.Fatalf("Marshal(gwStop) = %v", err)
	}
	var decodedGW CILogStop
	if err := strictjson.Unmarshal(raw, &decodedGW); err != nil {
		t.Fatalf("Unmarshal(gwStop) = %v", err)
	}
	if decodedGW.Code != errcode.RateLimited || decodedGW.RawCode != errcode.RateLimited.String() || decodedGW.RetryAfter != 12 {
		t.Fatalf("decodedGW = %+v", decodedGW)
	}

	// Unrecognized Code from a newer server decodes leniently into RawCode.
	var future CILogStop
	if err := strictjson.Unmarshal([]byte(`{"reason":"gateway_error","job_id":3,"status":502,"code":"future_log_code"}`), &future); err != nil {
		t.Fatalf("Unmarshal(future) = %v", err)
	}
	if !future.Code.IsZero() || future.RawCode != "future_log_code" || future.Status != 502 {
		t.Fatalf("future = %+v, want zero Code and RawCode=future_log_code", future)
	}
}

func TestCILogStopReasonTypedConstants(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		reason CILogStopReason
		wire   string
	}{
		{CILogStopInvalidUTF8, "invalid_utf8"},
		{CILogStopShortSource, "short_source_buffer"},
		{CILogStopLogNotFound, "log_not_found"},
		{CILogStopGatewayError, "gateway_error"},
	} {
		if string(tc.reason) != tc.wire {
			t.Errorf("%v = %q, want %q", tc.reason, string(tc.reason), tc.wire)
		}
		var got CILogStop
		if err := strictjson.Unmarshal([]byte(`{"reason":"`+tc.wire+`"}`), &got); err != nil {
			t.Fatalf("Unmarshal(%q) = %v", tc.wire, err)
		}
		if got.Reason != tc.reason {
			t.Errorf("Unmarshal(%q).Reason = %q, want %q", tc.wire, got.Reason, tc.reason)
		}
	}
}
