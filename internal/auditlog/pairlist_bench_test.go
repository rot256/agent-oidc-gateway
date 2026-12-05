package auditlog

import (
	"fmt"
	"io"
	"testing"
)

func BenchmarkAuditPairList128(b *testing.B) {
	pairs := make([]string, 128)
	for i := range pairs {
		pairs[i] = fmt.Sprintf("github:write example/repo@agent/fixture/branch-%d", i)
	}
	logger := New(io.Discard, 1)
	b.ReportAllocs()
	for b.Loop() {
		logger.Info("request_created", "session", "fixture", "pairs", pairs)
	}
}
