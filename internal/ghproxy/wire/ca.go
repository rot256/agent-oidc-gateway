package wire

import (
	"crypto/tls"
	"time"

	"github.com/zksecurity/baxter/internal/localproxy"
)

func Certificates(now, until time.Time) ([]byte, map[string]*tls.Certificate, error) {
	return localproxy.Certificates(now, until, GitHost, hosts...)
}
