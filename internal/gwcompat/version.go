// Package gwcompat checks the gateway's minimum supported gw version.
package gwcompat

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"golang.org/x/mod/semver"

	"github.com/rot256/agent-oidc-gateway/internal/buildinfo"
)

// v0.1.0 predates gw. v0.1.1 is the earliest possible release of gw.
const Minimum = "v0.1.1"

const MinimumHeader = "X-Min-Gw-Version"

// ErrUpgradeRequired is returned after authorization and before committing an operation.
var ErrUpgradeRequired = errors.New("gw upgrade required")

type outdatedKey struct{}

// Mark records version compatibility without deciding whether to disclose it.
// This is a compatibility check, not a security control. Clients without a
// recognizable gw version are treated as compatible.
func Mark(r *http.Request) *http.Request {
	version, ok := strings.CutPrefix(r.UserAgent(), "gw/")
	if !ok {
		return r
	}
	version = buildinfo.Semver(version)
	if version == "" || semver.Compare(version, Minimum) >= 0 {
		return r
	}
	return r.WithContext(context.WithValue(r.Context(), outdatedKey{}, true))
}

func Check(ctx context.Context) error {
	if ctx.Value(outdatedKey{}) == true {
		return ErrUpgradeRequired
	}
	return nil
}

func Reject(w http.ResponseWriter) int {
	w.Header().Set(MinimumHeader, Minimum)
	http.Error(w, "Upgrade gw to "+Minimum+" or later.", http.StatusUpgradeRequired)
	return http.StatusUpgradeRequired
}
