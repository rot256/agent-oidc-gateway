// Package gwcompat checks Baxter's minimum supported bx version.
package gwcompat

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"golang.org/x/mod/semver"

	"github.com/rot256/agent-oidc-gateway/internal/buildinfo"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
)

// v0.5.0 is the first published bx client with native gh and tool-driven intents.
const Minimum = "v0.5.0"

const MinimumHeader = "X-Min-Gw-Version"

// ErrUpgradeRequired is returned after authorization and before committing an operation.
var ErrUpgradeRequired = errors.New("bx upgrade required")

type outdatedKey struct{}

// Mark records version compatibility without deciding whether to disclose it.
// This is a compatibility check, not a security control. Clients without a
// recognizable bx (or legacy gw) version are treated as compatible.
func Mark(r *http.Request) *http.Request {
	if Check(r.Context()) != nil {
		return r
	}
	ua := r.UserAgent()
	version, ok := strings.CutPrefix(ua, "bx/")
	if !ok {
		version, ok = strings.CutPrefix(ua, "gw/")
	}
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
	w.Header().Set("X-Gateway-Error", errcode.UpgradeRequired.String())
	http.Error(w, "Upgrade bx to "+Minimum+" or later.", http.StatusUpgradeRequired)
	return http.StatusUpgradeRequired
}
