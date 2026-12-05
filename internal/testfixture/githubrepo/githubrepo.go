// Package githubrepo provides stable fake identities for tests that exercise
// gateway behavior without a GitHub API server.
package githubrepo

import (
	"context"
	"hash/fnv"
	"strings"
)

// ID returns a stable, positive ID per fixture repository name.
func ID(slug string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(strings.ToLower(slug)))
	return int64(h.Sum64()>>1) + 1
}

func Resolve(_ context.Context, slug string) (int64, error) {
	return ID(slug), nil
}
