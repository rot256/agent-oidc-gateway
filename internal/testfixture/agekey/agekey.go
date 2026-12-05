// Package agekey makes test identities for the gateway's X25519 unlock paths.
package agekey

import (
	"testing"

	"filippo.io/age"
)

// NewX25519 generates a fresh identity using the on-disk and pasted key
// format the gateway currently supports.
func NewX25519(t testing.TB) *age.X25519Identity {
	t.Helper()
	//lint:ignore SA1019 These fixtures exercise X25519-only key loading and unlock paths.
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatalf("generate test age identity: %v", err)
	}
	return id
}
