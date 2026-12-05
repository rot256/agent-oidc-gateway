// Package agekey makes test identities for the gateway's X25519 unlock paths.
package agekey

import (
	"bytes"
	"io"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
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

// ArmorWithPassphrase produces the same file format as age -p -a. A low
// work factor keeps test runs fast.
func ArmorWithPassphrase(t testing.TB, identity, passphrase string) string {
	t.Helper()
	recipient, err := age.NewScryptRecipient(passphrase)
	if err != nil {
		t.Fatal(err)
	}
	recipient.SetWorkFactor(10)
	var out bytes.Buffer
	armored := armor.NewWriter(&out)
	writer, err := age.Encrypt(armored, recipient)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(writer, "# created for test\n"+identity+"\n"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := armored.Close(); err != nil {
		t.Fatal(err)
	}
	return out.String()
}
