package namestore

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestOperatorMetadataSurvivesRestart(t *testing.T) {
	dir, rep := initTestDir(t)
	open := func() *Store {
		s, err := Open(dir, rep.NamespaceID)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	reserve := func(client string) string {
		r, err := s.Reserve(testReserveParams(client), time.Now)
		if err != nil {
			t.Fatal(err)
		}
		return r.Name
	}
	a, b := reserve("first"), reserve("second")
	before, _ := s.LookupEnrollment(a)
	for _, value := range []string{"hidden\u202e", strings.Repeat("x", 65), b} {
		if !errors.Is(s.SetDisplayName(a, value), ErrInvalidLabel) {
			t.Fatalf("accepted %q", value)
		}
	}
	for _, name := range []string{a, b} {
		if err := s.SetDisplayName(name, "Release <CI>"); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = open()
	if label, _ := s.OperatorInfo(a, "first"); label != "Release <CI>" {
		t.Fatal(label)
	}
	if after, ok := s.LookupEnrollment(a); !ok || after != before {
		t.Fatal("identity changed")
	}
	if err := s.SetDisplayName(a, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.SetBlocked("first", true); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = open()
	defer s.Close()
	if _, err := s.Reserve(testReserveParams("first"), time.Now); !errors.Is(err, ErrClientRemoved) {
		t.Fatalf("blocked enrollment: %v", err)
	}
	if err := s.SetBlocked("first", false); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.LookupEnrollment(a); ok {
		t.Fatal("unblock revived old certificate")
	}
	if _, ok := s.LookupEnrollment(b); !ok {
		t.Fatal("affected another client")
	}
	if reserve("first") == a {
		t.Fatal("reused old agent ID")
	}
}
