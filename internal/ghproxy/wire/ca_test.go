package wire

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"io"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

func TestCertificates(t *testing.T) {
	now := time.Now().UTC()
	ca, leaves, err := Certificates(now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := Certificates(now, now.Add(time.Hour))
	if err != nil || bytes.Equal(ca, other) {
		t.Fatal("invocations shared proxy root")
	}
	if len(leaves) != 3 {
		t.Fatalf("issued %d leaves", len(leaves))
	}
	rootBlock, _ := pem.Decode(ca)
	if rootBlock == nil {
		t.Fatal("missing root")
	}
	root, err := x509.ParseCertificate(rootBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !root.PermittedDNSDomainsCritical || len(root.PermittedDNSDomains) != 1 || root.PermittedDNSDomains[0] != GitHost {
		t.Fatal("missing critical GitHub name constraint")
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	for host, tlsCert := range leaves {
		leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != host || leaf.IsCA {
			t.Fatalf("wrong leaf for %s", host)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: host, CurrentTime: now}); err != nil {
			t.Fatal(err)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "evil." + host, CurrentTime: now}); err == nil {
			t.Fatalf("leaf for %s accepted subdomain", host)
		}
	}
}

func TestRedactorSplitCredential(t *testing.T) {
	const token = "fixture-secret"
	const input = "start " + token + " by " + token + " end"
	for _, source := range []io.Reader{strings.NewReader(input), iotest.OneByteReader(strings.NewReader(input)), iotest.DataErrReader(strings.NewReader(input))} {
		var out bytes.Buffer
		if err := NewRedactor(token).Copy(&out, source); err != nil {
			t.Fatal(err)
		}
		if want := "start [redacted] by [redacted] end"; out.String() != want {
			t.Fatalf("got %q, want %q", out.String(), want)
		}
	}
}

func TestRedactorDiscardsPartialTokenOnFailedRead(t *testing.T) {
	var out bytes.Buffer
	r := io.MultiReader(strings.NewReader(strings.Repeat("x", 64)+"fixture-se"), iotest.ErrReader(io.ErrUnexpectedEOF))
	if err := NewRedactor("fixture-secret").Copy(&out, r); err != io.ErrUnexpectedEOF {
		t.Fatalf("copy returned %v", err)
	}
	if strings.Contains(out.String(), "fixture-se") {
		t.Fatal("partial terminal token escaped on a failed response")
	}
}

func TestRedactorPublishesACompleteSmallFrameBeforeAnotherRead(t *testing.T) {
	var out bytes.Buffer
	first := strings.NewReader("ready\n")
	source := io.MultiReader(first, readFunc(func(buf []byte) (int, error) {
		if out.String() != "ready\n" {
			t.Errorf("the complete progress frame was buffered: %q", out.String())
		}
		return copy(buf, "done\n"), io.EOF
	}))
	if err := NewRedactor("fixture-secret").Copy(&out, source); err != nil {
		t.Fatal(err)
	}
	if out.String() != "ready\ndone\n" {
		t.Fatalf("unexpected result %q", out.String())
	}
}

type readFunc func([]byte) (int, error)

func (f readFunc) Read(buf []byte) (int, error) { return f(buf) }
