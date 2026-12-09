package agentpki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSlugAndNameGrammar(t *testing.T) {
	normCases := []struct {
		in   string
		want string
	}{
		{"", "agent"},
		{"---___...", "agent"},
		{"My_Repo.Name", "my-repo-name"},
		{"  Hello   WORLD!! ", "hello-world"},
		{"alpha--beta---gamma", "alpha-beta-gamma"},
		{"café/repo", "caf-repo"},
		{strings.Repeat("a", 40) + "-extra", strings.Repeat("a", 40)},
		{strings.Repeat("a", 35) + "-" + strings.Repeat("b", 10), strings.Repeat("a", 35)},
		{strings.Repeat("x", 50), strings.Repeat("x", 40)},
		{"one-two-three-four-five-six-seven-eight-nine-ten", "one-two-three-four-five-six-seven-eight"},
		{"my-project-2", "my-project"},
		{"foo-1-2", "foo"},
		{"2026-12-04", "2026"},
		{"repo_123", "repo"},
		{"001", "001"},
		{strings.Repeat("a", 30) + "-123-" + strings.Repeat("b", 20), strings.Repeat("a", 30)},
	}
	for _, tc := range normCases {
		got := NormalizeSlug(tc.in)
		if got != tc.want {
			t.Errorf("NormalizeSlug(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if err := ValidateSlug(got); err != nil {
			t.Errorf("NormalizeSlug(%q) = %q failed ValidateSlug: %v", tc.in, got, err)
		}
	}

	for _, s := range []string{"a", "0", "a-b", "foo2", "a-1b", "a-2-b", strings.Repeat("a", 40)} {
		if err := ValidateSlug(s); err != nil {
			t.Errorf("ValidateSlug(%q) unexpected error: %v", s, err)
		}
	}
	for _, s := range []string{"", "-a", "a-", "a--b", "A", "a_b", "a.b", "a/b", "a b", strings.Repeat("a", 41), "foo-0", "foo-1", "foo-2", "foo-bar-123", "foo-00000000", "a-1-2"} {
		err := ValidateSlug(s)
		if !errors.Is(err, ErrInvalidSlug) {
			t.Errorf("ValidateSlug(%q) = %v, want ErrInvalidSlug", s, err)
		}
	}

	for _, tc := range []struct {
		slug string
		seq  uint32
		want string
	}{
		{"my-agent", 0, "my-agent"},
		{"my-agent", 1, "my-agent-2"},
		{"my-agent", 2, "my-agent-3"},
		{"my-agent", 42, "my-agent-43"},
		{"my-agent", 9_999_998, "my-agent-9999999"},
		{"my-agent", 9_999_999, "my-agent-10000000"},
		{"my-agent", MaxNameSeq, "my-agent-100000000"},
	} {
		name, err := FormatName(tc.slug, tc.seq)
		if err != nil || name != tc.want {
			t.Fatalf("FormatName(%q, %d) = (%q, %v), want (%q, nil)", tc.slug, tc.seq, name, err, tc.want)
		}
		vSlug, vSeq, vErr := ValidateName(name)
		if vErr != nil || vSlug != tc.slug || vSeq != tc.seq {
			t.Fatalf("ValidateName(%q) = (%q, %d, %v), want (%q, %d, nil)", name, vSlug, vSeq, vErr, tc.slug, tc.seq)
		}
	}
	if _, err := FormatName("my-agent-2", 0); !errors.Is(err, ErrInvalidSlug) {
		t.Fatalf("FormatName digit-suffixed slug = %v, want ErrInvalidSlug", err)
	}
	if _, err := FormatName("my-agent", MaxNameSeq+1); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("FormatName overflow = %v, want ErrInvalidName", err)
	}

	invalidNames := []string{
		"",
		"agent-0",
		"agent-1",
		"agent-02",
		"workspace-00000000",
		"my-agent-00000042",
		"foo-09999999",
		"agent-0000000",
		"agent-000000000",
		"agent-100000001",
		"task-a-0",
		"task-a-0-2",
		"task-a-0-00000000",
		"task-a-0-10000000",
		"task-a-0-100000000",
		"Agent",
		"Agent-00000000",
		"-00000000",
		"a--b",
		"a--b-00000000",
		strings.Repeat("a", 41),
		strings.Repeat("a", 41) + "-2",
		strings.Repeat("a", 41) + "-00000000",
		strings.Repeat("a", 39) + "-0-10000000",
		"agent_00000000",
		"agent-\u0660\u0660\u0660\u0660\u0660\u0660\u0660\u0660",
	}
	for _, bad := range invalidNames {
		if _, _, err := ValidateName(bad); !errors.Is(err, ErrInvalidName) {
			t.Errorf("ValidateName(%q) = %v, want ErrInvalidName", bad, err)
		}
	}
	if !strings.Contains(SlugFormatHint, strconv.Itoa(MaxSlugLen)) {
		t.Errorf("SlugFormatHint %q does not state MaxSlugLen (%d)", SlugFormatHint, MaxSlugLen)
	}
}

func TestGenerateValidateAndStrictPEMCA(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ca, err := GenerateCA("test client CA", now, 365*24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	if !strings.HasPrefix(ca.SPKIDigest, "sha256:") || len(ca.SPKIDigest) != len("sha256:")+64 {
		t.Fatalf("unexpected CA SPKI digest: %q", ca.SPKIDigest)
	}
	if err := ValidateCAForIssuance(ca, now); err != nil {
		t.Fatalf("ValidateCAForIssuance: %v", err)
	}

	// PKCS#8 round-trip produces canonical PEM without extra comments.
	ca2, err := ParseAndValidateCA(ca.CertPEM, ca.KeyPEM)
	if err != nil {
		t.Fatalf("ParseAndValidateCA: %v", err)
	}
	if ca2.SPKIDigest != ca.SPKIDigest || !bytes.Equal(ca2.CertPEM, ca.CertPEM) {
		t.Fatalf("CA round-trip mismatch")
	}

	// Regression probe: leading preamble, PEM headers, malformed first block
	// followed by valid block, and trailing garbage MUST ALL be rejected!
	withPreamble := append([]byte("# operator comment\n"), ca.CertPEM...)
	if _, err := ParseAndValidateCACert(withPreamble); err == nil {
		t.Error("ParseAndValidateCACert accepted leading preamble comment")
	}
	withTrailing := append(append([]byte(nil), ca.CertPEM...), []byte("trailing junk\n")...)
	if _, err := ParseAndValidateCACert(withTrailing); err == nil {
		t.Error("ParseAndValidateCACert accepted trailing junk")
	}
	malformedFirst := append([]byte("-----BEGIN CERTIFICATE-----\n!!!not-base64!!!\n-----END CERTIFICATE-----\n"), ca.CertPEM...)
	if _, err := ParseAndValidateCACert(malformedFirst); err == nil {
		t.Error("ParseAndValidateCACert skipped malformed first block")
	}
	withHeader := pem.EncodeToMemory(&pem.Block{
		Type:    "CERTIFICATE",
		Headers: map[string]string{"Comment": "forbidden"},
		Bytes:   ca.Cert.Raw,
	})
	if _, err := ParseAndValidateCACert(withHeader); err == nil {
		t.Error("ParseAndValidateCACert accepted PEM headers")
	}

	// Same-key CA renewal with unchanged subject/KID succeeds; altered subject fails.
	sameKeyOK, err := RenewCACertSameKey(ca, now.Add(time.Hour), 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateSameKeyCARenewal(ca, sameKeyOK); err != nil {
		t.Fatalf("ValidateSameKeyCARenewal valid renewal: %v", err)
	}
	serial, _ := RandomSerial128()
	changedSubjTmpl := buildCATemplate("altered subject CA", serial, bytes.Clone(ca.Cert.SubjectKeyId), now.Add(time.Hour), 365*24*time.Hour)
	changedDER, err := x509.CreateCertificate(rand.Reader, changedSubjTmpl, changedSubjTmpl, ca.Key.PublicKey(), ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	changedCA, err := ParseAndValidateCA(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: changedDER}), ca.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateSameKeyCARenewal(ca, changedCA); err == nil {
		t.Fatal("ValidateSameKeyCARenewal accepted altered subject with same SPKI")
	}

	// Mismatched key must be rejected.
	otherCA, err := GenerateCA("other CA", now, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseAndValidateCA(ca.CertPEM, otherCA.KeyPEM); err == nil {
		t.Fatal("ParseAndValidateCA accepted mismatched key")
	}

	t.Run("rejects_bad_ca_profiles", func(t *testing.T) {
		k65, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		// Non-self-issued CA (signed by k65 but issuer subject != cert subject) rejected!
		parentTmpl := buildCATemplate("parent-cn", big.NewInt(1), []byte{1, 2, 3, 4}, now, time.Hour)
		childTmpl := buildCATemplate("child-cn", big.NewInt(2), []byte{1, 2, 3, 4}, now, time.Hour)
		childDER, err := x509.CreateCertificate(rand.Reader, childTmpl, parentTmpl, k65.PublicKey(), k65)
		if err != nil {
			t.Fatal(err)
		}
		childCert, _ := x509.ParseCertificate(childDER)
		if err := ValidateCACert(childCert); err == nil {
			t.Error("ValidateCACert accepted non-self-issued CA")
		}

		// Unhandled critical extension rejected!
		critTmpl := buildCATemplate("crit-ca", big.NewInt(3), []byte{1, 2, 3, 4}, now, time.Hour)
		critTmpl.ExtraExtensions = []pkix.Extension{{
			Id:       asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 99},
			Critical: true,
			Value:    []byte{0x05, 0x00},
		}}
		critDER, err := x509.CreateCertificate(rand.Reader, critTmpl, critTmpl, k65.PublicKey(), k65)
		if err != nil {
			t.Fatal(err)
		}
		critCert, _ := x509.ParseCertificate(critDER)
		if err := ValidateCACert(critCert); err == nil {
			t.Error("ValidateCACert accepted unhandled critical extension")
		}

		mutateCases := []struct {
			name   string
			mutate func(*x509.Certificate)
		}{
			{"pathlen_1", func(c *x509.Certificate) { c.MaxPathLen = 1; c.MaxPathLenZero = false }},
			{"server_auth_eku", func(c *x509.Certificate) {
				c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
			}},
			{"extra_key_usage", func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature }},
			{"non_critical_nc", func(c *x509.Certificate) { c.PermittedDNSDomainsCritical = false }},
			{"missing_dns_excl", func(c *x509.Certificate) { c.ExcludedDNSDomains = nil }},
			{"missing_email_excl", func(c *x509.Certificate) { c.ExcludedEmailAddresses = nil }},
			{"missing_ip_excl", func(c *x509.Certificate) { c.ExcludedIPRanges = nil }},
			{"only_ipv4_excl", func(c *x509.Certificate) {
				c.ExcludedIPRanges = []*net.IPNet{{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}}
			}},
		}
		for _, mc := range mutateCases {
			tmpl := buildCATemplate("mutated", big.NewInt(10), []byte{1, 2, 3, 4}, now, time.Hour)
			mc.mutate(tmpl)
			der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k65.PublicKey(), k65)
			if err != nil {
				t.Fatalf("%s CreateCertificate: %v", mc.name, err)
			}
			parsed, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatalf("%s ParseCertificate: %v", mc.name, err)
			}
			if err := ValidateCACert(parsed); err == nil {
				t.Errorf("ValidateCACert accepted mutated CA %q", mc.name)
			}
		}
	})
}

func TestCSRVerification(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, err := CreateCSR(priv)
	if err != nil {
		t.Fatalf("CreateCSR: %v", err)
	}
	pub, err := ParseAndVerifyCSR(csrPEM)
	if err != nil {
		t.Fatalf("ParseAndVerifyCSR: %v", err)
	}
	if !pub.Equal(priv.PublicKey()) {
		t.Fatal("parsed CSR public key mismatch")
	}

	// Leading junk before CSR rejected.
	if _, err := ParseAndVerifyCSR(append([]byte("junk\n"), csrPEM...)); err == nil {
		t.Fatal("ParseAndVerifyCSR accepted leading junk")
	}

	// P-384, Ed25519, ML-DSA-44 CSRs rejected.
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p384CSR, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, p384)
	if _, err := ParseAndVerifyCSR(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: p384CSR})); err == nil {
		t.Fatal("ParseAndVerifyCSR accepted P-384 CSR")
	}
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	edCSR, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, edPriv)
	if _, err := ParseAndVerifyCSR(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: edCSR})); err == nil {
		t.Fatal("ParseAndVerifyCSR accepted Ed25519 CSR")
	}
	k44, _ := mldsa.GenerateKey(mldsa.MLDSA44())
	csr44, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{SignatureAlgorithm: x509.MLDSA44}, k44)
	if _, err := ParseAndVerifyCSR(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr44})); err == nil {
		t.Fatal("ParseAndVerifyCSR accepted ML-DSA-44 CSR")
	}
}

func TestLeafIssuanceAndX509Probes(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 500_000_000, time.UTC)
	ca, err := GenerateCA("gw client CA", now, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leafPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := RandomNonce()
	if err != nil {
		t.Fatal(err)
	}
	nb, na, expAt, err := ComputeLeafValidity(now, now.UnixNano(), 7*24*time.Hour, 30*24*time.Hour, ca.Cert.NotAfter)
	if err != nil {
		t.Fatalf("ComputeLeafValidity: %v", err)
	}
	if nb.Nanosecond() != 0 || na.Nanosecond() != 0 {
		t.Fatalf("leaf validity not floored to whole seconds: nb=%v na=%v", nb, na)
	}
	if expAt.Sub(now) != 30*24*time.Hour {
		t.Fatalf("unexpected enrollment_expires_at: %v", expAt)
	}

	leafPEM, leafCert, err := IssueLeaf(ca, LeafParams{
		Name:      "workspace",
		PublicKey: leafPriv.PublicKey(),
		NotBefore: nb,
		NotAfter:  na,
	})
	if err != nil {
		t.Fatalf("IssueLeaf: %v", err)
	}

	claims := IdentityClaims{
		Name:               "workspace",
		Client:             "client-a",
		EnrolledAtUnixNano: now.UnixNano(),
		Nonce:              nonce,
		LeafSPKIDigest:     SPKIDigest(leafCert.RawSubjectPublicKeyInfo),
		IssuerSPKIDigest:   ca.SPKIDigest,
	}
	principal, err := VerifyLeafIdentity(leafCert, ca.Cert, claims, now)
	if err != nil {
		t.Fatalf("VerifyLeafIdentity: %v", err)
	}
	if principal.BranchPrefix().String() != "agent/workspace/" {
		t.Fatalf("branch prefix = %q", principal.BranchPrefix().String())
	}

	// VerifyLeafIdentity derives agent/<name>/ for bare and suffixed names.
	for _, cn := range []string{"workspace", "workspace-2"} {
		_, cLeaf, err := IssueLeaf(ca, LeafParams{
			Name:      cn,
			PublicKey: leafPriv.PublicKey(),
			NotBefore: nb,
			NotAfter:  na,
		})
		if err != nil {
			t.Fatalf("IssueLeaf(%q): %v", cn, err)
		}
		p, err := VerifyLeafIdentity(cLeaf, ca.Cert, IdentityClaims{
			Name:               cn,
			Client:             "client-a",
			EnrolledAtUnixNano: now.UnixNano(),
			Nonce:              nonce,
			LeafSPKIDigest:     SPKIDigest(cLeaf.RawSubjectPublicKeyInfo),
			IssuerSPKIDigest:   ca.SPKIDigest,
		}, now)
		if err != nil {
			t.Fatalf("VerifyLeafIdentity(%q): %v", cn, err)
		}
		if got, want := p.BranchPrefix().String(), "agent/"+cn+"/"; got != want {
			t.Fatalf("BranchPrefix(%q) = %q, want %q", cn, got, want)
		}
	}

	// VerifyEnrolledLeaf succeeds with matching claims; mismatched leaf SPKI fails.
	if _, err := VerifyEnrolledLeaf(leafPEM, ca.CertPEM, leafPriv.PublicKey(), claims, "workspace", principal.ID(), now); err != nil {
		t.Fatalf("VerifyEnrolledLeaf: %v", err)
	}
	badSPKIClaims := claims
	badSPKIClaims.LeafSPKIDigest = "sha256:" + strings.Repeat("0", 64)
	if _, err := VerifyLeafIdentity(leafCert, ca.Cert, badSPKIClaims, now); err == nil {
		t.Fatal("VerifyLeafIdentity accepted mismatched leaf SPKI")
	}

	// Renewed leaf with a distinct random serial for the same key and CN authenticates
	// to the exact same Principal ID without updating stored claims.
	_, renewedLeaf, err := IssueLeaf(ca, LeafParams{
		Name:      "workspace",
		PublicKey: leafPriv.PublicKey(),
		NotBefore: nb.Add(time.Hour),
		NotAfter:  na.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("IssueLeaf renewed: %v", err)
	}
	pRenewed, err := VerifyLeafIdentity(renewedLeaf, ca.Cert, claims, now.Add(2*time.Hour))
	if err != nil || pRenewed.ID() != principal.ID() {
		t.Fatalf("renewed leaf VerifyLeafIdentity = (%+v, %v), want same ID %s", pRenewed, err, principal.ID())
	}

	// Re-enrolling same key with new nonce produces distinct Principal ID.
	nonce2, _ := RandomNonce()
	_, leaf2, err := IssueLeaf(ca, LeafParams{
		Name:      "workspace-2",
		PublicKey: leafPriv.PublicKey(),
		NotBefore: nb,
		NotAfter:  na,
	})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := VerifyLeafIdentity(leaf2, ca.Cert, IdentityClaims{
		Name:               "workspace-2",
		Client:             "client-a",
		EnrolledAtUnixNano: now.UnixNano() + 1,
		Nonce:              nonce2,
		LeafSPKIDigest:     SPKIDigest(leaf2.RawSubjectPublicKeyInfo),
		IssuerSPKIDigest:   ca.SPKIDigest,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if p2.ID() == principal.ID() {
		t.Fatal("re-enrolling same key produced identical principal ID")
	}

	// Same-key CA certificate renewal retains valid leaves and Principal ID.
	renewedCA, err := RenewCACertSameKey(ca, now.Add(24*time.Hour), 365*24*time.Hour)
	if err != nil {
		t.Fatalf("RenewCACertSameKey: %v", err)
	}
	afterRenew, err := VerifyLeafIdentity(leafCert, renewedCA.Cert, claims, now.Add(24*time.Hour))
	if err != nil || afterRenew.ID() != principal.ID() {
		t.Fatalf("same-key CA renewal failed: err=%v", err)
	}

	// Fresh-key CA rotation rejects prior leaves.
	rotatedCA, err := GenerateCA("gw client CA", now.Add(24*time.Hour), 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyLeafChain(leafCert, rotatedCA.Cert, now.Add(24*time.Hour)); err == nil {
		t.Fatal("VerifyLeafChain accepted leaf under rotated fresh-key CA")
	}

	forgeLeaf := func(t *testing.T, mutate func(*x509.Certificate)) *x509.Certificate {
		t.Helper()
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(999),
			Subject:               pkix.Name{CommonName: "workspace"},
			NotBefore:             nb,
			NotAfter:              na,
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			BasicConstraintsValid: true,
			IsCA:                  false,
			SignatureAlgorithm:    x509.MLDSA65,
		}
		mutate(tmpl)
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, leafPriv.PublicKey(), ca.Key)
		if err != nil {
			t.Fatalf("CreateCertificate forged leaf: %v", err)
		}
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("ParseCertificate forged leaf: %v", err)
		}
		return parsed
	}

	t.Run("forged_dns_email_ip_san_rejected", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			mutate func(*x509.Certificate)
		}{
			{"dns", func(c *x509.Certificate) { c.DNSNames = []string{"service.example.com"} }},
			{"email", func(c *x509.Certificate) { c.EmailAddresses = []string{"alice@example.com"} }},
			{"ipv4", func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.ParseIP("192.0.2.10")} }},
			{"ipv6", func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.ParseIP("2001:db8::1")} }},
		} {
			forged := forgeLeaf(t, tc.mutate)
			if _, err := forged.Verify(x509.VerifyOptions{
				Roots:       ca.CertPool(),
				CurrentTime: now,
				KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			}); err == nil {
				t.Errorf("x509.Verify accepted forged %s SAN leaf", tc.name)
			}
			if err := ValidateLeafProfile(forged); err == nil {
				t.Errorf("ValidateLeafProfile accepted forged %s SAN leaf", tc.name)
			}
		}
	})

	t.Run("hostless_and_arbitrary_san_rejected", func(t *testing.T) {
		emptySAN, _ := asn1.Marshal([]asn1.RawValue{})
		forgedEmpty := forgeLeaf(t, func(c *x509.Certificate) {
			c.ExtraExtensions = append(c.ExtraExtensions, pkix.Extension{Id: oidExtensionSubjectAltName, Value: emptySAN})
		})
		if err := ValidateLeafProfile(forgedEmpty); err == nil {
			t.Fatal("ValidateLeafProfile accepted empty SAN extension")
		}
		u, _ := url.Parse("spiffe://cluster.local/ns/default/sa/agent")
		forgedURI := forgeLeaf(t, func(c *x509.Certificate) { c.URIs = []*url.URL{u} })
		if err := ValidateLeafProfile(forgedURI); err == nil {
			t.Fatal("ValidateLeafProfile accepted URI SAN")
		}
		regIDVal, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 3, 4})
		regIDSeq, _ := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 8, Bytes: regIDVal[2:]}})
		forgedRegID := forgeLeaf(t, func(c *x509.Certificate) {
			c.ExtraExtensions = append(c.ExtraExtensions, pkix.Extension{Id: oidExtensionSubjectAltName, Value: regIDSeq})
		})
		if err := ValidateLeafProfile(forgedRegID); err == nil {
			t.Fatal("ValidateLeafProfile accepted arbitrary RegisteredID SAN")
		}
	})

	t.Run("server_cert_chained_to_client_ca_fails", func(t *testing.T) {
		srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		srvTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(500),
			Subject:               pkix.Name{CommonName: "gateway.example.internal"},
			DNSNames:              []string{"gateway.example.internal"},
			NotBefore:             nb,
			NotAfter:              na,
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
			SignatureAlgorithm:    x509.MLDSA65,
		}
		srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, ca.Cert, &srvKey.PublicKey, ca.Key)
		if err != nil {
			t.Fatal(err)
		}
		srvCert, _ := x509.ParseCertificate(srvDER)
		if _, err := srvCert.Verify(x509.VerifyOptions{
			DNSName:     "gateway.example.internal",
			Roots:       ca.CertPool(),
			CurrentTime: now,
			KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err == nil {
			t.Fatal("x509.Verify accepted server cert chained to client CA")
		}
	})

	t.Run("client_leaf_rejected_as_tls_server", func(t *testing.T) {
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			Certificates: []tls.Certificate{{
				Certificate: [][]byte{leafCert.Raw},
				PrivateKey:  leafPriv,
				Leaf:        leafCert,
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		srvErrCh := make(chan error, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				srvErrCh <- err
				return
			}
			defer conn.Close()
			srvErrCh <- conn.(*tls.Conn).Handshake()
		}()
		cliConn, cliErr := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			ServerName:       "workspace",
			RootCAs:          ca.CertPool(),
			Time:             func() time.Time { return now },
		})
		if cliConn != nil {
			_ = cliConn.Close()
		}
		<-srvErrCh
		if cliErr == nil {
			t.Fatal("TLS client accepted agent client leaf certificate as TLS server")
		}
	})

	t.Run("forbidden_leaf_mutations_and_p384_key", func(t *testing.T) {
		for _, bc := range []struct {
			name   string
			mutate func(*x509.Certificate)
		}{
			{"server_auth_eku", func(c *x509.Certificate) {
				c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
			}},
			{"unknown_eku", func(c *x509.Certificate) { c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 2, 3, 4}} }},
			{"extra_key_usage", func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment }},
			{"is_ca", func(c *x509.Certificate) { c.IsCA = true }},
			{"extra_subject_org", func(c *x509.Certificate) { c.Subject.Organization = []string{"Acme"} }},
			{"bad_cn_grammar", func(c *x509.Certificate) { c.Subject.CommonName = "Bad_Name" }},
			{"bad_cn_seq_1", func(c *x509.Certificate) { c.Subject.CommonName = "workspace-1" }},
		} {
			forged := forgeLeaf(t, bc.mutate)
			if err := ValidateLeafProfile(forged); err == nil {
				t.Errorf("ValidateLeafProfile accepted forged leaf %q", bc.name)
			}
		}

		// P-384 leaf with valid BasicConstraints extension present must fail specifically for key type!
		ecKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		bcDER, _ := asn1.Marshal(struct {
			IsCA bool `asn1:"optional"`
		}{IsCA: false})
		ecTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(777),
			Subject:               pkix.Name{CommonName: "workspace"},
			NotBefore:             nb,
			NotAfter:              na,
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			BasicConstraintsValid: true,
			IsCA:                  false,
			SignatureAlgorithm:    x509.MLDSA65,
			ExtraExtensions: []pkix.Extension{{
				Id:       oidExtensionBasicConstraints,
				Critical: true,
				Value:    bcDER,
			}},
		}
		ecDER, err := x509.CreateCertificate(rand.Reader, ecTmpl, ca.Cert, &ecKey.PublicKey, ca.Key)
		if err != nil {
			t.Fatal(err)
		}
		ecCert, _ := x509.ParseCertificate(ecDER)
		err = ValidateLeafProfile(ecCert)
		if err == nil || !strings.Contains(err.Error(), "ML-DSA-65") {
			t.Fatalf("ValidateLeafProfile(P-384) = %v, want ML-DSA-65 key error", err)
		}
	})
}
