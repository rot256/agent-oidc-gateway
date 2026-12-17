// Package agentpki implements the ML-DSA-65 client PKI for gw agent identities:
// dedicated constrained client CA generation and validation, CN-only SAN-less
// leaf issuance and strict profile verification, deterministic principal IDs,
// and sealed principals.
//
// Enrollment claims (client, enrolled_at, nonce, leaf SPKI, issuer SPKI) are
// stored durably in namestore keyed by CN rather than in a custom X.509
// extension, avoiding private OIDs. Because the allocated CN (<slug> or
// <slug>-<n>)
// is syntactically a single DNS label, server-certificate misuse is prevented
// by requiring no SAN extension, clientAuth-only EKU, and critical CA name
// constraints excluding all DNS, email, and IP names.
package agentpki

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// KeyTypeMLDSA65 is the display label for ML-DSA-65 leaf keys.
	KeyTypeMLDSA65 = "ML-DSA-65"
	// SPKIDigestPrefix is the OCI-style prefix for SHA-256 SPKI digests.
	SPKIDigestPrefix = "sha256:"
	// PrincipalIDPrefix is the prefix for SHA-256 derived principal IDs.
	PrincipalIDPrefix = "sha256:"
	// DefaultCAValidity is the default lifetime for an offline-generated client CA.
	DefaultCAValidity = 10 * 365 * 24 * time.Hour
	// MaxCSRPEMBytes caps incoming CSR PEM payloads.
	MaxCSRPEMBytes = 16 << 10

	principalIDDomain = "gw-principal-v1"
)

var (
	oidCommonName                = asn1.ObjectIdentifier{2, 5, 4, 3}
	oidExtensionSubjectAltName   = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidExtensionBasicConstraints = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidExtensionNameConstraints  = asn1.ObjectIdentifier{2, 5, 29, 30}
)

// IdentityClaims holds the durable enrollment metadata stored in namestore
// keyed by certificate CN and bound to the leaf's SPKI and issuer SPKI.
type IdentityClaims struct {
	// PrincipalID is pinned by the store at the first key rotation.
	PrincipalID        string
	PendingSPKI        string
	Name               string
	Client             string
	EnrolledAtUnixNano int64
	Nonce              [16]byte
	LeafSPKIDigest     string
	IssuerSPKIDigest   string
}

// BranchPrefix is a separately typed Git branch prefix ("agent/<name>/")
// attached to a SealedPrincipal so callers never recover it by parsing another
// field.
type BranchPrefix struct {
	value string
}

// String returns the canonical "agent/<name>/" prefix.
func (p BranchPrefix) String() string {
	return p.value
}

// IsZero reports whether the branch prefix is unset.
func (p BranchPrefix) IsZero() bool {
	return p.value == ""
}

// RefsPrefix returns the canonical "refs/heads/agent/<name>/" ref prefix, or ""
// if the branch prefix is unset.
func (p BranchPrefix) RefsPrefix() string {
	if p.value == "" {
		return ""
	}
	return "refs/heads/" + p.value
}

// TrimBranch strips the prefix from branch and returns the nonempty suffix
// when branch is strictly inside this identity's branch namespace.
func (p BranchPrefix) TrimBranch(branch string) (string, bool) {
	if p.value == "" {
		return "", false
	}
	suffix, ok := strings.CutPrefix(branch, p.value)
	if !ok || suffix == "" {
		return "", false
	}
	return suffix, true
}

// OwnsBranch reports whether branch is strictly inside this identity's
// "agent/<name>/" branch namespace with a nonempty suffix.
func (p BranchPrefix) OwnsBranch(branch string) bool {
	_, ok := p.TrimBranch(branch)
	return ok
}

// IsAgentBranch reports whether branch falls inside the reserved "agent/"
// branch namespace ("agent" or "agent/...").
func IsAgentBranch(branch string) bool {
	return branch == "agent" || strings.HasPrefix(branch, "agent/")
}

// IsForeignAgentBranch reports whether branch falls inside the reserved
// "agent/" branch namespace without being owned by this prefix.
func (p BranchPrefix) IsForeignAgentBranch(branch string) bool {
	return IsAgentBranch(branch) && !p.OwnsBranch(branch)
}

// SealedPrincipal is the immutable authenticated identity derived strictly from
// a verified client certificate chain and matching durable enrollment record.
// Its fields are unexported so authority cannot be forged from headers, IDs, or
// request bodies.
type SealedPrincipal struct {
	id                 string
	client             string
	name               string
	branchPrefix       BranchPrefix
	enrolledAtUnixNano int64
	nonce              [16]byte
	leafSPKIDigest     string
	issuerSPKIDigest   string
	keyType            string
	notBefore          time.Time
	notAfter           time.Time
	leafDER            []byte
}

func (p SealedPrincipal) ID() string                 { return p.id }
func (p SealedPrincipal) Client() string             { return p.client }
func (p SealedPrincipal) Name() string               { return p.name }
func (p SealedPrincipal) BranchPrefix() BranchPrefix { return p.branchPrefix }
func (p SealedPrincipal) EnrolledAtUnixNano() int64  { return p.enrolledAtUnixNano }
func (p SealedPrincipal) EnrolledAt() time.Time      { return time.Unix(0, p.enrolledAtUnixNano).UTC() }
func (p SealedPrincipal) Nonce() [16]byte            { return p.nonce }
func (p SealedPrincipal) LeafSPKIDigest() string     { return p.leafSPKIDigest }
func (p SealedPrincipal) IssuerSPKIDigest() string   { return p.issuerSPKIDigest }
func (p SealedPrincipal) KeyType() string            { return p.keyType }
func (p SealedPrincipal) NotBefore() time.Time       { return p.notBefore }
func (p SealedPrincipal) NotAfter() time.Time        { return p.notAfter }

// LeafDER returns a copy of the verified leaf certificate DER bytes.
func (p SealedPrincipal) LeafDER() []byte {
	return bytes.Clone(p.leafDER)
}

// CA holds a validated ML-DSA-65 client CA certificate and matching private key.
type CA struct {
	Cert       *x509.Certificate
	Key        *mldsa.PrivateKey
	CertPEM    []byte // canonically encoded from Cert.Raw
	KeyPEM     []byte // canonically encoded PKCS#8 private key PEM
	SPKIDigest string
	spkiSHA256 [32]byte
}

// CertPool returns a fresh non-nil *x509.CertPool containing solely this CA.
func (ca *CA) CertPool() *x509.CertPool {
	pool := x509.NewCertPool()
	if ca != nil && ca.Cert != nil {
		pool.AddCert(ca.Cert)
	}
	return pool
}

// SPKISHA256 returns the raw SHA-256 digest of DER SubjectPublicKeyInfo.
func SPKISHA256(rawSPKI []byte) [32]byte {
	return sha256.Sum256(rawSPKI)
}

// SPKIDigest formats a DER SubjectPublicKeyInfo SHA-256 digest as
// "sha256:<64 lowercase hex>".
func SPKIDigest(rawSPKI []byte) string {
	sum := sha256.Sum256(rawSPKI)
	return SPKIDigestPrefix + hex.EncodeToString(sum[:])
}

// ValidateSPKIDigest parses a "sha256:<64 lowercase hex>" SPKI digest.
func ValidateSPKIDigest(raw string) ([32]byte, error) {
	var zero [32]byte
	if !strings.HasPrefix(raw, SPKIDigestPrefix) {
		return zero, fmt.Errorf("agentpki: SPKI digest must start with %q", SPKIDigestPrefix)
	}
	hexPart := strings.TrimPrefix(raw, SPKIDigestPrefix)
	if len(hexPart) != 64 {
		return zero, fmt.Errorf("agentpki: SPKI digest must be 64 lowercase hex characters (got %d)", len(hexPart))
	}
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return zero, errors.New("agentpki: SPKI digest must contain only lowercase hex")
		}
	}
	decoded, err := hex.DecodeString(hexPart)
	if err != nil || len(decoded) != 32 {
		return zero, errors.New("agentpki: malformed SPKI digest")
	}
	var out [32]byte
	copy(out[:], decoded)
	return out, nil
}

// EqualSPKIDigest compares two canonical SPKI digests in constant time.
func EqualSPKIDigest(a, b string) bool {
	da, errA := ValidateSPKIDigest(a)
	db, errB := ValidateSPKIDigest(b)
	if errA != nil || errB != nil {
		return false
	}
	return subtle.ConstantTimeCompare(da[:], db[:]) == 1
}

// ComputePrincipalID computes the deterministic principal ID: SHA-256 over a
// versioned, length-framed encoding of the nonce, CA SPKI digest, leaf SPKI,
// name, client, and enrollment time (signed Unix nanoseconds).
func ComputePrincipalID(nonce [16]byte, caSPKISHA256 [32]byte, leafRawSPKI []byte, name, client string, enrolledAtUnixNano int64) string {
	h := sha256.New()
	writeFramed := func(b []byte) {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(b)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write(b)
	}
	writeFramed([]byte(principalIDDomain))
	writeFramed(nonce[:])
	writeFramed(caSPKISHA256[:])
	writeFramed(leafRawSPKI)
	writeFramed([]byte(name))
	writeFramed([]byte(client))
	var tsBuf [8]byte
	binary.BigEndian.PutUint64(tsBuf[:], uint64(enrolledAtUnixNano))
	_, _ = h.Write(tsBuf[:])
	return PrincipalIDPrefix + hex.EncodeToString(h.Sum(nil))
}

// RandomSerial128 generates a positive X.509 serial number in 128 signed bits.
func RandomSerial128() (*big.Int, error) {
	var b [16]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return nil, fmt.Errorf("agentpki: generate serial: %w", err)
		}
		b[0] &= 0x7f
		n := new(big.Int).SetBytes(b[:])
		if n.Sign() > 0 {
			return n, nil
		}
	}
}

// RandomNonce generates a cryptographically random 128-bit enrollment nonce.
func RandomNonce() ([16]byte, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nonce, fmt.Errorf("agentpki: generate enrollment nonce: %w", err)
	}
	return nonce, nil
}

// ParseNonceHex parses a 32-character lowercase hex 128-bit nonce.
func ParseNonceHex(raw string) ([16]byte, error) {
	var zero [16]byte
	if len(raw) != 32 {
		return zero, errors.New("agentpki: nonce must be 32 lowercase hex characters")
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return zero, errors.New("agentpki: nonce must contain lowercase hex only")
		}
	}
	b, err := hex.DecodeString(raw)
	if err != nil || len(b) != 16 {
		return zero, errors.New("agentpki: malformed nonce hex")
	}
	var out [16]byte
	copy(out[:], b)
	return out, nil
}

// FloorWholeSecond rounds t down to whole UTC seconds for X.509 validity.
func FloorWholeSecond(t time.Time) time.Time {
	return time.Unix(t.Unix(), 0).UTC()
}

// ValidClientName reports whether name is a valid configured client identifier:
// non-empty valid UTF-8 containing no Unicode whitespace or control characters.
func ValidClientName(name string) bool {
	if name == "" || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

// DecodeStrictPEMBlocks parses 1..maxBlocks strict PEM blocks of expectedType
// with no leading/interleaved/trailing non-whitespace text, no PEM headers,
// and no skipped malformed blocks, returning each block's raw DER bytes.
func DecodeStrictPEMBlocks(raw []byte, expectedType string, maxBlocks int) ([][]byte, error) {
	blocks, err := decodeStrictPEMBlocks(raw, expectedType, maxBlocks)
	if err != nil {
		return nil, err
	}
	out := make([][]byte, len(blocks))
	for i, b := range blocks {
		out[i] = b.Bytes
	}
	return out, nil
}

// decodeStrictSinglePEM parses exactly one PEM block of expectedType with no
// leading/trailing non-whitespace text, no PEM headers, and no skipped
// malformed blocks.
func decodeStrictSinglePEM(raw []byte, expectedType string) (*pem.Block, error) {
	blocks, err := decodeStrictPEMBlocks(raw, expectedType, 1)
	if err != nil {
		return nil, err
	}
	if len(blocks) != 1 {
		return nil, fmt.Errorf("agentpki: expected exactly 1 %s PEM block", expectedType)
	}
	return blocks[0], nil
}

func decodeStrictPEMBlocks(raw []byte, expectedType string, maxBlocks int) ([]*pem.Block, error) {
	rest := bytes.TrimLeft(raw, " \t\r\n")
	if len(rest) == 0 {
		return nil, fmt.Errorf("agentpki: empty %s PEM", expectedType)
	}
	beginLine := []byte("-----BEGIN " + expectedType + "-----")
	endLine := []byte("-----END " + expectedType + "-----")

	var blocks []*pem.Block
	for len(rest) > 0 {
		if len(blocks) >= maxBlocks {
			return nil, fmt.Errorf("agentpki: unexpected extra PEM data after %d %s block(s)", maxBlocks, expectedType)
		}
		if !bytes.HasPrefix(rest, beginLine) {
			return nil, fmt.Errorf("agentpki: unexpected text or block type before %s PEM", expectedType)
		}
		nl := bytes.IndexByte(rest, '\n')
		if nl < 0 {
			return nil, fmt.Errorf("agentpki: truncated %s PEM header", expectedType)
		}
		firstLine := bytes.TrimRight(rest[:nl], "\r")
		if !bytes.Equal(firstLine, beginLine) {
			return nil, fmt.Errorf("agentpki: malformed %s PEM begin line", expectedType)
		}

		// Locate the matching END line for THIS block so pem.Decode cannot skip
		// ahead over a malformed block to a later valid block.
		afterBegin := rest[nl+1:]
		endOffset := -1
		pos := 0
		for pos < len(afterBegin) {
			lineEnd := bytes.IndexByte(afterBegin[pos:], '\n')
			var line []byte
			nextPos := len(afterBegin)
			if lineEnd >= 0 {
				line = afterBegin[pos : pos+lineEnd]
				nextPos = pos + lineEnd + 1
			} else {
				line = afterBegin[pos:]
			}
			if bytes.Equal(bytes.TrimRight(line, "\r"), endLine) {
				endOffset = nextPos
				break
			}
			if bytes.HasPrefix(line, []byte("-----BEGIN ")) {
				return nil, fmt.Errorf("agentpki: malformed %s PEM block before next BEGIN", expectedType)
			}
			pos = nextPos
		}
		if endOffset < 0 {
			return nil, fmt.Errorf("agentpki: missing %s PEM END line", expectedType)
		}

		chunk := rest[:nl+1+endOffset]
		block, trailing := pem.Decode(chunk)
		if block == nil || len(bytes.TrimSpace(trailing)) != 0 {
			return nil, fmt.Errorf("agentpki: malformed %s PEM block", expectedType)
		}
		if block.Type != expectedType {
			return nil, fmt.Errorf("agentpki: unexpected PEM block type %q (want %q)", block.Type, expectedType)
		}
		if len(block.Headers) != 0 {
			return nil, fmt.Errorf("agentpki: %s PEM headers are not allowed", expectedType)
		}
		blocks = append(blocks, block)
		rest = bytes.TrimLeft(rest[nl+1+endOffset:], " \t\r\n")
	}
	return blocks, nil
}

func defaultExcludedIPRanges() []*net.IPNet {
	return []*net.IPNet{
		{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
		{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
	}
}

func buildCATemplate(cn string, serial *big.Int, ski []byte, now time.Time, validity time.Duration) *x509.Certificate {
	notBefore := FloorWholeSecond(now.Add(-time.Minute))
	notAfter := FloorWholeSecond(now.Add(validity))
	return &x509.Certificate{
		SerialNumber:                serial,
		Subject:                     pkix.Name{CommonName: cn},
		NotBefore:                   notBefore,
		NotAfter:                    notAfter,
		KeyUsage:                    x509.KeyUsageCertSign,
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  0,
		MaxPathLenZero:              true,
		SubjectKeyId:                ski,
		AuthorityKeyId:              ski,
		SignatureAlgorithm:          x509.MLDSA65,
		PermittedDNSDomainsCritical: true,
		ExcludedDNSDomains:          []string{""},
		ExcludedEmailAddresses:      []string{""},
		ExcludedIPRanges:            defaultExcludedIPRanges(),
	}
}

// GenerateCA creates a fresh offline ML-DSA-65 client CA certificate and
// PKCS#8 private key adhering to the constrained client-CA profile.
func GenerateCA(cn string, now time.Time, validity time.Duration) (*CA, error) {
	cn = strings.TrimSpace(cn)
	if cn == "" {
		cn = "Baxter client CA"
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if validity <= 0 {
		validity = DefaultCAValidity
	}
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, fmt.Errorf("agentpki: generate ML-DSA-65 CA key: %w", err)
	}
	spki, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
	if err != nil {
		return nil, fmt.Errorf("agentpki: marshal CA SPKI: %w", err)
	}
	spkiSum := sha256.Sum256(spki)
	ski := append([]byte(nil), spkiSum[:20]...)

	serial, err := RandomSerial128()
	if err != nil {
		return nil, err
	}
	tmpl := buildCATemplate(cn, serial, ski, now, validity)
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.PublicKey(), priv)
	if err != nil {
		return nil, fmt.Errorf("agentpki: create CA certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("agentpki: marshal CA PKCS#8 key: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return ParseAndValidateCA(certPEM, keyPEM)
}

// RenewCACertSameKey issues a renewed CA certificate for the same ML-DSA-65 key,
// preserving subject, key identifiers, and profile so valid leaves and
// principal IDs remain valid.
func RenewCACertSameKey(existing *CA, now time.Time, validity time.Duration) (*CA, error) {
	if existing == nil || existing.Cert == nil || existing.Key == nil {
		return nil, errors.New("agentpki: existing CA is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if validity <= 0 {
		validity = DefaultCAValidity
	}
	serial, err := RandomSerial128()
	if err != nil {
		return nil, err
	}
	tmpl := buildCATemplate(existing.Cert.Subject.CommonName, serial, bytes.Clone(existing.Cert.SubjectKeyId), now, validity)
	tmpl.Subject = existing.Cert.Subject
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, existing.Key.PublicKey(), existing.Key)
	if err != nil {
		return nil, fmt.Errorf("agentpki: renew CA certificate: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	return ParseAndValidateCA(certPEM, existing.KeyPEM)
}

// ParseAndValidateCACert parses a single strict PEM certificate and verifies
// that it strictly satisfies the ML-DSA-65 constrained client-CA profile.
func ParseAndValidateCACert(certPEM []byte) (*x509.Certificate, error) {
	block, err := decodeStrictSinglePEM(certPEM, "CERTIFICATE")
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("agentpki: parse CA certificate: %w", err)
	}
	if err := ValidateCACert(cert); err != nil {
		return nil, err
	}
	return cert, nil
}

// ParseAndValidateCA parses and validates a client CA certificate PEM and
// matching ML-DSA-65 PKCS#8 private key PEM, canonically re-encoding the public
// certificate PEM from cert.Raw so surrounding comments or text are never
// propagated.
func ParseAndValidateCA(certPEM, keyPEM []byte) (*CA, error) {
	cert, err := ParseAndValidateCACert(certPEM)
	if err != nil {
		return nil, err
	}
	keyBlock, err := decodeStrictSinglePEM(keyPEM, "PRIVATE KEY")
	if err != nil {
		return nil, errors.New("agentpki: invalid client CA private key PEM")
	}
	parsedKey, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, errors.New("agentpki: parse client CA PKCS#8 private key failed")
	}
	priv, ok := parsedKey.(*mldsa.PrivateKey)
	if !ok || priv.PublicKey().Parameters() != mldsa.MLDSA65() {
		return nil, errors.New("agentpki: client CA private key must be ML-DSA-65")
	}
	if !priv.PublicKey().Equal(cert.PublicKey) {
		return nil, errors.New("agentpki: client CA private key does not match certificate public key")
	}
	sum := SPKISHA256(cert.RawSubjectPublicKeyInfo)
	canonCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	canonKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyBlock.Bytes})
	return &CA{
		Cert:       cert,
		Key:        priv,
		CertPEM:    canonCertPEM,
		KeyPEM:     canonKeyPEM,
		SPKIDigest: SPKIDigestPrefix + hex.EncodeToString(sum[:]),
		spkiSHA256: sum,
	}, nil
}

// ValidateCACert enforces the full client CA profile:
// ML-DSA-65 self-issued/self-signed key, matching SKI/AKI, no unhandled
// critical extensions, critical CA:true with pathLen:0, keyCertSign only,
// clientAuth EKU only, and critical name constraints excluding empty dNSName,
// empty rfc822Name, 0.0.0.0/0, and ::/0.
func ValidateCACert(cert *x509.Certificate) error {
	if cert == nil {
		return errors.New("agentpki: CA certificate is nil")
	}
	if cert.SerialNumber == nil || cert.SerialNumber.Sign() <= 0 {
		return errors.New("agentpki: CA certificate serial must be positive")
	}
	if !cert.NotAfter.After(cert.NotBefore) {
		return errors.New("agentpki: CA certificate validity window is empty")
	}
	if len(cert.UnhandledCriticalExtensions) != 0 {
		return errors.New("agentpki: CA certificate contains unhandled critical extensions")
	}
	if !bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		return errors.New("agentpki: CA certificate must be self-issued (issuer must equal subject)")
	}
	if len(cert.SubjectKeyId) == 0 || !bytes.Equal(cert.AuthorityKeyId, cert.SubjectKeyId) {
		return errors.New("agentpki: CA certificate must have matching non-empty SKI and AKI")
	}
	pub, ok := cert.PublicKey.(*mldsa.PublicKey)
	if !ok || pub.Parameters() != mldsa.MLDSA65() {
		return errors.New("agentpki: CA public key must be ML-DSA-65")
	}
	if cert.SignatureAlgorithm != x509.MLDSA65 {
		return fmt.Errorf("agentpki: CA signature algorithm must be ML-DSA-65 (got %s)", cert.SignatureAlgorithm)
	}
	if !cert.BasicConstraintsValid || !cert.IsCA || cert.MaxPathLen != 0 || !cert.MaxPathLenZero {
		return errors.New("agentpki: CA must have BasicConstraints CA:true and pathLen:0")
	}
	bcExt, bcFound := findExtension(cert.Extensions, oidExtensionBasicConstraints)
	if !bcFound || !bcExt.Critical {
		return errors.New("agentpki: CA BasicConstraints extension must be present and critical")
	}
	if cert.KeyUsage != x509.KeyUsageCertSign {
		return errors.New("agentpki: CA KeyUsage must be keyCertSign only")
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(cert.UnknownExtKeyUsage) != 0 {
		return errors.New("agentpki: CA ExtKeyUsage must be clientAuth only")
	}
	ncExt, ncFound := findExtension(cert.Extensions, oidExtensionNameConstraints)
	if !ncFound || !ncExt.Critical {
		return errors.New("agentpki: CA NameConstraints extension must be present and critical")
	}
	if !slices.Contains(cert.ExcludedDNSDomains, "") {
		return errors.New("agentpki: CA NameConstraints must exclude empty dNSName")
	}
	if !slices.Contains(cert.ExcludedEmailAddresses, "") {
		return errors.New("agentpki: CA NameConstraints must exclude empty rfc822Name")
	}
	if !hasExcludedIPAll(cert.ExcludedIPRanges, false) {
		return errors.New("agentpki: CA NameConstraints must exclude 0.0.0.0/0")
	}
	if !hasExcludedIPAll(cert.ExcludedIPRanges, true) {
		return errors.New("agentpki: CA NameConstraints must exclude ::/0")
	}
	if err := cert.CheckSignatureFrom(cert); err != nil {
		return fmt.Errorf("agentpki: CA self-signature verification failed: %w", err)
	}
	return nil
}

// ValidateSameKeyCARenewal rejects replacing a client CA certificate with the
// same SPKI when its raw subject or key identifiers changed, which would strand
// existing leaves while keeping the same issuer SPKI digest.
func ValidateSameKeyCARenewal(prev, next *CA) error {
	if prev == nil || next == nil {
		return nil
	}
	return ValidateSameKeyCARenewalCert(prev.Cert, next.Cert)
}

// ValidateSameKeyCARenewalCert compares two public client CA certificates (so
// callers need not retain a previous private signing key) and rejects same-SPKI
// replacements that alter raw subject or key identifiers.
func ValidateSameKeyCARenewalCert(prevCert, nextCert *x509.Certificate) error {
	if prevCert == nil || nextCert == nil {
		return nil
	}
	if !bytes.Equal(prevCert.RawSubjectPublicKeyInfo, nextCert.RawSubjectPublicKeyInfo) {
		return nil // fresh-key rotation
	}
	if !bytes.Equal(prevCert.RawSubject, nextCert.RawSubject) {
		return errors.New("agentpki: same-key CA renewal must preserve raw subject")
	}
	if !bytes.Equal(prevCert.SubjectKeyId, nextCert.SubjectKeyId) {
		return errors.New("agentpki: same-key CA renewal must preserve SubjectKeyId")
	}
	if !bytes.Equal(prevCert.AuthorityKeyId, nextCert.AuthorityKeyId) {
		return errors.New("agentpki: same-key CA renewal must preserve AuthorityKeyId")
	}
	return nil
}

// ValidateCAForIssuance verifies that ca is currently time-valid at now.
func ValidateCAForIssuance(ca *CA, now time.Time) error {
	if ca == nil || ca.Cert == nil || ca.Key == nil {
		return errors.New("agentpki: client CA is not configured")
	}
	if now.Before(ca.Cert.NotBefore) {
		return errors.New("agentpki: client CA is not yet valid")
	}
	if !now.Before(ca.Cert.NotAfter) {
		return errors.New("agentpki: client CA has expired")
	}
	return nil
}

func hasExcludedIPAll(ranges []*net.IPNet, ipv6 bool) bool {
	for _, r := range ranges {
		if r == nil {
			continue
		}
		ones, bits := r.Mask.Size()
		if ones != 0 {
			continue
		}
		if !ipv6 && bits == 32 && r.IP.To4() != nil && r.IP.To4().Equal(net.IPv4zero) {
			return true
		}
		if ipv6 && bits == 128 && len(r.IP) == net.IPv6len && r.IP.Equal(net.IPv6zero) {
			return true
		}
	}
	return false
}

func findExtension(exts []pkix.Extension, oid asn1.ObjectIdentifier) (pkix.Extension, bool) {
	for _, ext := range exts {
		if ext.Id.Equal(oid) {
			return ext, true
		}
	}
	return pkix.Extension{}, false
}

// CreateCSR generates a PEM-encoded ML-DSA-65 PKCS#10 certificate signing
// request for proof of possession during enrollment.
func CreateCSR(priv *mldsa.PrivateKey) ([]byte, error) {
	if priv == nil || priv.PublicKey().Parameters() != mldsa.MLDSA65() {
		return nil, errors.New("agentpki: ML-DSA-65 private key is required")
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		SignatureAlgorithm: x509.MLDSA65,
	}, priv)
	if err != nil {
		return nil, fmt.Errorf("agentpki: create CSR: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// ParseAndVerifyCSR parses a strict single-block PEM PKCS#10 CSR, verifies its
// signature, and returns the verified ML-DSA-65 public key. All other CSR
// fields are ignored.
func ParseAndVerifyCSR(csrPEM []byte) (*mldsa.PublicKey, error) {
	if len(csrPEM) > MaxCSRPEMBytes {
		return nil, errors.New("agentpki: CSR exceeds maximum size")
	}
	block, err := decodeStrictSinglePEM(csrPEM, "CERTIFICATE REQUEST")
	if err != nil {
		return nil, err
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("agentpki: parse CSR: %w", err)
	}
	if csr.SignatureAlgorithm != x509.MLDSA65 {
		return nil, fmt.Errorf("agentpki: CSR signature algorithm must be ML-DSA-65 (got %s)", csr.SignatureAlgorithm)
	}
	pub, ok := csr.PublicKey.(*mldsa.PublicKey)
	if !ok || pub.Parameters() != mldsa.MLDSA65() {
		return nil, errors.New("agentpki: CSR public key must be ML-DSA-65")
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("agentpki: CSR signature verification failed: %w", err)
	}
	return pub, nil
}

// ComputeLeafValidity calculates leaf X.509 NotBefore/NotAfter (rounded down to
// whole seconds) and the enrollment_expires_at ceiling.
func ComputeLeafValidity(now time.Time, enrolledAtUnixNano int64, certLifetime, maxIdentityAge time.Duration, issuerNotAfter time.Time) (notBefore, notAfter, enrollmentExpiresAt time.Time, err error) {
	if certLifetime <= 0 || maxIdentityAge <= 0 {
		return time.Time{}, time.Time{}, time.Time{}, errors.New("agentpki: lifetimes must be positive")
	}
	now = now.UTC()
	enrolledAt := time.Unix(0, enrolledAtUnixNano).UTC()
	enrollmentExpiresAt = enrolledAt.Add(maxIdentityAge)
	if issuerNotAfter.UTC().Before(enrollmentExpiresAt) {
		enrollmentExpiresAt = issuerNotAfter.UTC()
	}
	if !now.Before(enrollmentExpiresAt) {
		return time.Time{}, time.Time{}, enrollmentExpiresAt, errors.New("agentpki: enrollment has expired")
	}
	notBefore = FloorWholeSecond(now.Add(-time.Minute))
	candidateNotAfter := now.Add(certLifetime)
	if enrollmentExpiresAt.Before(candidateNotAfter) {
		candidateNotAfter = enrollmentExpiresAt
	}
	notAfter = FloorWholeSecond(candidateNotAfter)
	if !notAfter.After(now) || !notAfter.After(notBefore) {
		return time.Time{}, time.Time{}, enrollmentExpiresAt, errors.New("agentpki: leaf validity window is too short")
	}
	return notBefore, notAfter, enrollmentExpiresAt, nil
}

// LeafParams specifies Baxter-constructed fields for issuing or renewing
// a client leaf certificate.
type LeafParams struct {
	Name      string
	PublicKey *mldsa.PublicKey
	Serial    *big.Int // optional; generated randomly if nil
	NotBefore time.Time
	NotAfter  time.Time
}

// IssueLeaf signs a CN-only, SAN-less ML-DSA-65 leaf certificate with no custom
// extensions and returns its canonical PEM and parsed certificate.
func IssueLeaf(ca *CA, params LeafParams) ([]byte, *x509.Certificate, error) {
	if ca == nil || ca.Cert == nil || ca.Key == nil {
		return nil, nil, errors.New("agentpki: CA is required")
	}
	if _, _, err := ValidateName(params.Name); err != nil {
		return nil, nil, err
	}
	if params.PublicKey == nil || params.PublicKey.Parameters() != mldsa.MLDSA65() {
		return nil, nil, errors.New("agentpki: leaf public key must be ML-DSA-65")
	}
	notBefore := FloorWholeSecond(params.NotBefore)
	notAfter := FloorWholeSecond(params.NotAfter)
	if !notAfter.After(notBefore) {
		return nil, nil, errors.New("agentpki: leaf NotAfter must be after NotBefore")
	}
	serial := params.Serial
	var err error
	if serial == nil {
		serial, err = RandomSerial128()
		if err != nil {
			return nil, nil, err
		}
	}
	if serial.Sign() <= 0 || serial.BitLen() > 127 {
		return nil, nil, errors.New("agentpki: serial must be positive and fit in 128 signed bits")
	}
	spki, err := x509.MarshalPKIXPublicKey(params.PublicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("agentpki: marshal leaf SPKI: %w", err)
	}
	spkiSum := sha256.Sum256(spki)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: params.Name},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          append([]byte(nil), spkiSum[:20]...),
		SignatureAlgorithm:    x509.MLDSA65,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, params.PublicKey, ca.Key)
	if err != nil {
		return nil, nil, fmt.Errorf("agentpki: create leaf certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("agentpki: parse issued leaf: %w", err)
	}
	if err := ValidateLeafProfile(cert); err != nil {
		return nil, nil, fmt.Errorf("agentpki: issued leaf failed self-check: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return certPEM, cert, nil
}

// ValidateLeafProfile enforces the strict leaf certificate profile:
// single-attribute CN matching canonical name grammar, NO SAN extension (even
// empty or arbitrary types), CA:false, digitalSignature only, clientAuth only,
// no unhandled critical extensions, and ML-DSA-65 key and issuer signature.
func ValidateLeafProfile(cert *x509.Certificate) error {
	if cert == nil {
		return errors.New("agentpki: leaf certificate is nil")
	}
	if len(cert.UnhandledCriticalExtensions) != 0 {
		return errors.New("agentpki: leaf contains unhandled critical extensions")
	}
	if !cert.BasicConstraintsValid || cert.IsCA {
		return errors.New("agentpki: leaf must have BasicConstraints CA:false")
	}
	if _, found := findExtension(cert.Extensions, oidExtensionBasicConstraints); !found {
		return errors.New("agentpki: leaf missing BasicConstraints extension")
	}
	if cert.KeyUsage != x509.KeyUsageDigitalSignature {
		return errors.New("agentpki: leaf KeyUsage must be digitalSignature only")
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(cert.UnknownExtKeyUsage) != 0 {
		return errors.New("agentpki: leaf ExtKeyUsage must be clientAuth only")
	}
	// Reject ANY SAN extension, including an empty SAN or non-DNS/hostless SAN.
	if _, hasSAN := findExtension(cert.Extensions, oidExtensionSubjectAltName); hasSAN {
		return errors.New("agentpki: leaf must not contain a SAN extension")
	}
	if len(cert.DNSNames) != 0 || len(cert.EmailAddresses) != 0 || len(cert.IPAddresses) != 0 || len(cert.URIs) != 0 {
		return errors.New("agentpki: leaf must not contain SAN values")
	}
	// Require strictly one subject RDN with one attribute: CN = valid canonical name.
	var rdns pkix.RDNSequence
	rest, err := asn1.Unmarshal(cert.RawSubject, &rdns)
	if err != nil || len(rest) != 0 {
		return errors.New("agentpki: malformed leaf subject")
	}
	if len(rdns) != 1 || len(rdns[0]) != 1 {
		return errors.New("agentpki: leaf subject must contain exactly one attribute (CN)")
	}
	atv := rdns[0][0]
	if !atv.Type.Equal(oidCommonName) {
		return errors.New("agentpki: leaf subject sole attribute must be CN")
	}
	cn, ok := atv.Value.(string)
	if !ok || cn != cert.Subject.CommonName {
		return errors.New("agentpki: leaf CN must be a string matching subject CommonName")
	}
	if _, _, err := ValidateName(cn); err != nil {
		return fmt.Errorf("agentpki: leaf CN invalid: %w", err)
	}
	pub, ok := cert.PublicKey.(*mldsa.PublicKey)
	if !ok || pub.Parameters() != mldsa.MLDSA65() {
		return errors.New("agentpki: leaf public key must be ML-DSA-65")
	}
	if cert.SignatureAlgorithm != x509.MLDSA65 {
		return fmt.Errorf("agentpki: leaf signature algorithm must be ML-DSA-65 (got %s)", cert.SignatureAlgorithm)
	}
	return nil
}

// VerifyLeafChain validates issuer and leaf profiles and verifies the X.509
// chain for ExtKeyUsageClientAuth at now directly against issuer (no
// intermediates).
func VerifyLeafChain(leaf, issuer *x509.Certificate, now time.Time) error {
	if err := ValidateCACert(issuer); err != nil {
		return fmt.Errorf("agentpki: invalid issuer: %w", err)
	}
	if err := ValidateLeafProfile(leaf); err != nil {
		return err
	}
	roots := x509.NewCertPool()
	roots.AddCert(issuer)
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		return fmt.Errorf("agentpki: leaf chain verification failed: %w", err)
	}
	for _, chain := range chains {
		if len(chain) == 2 && bytes.Equal(chain[1].Raw, issuer.Raw) {
			return nil
		}
	}
	return errors.New("agentpki: leaf did not chain directly to client CA")
}

// VerifyLeafIdentity verifies the leaf certificate chain once and binds it
// strictly to the durable IdentityClaims (CN, leaf SPKI, and issuer SPKI) to
// produce a SealedPrincipal. Certificate serials are not tracked: identity is
// bound to the leaf public key and CN, so any unexpired certificate issued by
// the active CA for that key and name is accepted.
func VerifyLeafIdentity(leaf, issuer *x509.Certificate, claims IdentityClaims, now time.Time) (SealedPrincipal, error) {
	if err := VerifyLeafChain(leaf, issuer, now); err != nil {
		return SealedPrincipal{}, err
	}
	if !ValidClientName(claims.Client) {
		return SealedPrincipal{}, fmt.Errorf("agentpki: invalid client name %q", claims.Client)
	}
	if leaf.Subject.CommonName != claims.Name {
		return SealedPrincipal{}, errors.New("agentpki: leaf CN does not match stored identity")
	}
	leafSPKI := SPKIDigest(leaf.RawSubjectPublicKeyInfo)
	if !EqualSPKIDigest(leafSPKI, claims.LeafSPKIDigest) {
		return SealedPrincipal{}, errors.New("agentpki: leaf SPKI does not match stored identity")
	}
	caSum := SPKISHA256(issuer.RawSubjectPublicKeyInfo)
	caDigest := SPKIDigestPrefix + hex.EncodeToString(caSum[:])
	if !EqualSPKIDigest(caDigest, claims.IssuerSPKIDigest) {
		return SealedPrincipal{}, errors.New("agentpki: issuer SPKI does not match stored identity")
	}
	id := claims.PrincipalID
	if id == "" {
		id = ComputePrincipalID(claims.Nonce, caSum, leaf.RawSubjectPublicKeyInfo, claims.Name, claims.Client, claims.EnrolledAtUnixNano)
	} else if _, err := ValidateSPKIDigest(id); err != nil {
		return SealedPrincipal{}, errors.New("invalid enrolled principal ID")
	}
	return SealedPrincipal{
		id:                 id,
		client:             claims.Client,
		name:               claims.Name,
		branchPrefix:       BranchPrefix{value: "agent/" + claims.Name + "/"},
		enrolledAtUnixNano: claims.EnrolledAtUnixNano,
		nonce:              claims.Nonce,
		leafSPKIDigest:     leafSPKI,
		issuerSPKIDigest:   caDigest,
		keyType:            KeyTypeMLDSA65,
		notBefore:          leaf.NotBefore.UTC(),
		notAfter:           leaf.NotAfter.UTC(),
		leafDER:            bytes.Clone(leaf.Raw),
	}, nil
}

// VerifyEnrolledLeaf performs full client-side verification of an enrolled or
// renewed leaf and client CA returned by Baxter over pinned TLS before
// publishing local state.
func VerifyEnrolledLeaf(
	leafPEM, issuerPEM []byte,
	expectedPub *mldsa.PublicKey,
	claims IdentityClaims,
	expectedPrincipalID string,
	now time.Time,
) (SealedPrincipal, error) {
	if expectedPub == nil || expectedPub.Parameters() != mldsa.MLDSA65() {
		return SealedPrincipal{}, errors.New("agentpki: expected ML-DSA-65 public key is required")
	}
	issuer, err := ParseAndValidateCACert(issuerPEM)
	if err != nil {
		return SealedPrincipal{}, fmt.Errorf("agentpki: returned issuer invalid: %w", err)
	}
	leafBlock, err := decodeStrictSinglePEM(leafPEM, "CERTIFICATE")
	if err != nil {
		return SealedPrincipal{}, fmt.Errorf("agentpki: returned leaf invalid: %w", err)
	}
	leaf, err := x509.ParseCertificate(leafBlock.Bytes)
	if err != nil {
		return SealedPrincipal{}, fmt.Errorf("agentpki: parse returned leaf: %w", err)
	}
	if !expectedPub.Equal(leaf.PublicKey) {
		return SealedPrincipal{}, errors.New("agentpki: returned leaf public key does not match local key")
	}
	if claims.LeafSPKIDigest == "" {
		claims.LeafSPKIDigest = SPKIDigest(leaf.RawSubjectPublicKeyInfo)
	}
	if claims.IssuerSPKIDigest == "" {
		claims.IssuerSPKIDigest = SPKIDigest(issuer.RawSubjectPublicKeyInfo)
	}
	principal, err := VerifyLeafIdentity(leaf, issuer, claims, now)
	if err != nil {
		return SealedPrincipal{}, err
	}
	if _, _, err := ValidateName(principal.Name()); err != nil {
		return SealedPrincipal{}, err
	}
	if expectedPrincipalID != "" && principal.ID() != expectedPrincipalID {
		return SealedPrincipal{}, errors.New("agentpki: returned principal ID does not match derived value")
	}
	return principal, nil
}
