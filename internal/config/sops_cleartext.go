package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

var (
	// ErrCleartextValue is returned when a SOPS-encrypted config contains a
	// cleartext scalar value at a path outside the bootstrap allowlist.
	ErrCleartextValue = errors.New("sops config: value must be SOPS-encrypted")

	// ErrBootstrapCAKeyCleartext is an alias for ErrCleartextValue kept for
	// errors.Is compatibility with callers checking the narrower error.
	ErrBootstrapCAKeyCleartext = ErrCleartextValue

	// ErrYAMLReference is returned when a config YAML uses anchors, aliases,
	// or merge keys, which SOPS never emits and which could bypass path checks.
	ErrYAMLReference = errors.New("sops config: YAML anchors, aliases, and merge keys are not allowed")

	// ErrNonScalarYAMLKey is returned when a config YAML mapping uses a
	// non-scalar key (such as a sequence or mapping).
	ErrNonScalarYAMLKey = errors.New("sops config: YAML mapping keys must be scalars")
)

// CleartextValueError reports a cleartext value at a YAML path that must be
// SOPS-encrypted. It records only the YAML path, never the value.
type CleartextValueError struct {
	Path string
}

func (e *CleartextValueError) Error() string {
	return fmt.Sprintf(
		`sops config: %s must be SOPS-encrypted (only bootstrap sections and agent_identity.ca_cert may be cleartext; remove any misplaced "# gateway-bootstrap" comment or update SOPS rules and re-encrypt)`,
		e.Path,
	)
}

func (e *CleartextValueError) Unwrap() error { return ErrCleartextValue }

// YAMLReferenceError reports a disallowed YAML anchor, alias, or merge key.
// It records only the construct kind and YAML path, never any scalar value.
type YAMLReferenceError struct {
	Kind string
	Path string
}

func (e *YAMLReferenceError) Error() string {
	if e.Path == "" {
		return fmt.Sprintf("sops config: YAML %s is not allowed", e.Kind)
	}
	return fmt.Sprintf("sops config: YAML %s at %s is not allowed", e.Kind, e.Path)
}

func (e *YAMLReferenceError) Unwrap() error { return ErrYAMLReference }

// NonScalarYAMLKeyError reports a mapping key that is not a YAML scalar.
type NonScalarYAMLKeyError struct {
	Path string
}

func (e *NonScalarYAMLKeyError) Error() string {
	if e.Path == "" {
		return "sops config: non-scalar YAML mapping key is not allowed"
	}
	return fmt.Sprintf("sops config: non-scalar YAML mapping key at %s is not allowed", e.Path)
}

func (e *NonScalarYAMLKeyError) Unwrap() error { return ErrNonScalarYAMLKey }

type cleartextKind uint8

const (
	cleartextDisallowed cleartextKind = iota
	cleartextScalar                   // cleartext scalar at this exact path
	cleartextFilePath                 // single-line file path only (inline PEM must be encrypted)
	cleartextScalarList               // direct cleartext scalar elements of a sequence at this path
	cleartextArmoredAge               // passphrase-encrypted armored age identity only
)

type cleartextAllowlistEntry struct {
	path []string
	kind cleartextKind
}

// sopsCleartextAllowlist is the single source of truth for YAML paths permitted
// to remain in cleartext in a SOPS-encrypted gateway config (in addition to the
// top-level "sops" metadata block).
//
// Keep this table aligned with docs/deploy.md, examples/gateway.yaml,
// ParseBootstrapStatusPage, ParseBootstrapClientCACert, and
// readEncryptedAgeIdentity.
//
// Every non-null, non-empty scalar (strings, booleans, numbers, timestamps)
// outside these paths and the "sops" metadata block must be SOPS-encrypted
// ("ENC[...]"), matching SOPS's default encryption behavior.
//
// Deliberate exclusions inside bootstrap sections:
//   - idp.client_secret holds a credential and must be encrypted if set.
//   - listen.cert, listen.key, status_page.cert, and status_page.key allow
//     cleartext file paths only; inline PEM material must be SOPS-encrypted.
//   - age_identity allows only a passphrase-encrypted armored age file
//     ("-----BEGIN AGE ENCRYPTED FILE-----") containing no plaintext secret key.
//   - agent_identity.* other than ca_cert (including ca_key, name_state_dir,
//     namespace_id, max_identity_age, enroll_rate_limit) must be encrypted.
var sopsCleartextAllowlist = []cleartextAllowlistEntry{
	{path: []string{"instance"}, kind: cleartextScalar},
	{path: []string{"listen", "addr"}, kind: cleartextScalar},
	{path: []string{"listen", "cert"}, kind: cleartextFilePath},
	{path: []string{"listen", "key"}, kind: cleartextFilePath},
	{path: []string{"status_page", "addr"}, kind: cleartextScalar},
	{path: []string{"status_page", "cert"}, kind: cleartextFilePath},
	{path: []string{"status_page", "key"}, kind: cleartextFilePath},
	{path: []string{"status_page", "base_url"}, kind: cleartextScalar},
	{path: []string{"status_page", "ui_client_id"}, kind: cleartextScalar},
	{path: []string{"idp", "issuer"}, kind: cleartextScalar},
	{path: []string{"idp", "client_id"}, kind: cleartextScalar},
	{path: []string{"idp", "groups_claim"}, kind: cleartextScalar},
	{path: []string{"idp", "groups_scope"}, kind: cleartextScalar},
	{path: []string{"idp", "username_claim"}, kind: cleartextScalar},
	{path: []string{"idp", "username_claim_unique"}, kind: cleartextScalar},
	{path: []string{"unlock"}, kind: cleartextScalarList},
	{path: []string{"age_identity"}, kind: cleartextArmoredAge},
	{path: []string{"agent_identity", "ca_cert"}, kind: cleartextScalar},
}

type yamlPathSegment struct {
	key   string
	index int
	isIdx bool
}

func formatYAMLPath(path []yamlPathSegment) string {
	var b strings.Builder
	for _, seg := range path {
		if seg.isIdx {
			b.WriteByte('[')
			b.WriteString(strconv.Itoa(seg.index))
			b.WriteByte(']')
			continue
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		b.WriteString(formatYAMLKeySegment(seg.key))
	}
	return b.String()
}

func formatYAMLKeySegment(k string) string {
	if k == "" {
		return `""`
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if c < 0x20 || c == 0x7f || c == ' ' || c == '\t' || c == '.' || c == '[' || c == ']' || c == '"' {
			return strconv.Quote(k)
		}
	}
	return k
}

// decodeSingleMappingYAML parses raw as a single YAML document whose root is a
// mapping, rejecting trailing documents, YAML anchors/aliases/merge keys,
// non-scalar mapping keys, and duplicate keys.
func decodeSingleMappingYAML(raw []byte, label string) (*yaml.Node, error) {
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("%s: parse yaml: %w", label, err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("%s: yaml must contain a single document", label)
		}
		return nil, fmt.Errorf("%s: trailing yaml content: %w", label, err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: yaml root must be a mapping", label)
	}
	if err := validateNoYAMLReferences(&doc); err != nil {
		return nil, err
	}
	if err := checkNoDuplicateKeys(&doc, ""); err != nil {
		return nil, cfgval.Check(label+": duplicate YAML keys", fmt.Errorf("%s: %w", label, err))
	}
	return doc.Content[0], nil
}

// validateNoYAMLReferences rejects YAML anchors, aliases, merge keys, and
// non-scalar mapping keys anywhere in doc (including inside the sops block).
func validateNoYAMLReferences(doc *yaml.Node) error {
	return walkNoYAMLReferences(doc, nil)
}

func walkNoYAMLReferences(node *yaml.Node, path []yamlPathSegment) error {
	if node == nil {
		return nil
	}
	if node.Anchor != "" {
		err := &YAMLReferenceError{Kind: "anchor", Path: formatYAMLPath(path)}
		return cfgval.Check(err.Error(), err)
	}
	if node.Kind == yaml.AliasNode {
		err := &YAMLReferenceError{Kind: "alias", Path: formatYAMLPath(path)}
		return cfgval.Check(err.Error(), err)
	}
	switch node.Kind {
	case yaml.DocumentNode:
		for _, child := range node.Content {
			if err := walkNoYAMLReferences(child, path); err != nil {
				return err
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := node.Content[i]
			v := node.Content[i+1]
			if k.Anchor != "" {
				err := &YAMLReferenceError{Kind: "anchor", Path: formatYAMLPath(path)}
				return cfgval.Check(err.Error(), err)
			}
			if k.Kind == yaml.AliasNode {
				err := &YAMLReferenceError{Kind: "alias", Path: formatYAMLPath(path)}
				return cfgval.Check(err.Error(), err)
			}
			if k.Tag == "!!merge" {
				err := &YAMLReferenceError{Kind: "merge key", Path: formatYAMLPath(path)}
				return cfgval.Check(err.Error(), err)
			}
			if k.Kind != yaml.ScalarNode {
				if err := walkNoYAMLReferences(k, path); err != nil {
					return err
				}
				err := &NonScalarYAMLKeyError{Path: formatYAMLPath(path)}
				return cfgval.Check(err.Error(), err)
			}
			childPath := append(path, yamlPathSegment{key: k.Value})
			if err := walkNoYAMLReferences(v, childPath); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for i, child := range node.Content {
			childPath := append(path, yamlPathSegment{index: i, isIdx: true})
			if err := walkNoYAMLReferences(child, childPath); err != nil {
				return err
			}
		}
	}
	return nil
}

// validateSOPSCleartextAllowlist verifies that every non-null, non-empty scalar
// value in root outside the top-level "sops" block and sopsCleartextAllowlist
// is SOPS-encrypted ("ENC[...]").
func validateSOPSCleartextAllowlist(root *yaml.Node) error {
	return walkSOPSCleartext(root, nil)
}

func walkSOPSCleartext(node *yaml.Node, path []yamlPathSegment) error {
	if node == nil {
		return nil
	}
	switch node.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := node.Content[i]
			v := node.Content[i+1]
			if len(path) == 0 && k.Value == "sops" {
				// Top-level SOPS metadata block is validated separately.
				continue
			}
			childPath := append(path, yamlPathSegment{key: k.Value})
			if err := walkSOPSCleartext(v, childPath); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for i, child := range node.Content {
			childPath := append(path, yamlPathSegment{index: i, isIdx: true})
			if err := walkSOPSCleartext(child, childPath); err != nil {
				return err
			}
		}
	case yaml.ScalarNode:
		if isEmptyOrNullScalar(node) || isSOPSEncryptedScalar(node) {
			return nil
		}
		if isCleartextScalarAllowed(path, node) {
			return nil
		}
		err := &CleartextValueError{Path: formatYAMLPath(path)}
		return cfgval.Check(err.Error(), err)
	}
	return nil
}

// validateSOPSDecryptedScalars verifies after SOPS decryption that every
// non-null, non-empty scalar outside sopsCleartextAllowlist was actually
// decrypted by SOPS rather than left in cleartext with a forged ENC[...] shape.
func validateSOPSDecryptedScalars(rawYAML, decryptedYAML []byte) error {
	rawRoot, err := decodeSingleMappingYAML(rawYAML, "sops metadata")
	if err != nil {
		return err
	}
	plainRoot, err := decodeSingleMappingYAML(decryptedYAML, "sops decrypted yaml")
	if err != nil {
		return err
	}
	return walkSOPSDecrypted(rawRoot, plainRoot, nil)
}

func walkSOPSDecrypted(rawNode, plainNode *yaml.Node, path []yamlPathSegment) error {
	if plainNode == nil {
		return nil
	}
	switch plainNode.Kind {
	case yaml.MappingNode:
		var rawMapping *yaml.Node
		if rawNode != nil && rawNode.Kind == yaml.MappingNode {
			rawMapping = rawNode
		}
		for i := 0; i+1 < len(plainNode.Content); i += 2 {
			k := plainNode.Content[i]
			v := plainNode.Content[i+1]
			var rawVal *yaml.Node
			if rawMapping != nil {
				rawVal = findMappingValue(rawMapping, k.Value)
			}
			childPath := append(path, yamlPathSegment{key: k.Value})
			if err := walkSOPSDecrypted(rawVal, v, childPath); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		var rawSeq []*yaml.Node
		if rawNode != nil && rawNode.Kind == yaml.SequenceNode {
			rawSeq = rawNode.Content
		}
		for i, child := range plainNode.Content {
			var rawChild *yaml.Node
			if i < len(rawSeq) {
				rawChild = rawSeq[i]
			}
			childPath := append(path, yamlPathSegment{index: i, isIdx: true})
			if err := walkSOPSDecrypted(rawChild, child, childPath); err != nil {
				return err
			}
		}
	case yaml.ScalarNode:
		if isEmptyOrNullScalar(plainNode) {
			return nil
		}
		if strings.HasPrefix(strings.TrimSpace(plainNode.Value), "ENC[") {
			err := &CleartextValueError{Path: formatYAMLPath(path)}
			return cfgval.Check(err.Error(), err)
		}
		if isCleartextScalarAllowed(path, plainNode) {
			return nil
		}
		if rawNode == nil || rawNode.Kind != yaml.ScalarNode || !isSOPSEncryptedScalar(rawNode) || plainNode.Value == rawNode.Value {
			err := &CleartextValueError{Path: formatYAMLPath(path)}
			return cfgval.Check(err.Error(), err)
		}
	}
	return nil
}

// isEmptyOrNullScalar reports whether node is a standard YAML null or an empty
// string, neither of which SOPS encrypts and neither of which carries secrets.
func isEmptyOrNullScalar(node *yaml.Node) bool {
	if node.Kind != yaml.ScalarNode {
		return false
	}
	if node.Tag == "!!null" {
		v := node.Value
		return v == "" || v == "~" || strings.EqualFold(v, "null")
	}
	return node.Tag == "!!str" && node.Value == ""
}

// isSOPSEncryptedScalar reports whether node is a single-line SOPS-encrypted
// string scalar ("ENC[...,data:...]").
func isSOPSEncryptedScalar(node *yaml.Node) bool {
	if node.Kind != yaml.ScalarNode || node.Tag != "!!str" {
		return false
	}
	v := node.Value
	if !strings.HasPrefix(v, "ENC[") || !strings.HasSuffix(v, "]") {
		return false
	}
	inner := v[len("ENC[") : len(v)-1]
	if inner == "" || !strings.Contains(inner, ",data:") {
		return false
	}
	return !strings.ContainsAny(inner, " \t\r\n[]")
}

func isCleartextScalarAllowed(path []yamlPathSegment, node *yaml.Node) bool {
	kind := lookupCleartextAllowlist(path)
	switch kind {
	case cleartextScalar, cleartextScalarList:
		return true
	case cleartextFilePath:
		return !tlsutil.IsInlinePEM(node.Value)
	case cleartextArmoredAge:
		return isCleartextArmoredAge(node)
	default:
		return false
	}
}

func isCleartextArmoredAge(node *yaml.Node) bool {
	if node.Kind != yaml.ScalarNode || node.Tag != "!!str" {
		return false
	}
	v := strings.TrimSpace(node.Value)
	if !strings.HasPrefix(v, "-----BEGIN AGE ENCRYPTED FILE-----") {
		return false
	}
	return !strings.Contains(strings.ToUpper(v), "AGE-SECRET-KEY-")
}

func lookupCleartextAllowlist(path []yamlPathSegment) cleartextKind {
	if len(path) == 0 {
		return cleartextDisallowed
	}
	if len(path) == 2 && !path[0].isIdx && path[1].isIdx {
		for _, entry := range sopsCleartextAllowlist {
			if entry.kind == cleartextScalarList && len(entry.path) == 1 && entry.path[0] == path[0].key {
				return cleartextScalarList
			}
		}
		return cleartextDisallowed
	}
	for _, seg := range path {
		if seg.isIdx {
			return cleartextDisallowed
		}
	}
	for _, entry := range sopsCleartextAllowlist {
		if entry.kind == cleartextScalarList || len(entry.path) != len(path) {
			continue
		}
		match := true
		for i := range entry.path {
			if entry.path[i] != path[i].key {
				match = false
				break
			}
		}
		if match {
			return entry.kind
		}
	}
	return cleartextDisallowed
}
