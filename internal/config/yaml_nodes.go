package config

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
)

var (
	// ErrYAMLReference is returned when a config YAML uses anchors, aliases,
	// or merge keys. SOPS never emits them, and the locked-startup bootstrap
	// parser reads the YAML node tree without resolving them, so with
	// indirection the bootstrap values could differ from the decrypted
	// config's.
	ErrYAMLReference = errors.New("sops config: YAML anchors, aliases, and merge keys are not allowed")

	// ErrNonScalarYAMLKey is returned when a config YAML mapping uses a
	// non-scalar key (such as a sequence or mapping).
	ErrNonScalarYAMLKey = errors.New("sops config: YAML mapping keys must be scalars")
)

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

// isArmoredAgeFile reports whether node is a complete armored age file
// (header, base64 body lines, footer), the format of age_identity: a
// passphrase-encrypted identity the unlock page decrypts.
func isArmoredAgeFile(node *yaml.Node) bool {
	if node.Kind != yaml.ScalarNode || node.Tag != "!!str" {
		return false
	}
	lines := strings.Split(strings.TrimSpace(node.Value), "\n")
	if len(lines) < 3 || strings.TrimSpace(lines[0]) != "-----BEGIN AGE ENCRYPTED FILE-----" ||
		strings.TrimSpace(lines[len(lines)-1]) != "-----END AGE ENCRYPTED FILE-----" {
		return false
	}
	body := 0
	for _, line := range lines[1 : len(lines)-1] {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if _, err := base64.StdEncoding.DecodeString(line); err != nil {
			return false
		}
		body++
	}
	return body > 0
}
