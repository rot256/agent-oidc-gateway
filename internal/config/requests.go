package config

import (
	"errors"
	"fmt"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
)

// DefaultRequestExpiry is how long a pending request waits for a decision
// when requests.expiry is unset.
const DefaultRequestExpiry = 24 * time.Hour

// RequestsConfig configures pending access requests (requests).
type RequestsConfig struct {
	// Expiry is the approval window: a pending request expires this long
	// after it was created. Adding pairs to it does not extend the window.
	// Unset means DefaultRequestExpiry.
	Expiry *Lifetime `yaml:"expiry,omitempty"`
}

// RequestsReason classifies why the requests section failed validation.
type RequestsReason string

const (
	RequestsUnknownField   RequestsReason = "unknown_field"
	RequestsDuplicateField RequestsReason = "duplicate_field"
	RequestsInvalidValue   RequestsReason = "invalid_value"
	RequestsInvalidType    RequestsReason = "invalid_type"
)

// ErrInvalidRequests is unwrapped by every *RequestsError.
var ErrInvalidRequests = errors.New("invalid requests configuration")

// RequestsError describes a typed validation failure of the requests
// section. Field names the key for an unknown or invalid field.
type RequestsError struct {
	Reason RequestsReason
	Field  string
}

func (e *RequestsError) Error() string {
	switch e.Reason {
	case RequestsUnknownField:
		return fmt.Sprintf("config: unknown field %q in requests (allowed: expiry)", e.Field)
	case RequestsDuplicateField:
		return fmt.Sprintf("config: duplicate field %q in requests", e.Field)
	case RequestsInvalidValue:
		return fmt.Sprintf("config: requests.%s must be a positive duration of at most 365d, such as 30m, 24h or 7d", e.Field)
	case RequestsInvalidType:
		return "config: requests must be a mapping with expiry"
	default:
		return ErrInvalidRequests.Error()
	}
}

func (e *RequestsError) Unwrap() error { return ErrInvalidRequests }

// UnmarshalYAML decodes the requests mapping: only expiry, a positive
// lifetime (Go duration or days, at most 365d).
func (r *RequestsConfig) UnmarshalYAML(value *yaml.Node) error {
	fail := func(err *RequestsError) error { return cfgval.Check(err.Error(), err) }
	if value.Kind != yaml.MappingNode {
		return fail(&RequestsError{Reason: RequestsInvalidType})
	}
	var out RequestsConfig
	for i := 0; i+1 < len(value.Content); i += 2 {
		field, node := value.Content[i].Value, value.Content[i+1]
		if field != "expiry" {
			return fail(&RequestsError{Reason: RequestsUnknownField, Field: field})
		}
		if out.Expiry != nil {
			return fail(&RequestsError{Reason: RequestsDuplicateField, Field: field})
		}
		var l Lifetime
		if err := l.UnmarshalYAML(node); err != nil {
			return fail(&RequestsError{Reason: RequestsInvalidValue, Field: field})
		}
		out.Expiry = &l
	}
	*r = out
	return nil
}

// EffectiveExpiry returns the approval window for new pending requests.
func (r RequestsConfig) EffectiveExpiry() time.Duration {
	if r.Expiry != nil {
		return r.Expiry.Std()
	}
	return DefaultRequestExpiry
}
