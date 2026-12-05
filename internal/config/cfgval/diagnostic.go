package cfgval

import (
	"errors"
	"fmt"
)

type checkError struct {
	message string
	cause   error
}

func (e *checkError) Error() string { return e.cause.Error() }
func (e *checkError) Unwrap() error { return e.cause }

// Check attaches a public diagnostic made only from schema fields and checks.
func Check(message string, err error) error {
	if err == nil {
		return nil
	}
	var existing *checkError
	if errors.As(err, &existing) {
		return err
	}
	return &checkError{message, err}
}

// Required reports a missing schema field.
func Required(field string) error {
	err := fmt.Errorf("config: %s is required", field)
	return Check(err.Error(), err)
}

// Diagnostic suppresses parser output that can echo configuration values.
func Diagnostic(err error, fallback string) error {
	var check *checkError
	if errors.As(err, &check) {
		return errors.New(check.message)
	}
	return errors.New(fallback)
}
