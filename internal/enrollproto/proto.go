// Package enrollproto defines the dependency-neutral JSON wire types and route
// paths shared between the gateway enrollment handlers (internal/enroll) and
// the static gw client (internal/gwclient).
package enrollproto

import "time"

const (
	// RouteEnroll is the bootstrap enrollment endpoint.
	RouteEnroll = "/gw/v1/enroll"
	// RouteEnrollCheck is the nonallocating bootstrap issuer check endpoint.
	RouteEnrollCheck = "/gw/v1/enroll/check"
	// RouteRenew is the mTLS-only leaf renewal endpoint.
	RouteRenew = "/gw/v1/renew"

	// EnrollmentExpiresHeader carries the authenticated identity's RFC3339Nano
	// enrollment deadline on gateway control responses so gw can warn near expiry
	// without an extra capabilities round trip or a cached copy on disk.
	EnrollmentExpiresHeader = "X-Gw-Enrollment-Expires"

	// LogsTruncatedHeader is "true" on a GET /gw/v1/logs response whose
	// 24-hour window lost its oldest lines to the gateway's size limit.
	LogsTruncatedHeader = "X-Gw-Logs-Truncated"
)

// LogsTransferTimeout bounds sending a GET /gw/v1/logs response. The window
// holds up to 32 MiB, more than the 30-second deadline of other control
// responses lets a slow link receive; ten minutes covers links down to about
// 450 kbit/s.
const LogsTransferTimeout = 10 * time.Minute

// EnrollRequest is the JSON body for POST /gw/v1/enroll. The gateway
// chooses the agent's name and returns it in EnrollResponse.Name.
type EnrollRequest struct {
	Origin             string `json:"origin"`
	CSR                string `json:"csr"`
	ExpectedIssuerSPKI string `json:"expected_issuer_spki,omitempty"`
}

// EnrollResponse is the JSON response from POST /gw/v1/enroll.
type EnrollResponse struct {
	Origin              string `json:"origin"`
	Name                string `json:"name"`
	Client              string `json:"client"`
	PrincipalID         string `json:"principal_id"`
	Nonce               string `json:"nonce"`
	Certificate         string `json:"certificate"`
	IssuerCert          string `json:"issuer_cert"`
	IssuerSPKI          string `json:"issuer_spki"`
	EnrolledAt          string `json:"enrolled_at"`
	NotBefore           string `json:"not_before"`
	NotAfter            string `json:"not_after"`
	EnrollmentExpiresAt string `json:"enrollment_expires_at"`
}

// CheckRequest is the JSON body for POST /gw/v1/enroll/check.
type CheckRequest struct {
	Origin string `json:"origin"`
}

// CheckResponse is the JSON response from POST /gw/v1/enroll/check.
type CheckResponse struct {
	Origin     string `json:"origin"`
	Client     string `json:"client"`
	IssuerSPKI string `json:"issuer_spki"`
}

// RenewRequest is the optional empty JSON body for POST /gw/v1/renew.
type RenewRequest struct{}

// RenewResponse is the JSON response from POST /gw/v1/renew.
type RenewResponse struct {
	Renewed             bool   `json:"renewed"`
	Name                string `json:"name"`
	Client              string `json:"client"`
	PrincipalID         string `json:"principal_id"`
	Certificate         string `json:"certificate,omitempty"`
	IssuerCert          string `json:"issuer_cert"`
	IssuerSPKI          string `json:"issuer_spki"`
	NotBefore           string `json:"not_before,omitempty"`
	NotAfter            string `json:"not_after"`
	EnrollmentExpiresAt string `json:"enrollment_expires_at"`
}
