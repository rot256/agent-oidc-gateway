package credservice

import "github.com/rot256/agent-oidc-gateway/internal/config"

// requestExpiryDuration is the approval window of test configs, which leave
// requests.expiry unset.
const requestExpiryDuration = config.DefaultRequestExpiry
