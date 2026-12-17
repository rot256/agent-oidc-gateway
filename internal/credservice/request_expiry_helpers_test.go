package credservice

import "github.com/zksecurity/baxter/internal/config"

// requestExpiryDuration is the approval window of test configs, which leave
// requests.expiry unset.
const requestExpiryDuration = config.DefaultRequestExpiry
