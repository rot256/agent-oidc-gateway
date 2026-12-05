package cloudflare_test

import (
	"testing"

	cffake "github.com/rot256/agent-oidc-gateway/internal/testfixture/cloudflare"
)

type fakeCloudflare = cffake.Fake
type fakeToken = cffake.Token
type fakePolicy = cffake.Policy
type fakeGroupRef = cffake.GroupRef

const (
	testAccountID       = cffake.AccountID
	testAdminToken      = cffake.AdminToken
	dnsWriteID          = cffake.DNSWriteID
	zoneReadID          = cffake.ZoneReadID
	workersID           = cffake.WorkersID
	acctTokensWriteID   = cffake.AccountTokensWriteID
	acctSettingsWriteID = cffake.AccountSettingsWriteID
	scimProvisioningID  = cffake.SCIMProvisioningID
	userDetailsReadID   = cffake.UserDetailsReadID
	accountResource     = cffake.AccountResource
)

func newFakeCloudflare(t *testing.T) *fakeCloudflare {
	t.Helper()
	return cffake.New(t, false)
}
