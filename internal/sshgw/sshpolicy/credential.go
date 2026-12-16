package sshpolicy

import (
	"cmp"
	"errors"
	"slices"

	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

// ErrBoxNotFound indicates the requested SSH box or account is not configured.
var ErrBoxNotFound = errors.New("box or account not found")

// BoxCredentials holds upstream SSH connection details for a configured box account (§8).
type BoxCredentials struct {
	Box        string
	Account    string
	Addr       string
	HostKey    string
	PrivateKey secret.String
}

// LookupBoxCredentials returns the upstream dial address, host key and
// account private key of a configured box account, or ErrBoxNotFound.
func LookupBoxCredentials(boxes map[string]BoxConfig, box, account string) (*BoxCredentials, error) {
	boxCfg, ok := boxes[box]
	if !ok {
		return nil, ErrBoxNotFound
	}
	acctCfg, ok := boxCfg.Accounts[account]
	if !ok {
		return nil, ErrBoxNotFound
	}
	return &BoxCredentials{
		Box:        box,
		Account:    account,
		Addr:       boxCfg.DialAddr(),
		HostKey:    boxCfg.HostKey,
		PrivateKey: acctCfg.Key,
	}, nil
}

// CatalogBoxes returns the box name -> configured account set map of the
// grants catalog. The map is never nil.
func CatalogBoxes(boxes map[string]BoxConfig) map[string]map[string]struct{} {
	out := make(map[string]map[string]struct{}, len(boxes))
	for boxName, box := range boxes {
		accts := make(map[string]struct{}, len(box.Accounts))
		for acct := range box.Accounts {
			accts[acct] = struct{}{}
		}
		out[boxName] = accts
	}
	return out
}

// BoxCapability describes a configured SSH box and its grantable accounts.
type BoxCapability struct {
	Name        string   `json:"name"`
	Host        string   `json:"host,omitempty"`
	Accounts    []string `json:"accounts"`
	Description string   `json:"description,omitempty"`
}

// BoxCapabilities describes the configured boxes for the capabilities
// listing, sorted by name with sorted accounts.
func BoxCapabilities(boxes map[string]BoxConfig) []BoxCapability {
	out := make([]BoxCapability, 0, len(boxes))
	for name, box := range boxes {
		accts := make([]string, 0, len(box.Accounts))
		for acct := range box.Accounts {
			accts = append(accts, acct)
		}
		slices.Sort(accts)
		out = append(out, BoxCapability{
			Name:        name,
			Host:        box.DialAddr(),
			Accounts:    accts,
			Description: box.Description,
		})
	}
	slices.SortFunc(out, func(a, b BoxCapability) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return out
}
