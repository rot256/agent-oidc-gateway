package sshpolicy

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

// SigningConfig holds the SSH commit-signing private key (§7).
type SigningConfig struct {
	Key secret.String `yaml:"key"`
}

// BoxConfig describes an SSH box reachable through Baxter (§8).
type BoxConfig struct {
	Host        string                      `yaml:"host"`
	Port        int                         `yaml:"port,omitempty"`
	HostKey     string                      `yaml:"host-key"`
	Description string                      `yaml:"description,omitempty"`
	Accounts    map[string]BoxAccountConfig `yaml:"accounts"`
}

// DialAddr returns the host:port address for dialing the box.
func (b BoxConfig) DialAddr() string {
	host := strings.TrimSpace(b.Host)
	if b.Port > 0 {
		return net.JoinHostPort(host, strconv.Itoa(b.Port))
	}
	return host
}

// BoxAccountConfig holds credentials for one account on a box (§8).
type BoxAccountConfig struct {
	Key secret.String `yaml:"key"`
}

// ValidateSigning validates the `signing` configuration. The error never
// echoes the key.
func ValidateSigning(s SigningConfig) error {
	if _, err := parseSigningSigner(s.Key.Reveal()); err != nil {
		return fmt.Errorf("config: signing.key: %w", err)
	}
	return nil
}

// ValidateBoxes validates the `boxes` configuration. Errors carry the
// "config: boxes..." text config.Validate reports.
func ValidateBoxes(boxes map[string]BoxConfig) error {
	for boxName, box := range boxes {
		if strings.TrimSpace(boxName) == "" {
			return errors.New("config: empty box name")
		}
		if box.Port != 0 {
			if box.Port < 1 || box.Port > 65535 {
				return fmt.Errorf("config: boxes.%s.port must be between 1 and 65535 (got %d)", boxName, box.Port)
			}
			host := strings.TrimSpace(box.Host)
			if host == "" {
				return fmt.Errorf("config: boxes.%s.host is required", boxName)
			}
			if net.ParseIP(host) == nil {
				if _, _, err := net.SplitHostPort(host); err == nil {
					return fmt.Errorf("config: boxes.%s.host must not include a port when boxes.%s.port is set", boxName, boxName)
				}
			}
		} else if err := cfgval.ValidateHostPort("boxes."+boxName+".host", box.Host); err != nil {
			return err
		}
		if strings.TrimSpace(box.HostKey) == "" {
			return fmt.Errorf("config: boxes.%s.host-key is required", boxName)
		}
		if len(box.Accounts) == 0 {
			return fmt.Errorf("config: boxes.%s.accounts must not be empty", boxName)
		}
		for acct, acctCfg := range box.Accounts {
			if strings.TrimSpace(acct) == "" {
				return fmt.Errorf("config: boxes.%s has empty account name", boxName)
			}
			if strings.TrimSpace(acctCfg.Key.Reveal()) == "" {
				return fmt.Errorf("config: boxes.%s.accounts.%s.key is required", boxName, acct)
			}
		}
	}
	return nil
}

// CredentialSummaries returns the status page credential rows of the
// signing key, when configured, and every box
// account key. The rows are unsorted; config sorts all rows by name.
func CredentialSummaries(signing SigningConfig, boxes map[string]BoxConfig, loadedAt time.Time) []cfgval.CredentialSummary {
	var out []cfgval.CredentialSummary
	if strings.TrimSpace(signing.Key.Reveal()) != "" {
		out = append(out, cfgval.CredentialSummary{
			Name:        "signing_key",
			Type:        "ssh-signing-key",
			LoadedAt:    loadedAt,
			Fingerprint: cfgval.SSHKeyFingerprint(signing.Key.Reveal()),
		})
	}
	for boxName, box := range boxes {
		for acct, acctCfg := range box.Accounts {
			out = append(out, cfgval.CredentialSummary{
				Name:        fmt.Sprintf("box:%s:%s", boxName, acct),
				Type:        "ssh-private-key",
				LoadedAt:    loadedAt,
				Fingerprint: cfgval.SSHKeyFingerprint(acctCfg.Key.Reveal()),
			})
		}
	}
	return out
}

// BoxSummary describes a configured SSH box without private keys (§10b).
type BoxSummary struct {
	Name     string
	Host     string
	Accounts []string
}

// BoxSummaries returns non-secret descriptions of configured SSH boxes.
func BoxSummaries(boxes map[string]BoxConfig) []BoxSummary {
	out := make([]BoxSummary, 0, len(boxes))
	for name, box := range boxes {
		accounts := make([]string, 0, len(box.Accounts))
		for acct := range box.Accounts {
			accounts = append(accounts, acct)
		}
		slices.Sort(accounts)
		out = append(out, BoxSummary{
			Name:     name,
			Host:     box.DialAddr(),
			Accounts: accounts,
		})
	}
	slices.SortFunc(out, func(a, b BoxSummary) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return out
}
