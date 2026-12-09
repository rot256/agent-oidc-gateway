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

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

// SSHConfig defines the optional direct SSH listener and session CA (§3a).
// HostKey must be an Ed25519 private key PEM and CAKey must be an SSH CA
// private key PEM, both decrypted from the SOPS-encrypted config.
type SSHConfig struct {
	Addr    string        `yaml:"addr"`
	HostKey secret.String `yaml:"host_key"`
	CAKey   secret.String `yaml:"ca_key"`
}

// SigningConfig holds the SSH commit-signing private key (§7).
type SigningConfig struct {
	Key secret.String `yaml:"key"`
}

// BoxConfig describes an SSH box reachable through the gateway (§8).
type BoxConfig struct {
	Host        string                      `yaml:"host"`
	Port        int                         `yaml:"port,omitempty"`
	HostKey     string                      `yaml:"host_key"`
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

// ValidateSSH validates the `ssh` listener configuration, if any of its
// fields is set. Errors carry the "config: ssh..." text config.Validate
// reports.
func ValidateSSH(s SSHConfig) error {
	if strings.TrimSpace(s.Addr) != "" || strings.TrimSpace(s.HostKey.Reveal()) != "" || strings.TrimSpace(s.CAKey.Reveal()) != "" {
		if err := cfgval.ValidateHostPort("ssh.addr", s.Addr); err != nil {
			return err
		}
		if strings.TrimSpace(s.HostKey.Reveal()) == "" {
			return errors.New("config: ssh.host_key is required when ssh is configured")
		}
		hostSigner, err := ssh.ParsePrivateKey([]byte(s.HostKey.Reveal()))
		if err != nil {
			return errors.New("config: ssh.host_key is not a valid SSH private key")
		}
		if hostSigner.PublicKey().Type() != ssh.KeyAlgoED25519 {
			return fmt.Errorf("config: ssh.host_key must be an Ed25519 key (got %s)", hostSigner.PublicKey().Type())
		}
		if strings.TrimSpace(s.CAKey.Reveal()) == "" {
			return errors.New("config: ssh.ca_key is required when ssh is configured")
		}
		if _, err := ssh.ParsePrivateKey([]byte(s.CAKey.Reveal())); err != nil {
			return errors.New("config: ssh.ca_key is not a valid SSH private key")
		}
	}
	return nil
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
			return fmt.Errorf("config: boxes.%s.host_key is required", boxName)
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
// signing key, the SSH host and CA keys (each only when set) and every box
// account key. The rows are unsorted; config sorts all rows by name.
func CredentialSummaries(signing SigningConfig, sshCfg SSHConfig, boxes map[string]BoxConfig, loadedAt time.Time) []cfgval.CredentialSummary {
	var out []cfgval.CredentialSummary
	if strings.TrimSpace(signing.Key.Reveal()) != "" {
		out = append(out, cfgval.CredentialSummary{
			Name:        "signing_key",
			Type:        "ssh-signing-key",
			LoadedAt:    loadedAt,
			Fingerprint: cfgval.SSHKeyFingerprint(signing.Key.Reveal()),
		})
	}
	if strings.TrimSpace(sshCfg.HostKey.Reveal()) != "" {
		out = append(out, cfgval.CredentialSummary{
			Name:        "ssh_host_key",
			Type:        "ssh-host-key",
			LoadedAt:    loadedAt,
			Fingerprint: cfgval.SSHKeyFingerprint(sshCfg.HostKey.Reveal()),
		})
	}
	if strings.TrimSpace(sshCfg.CAKey.Reveal()) != "" {
		out = append(out, cfgval.CredentialSummary{
			Name:        "ssh_ca_key",
			Type:        "ssh-ca-key",
			LoadedAt:    loadedAt,
			Fingerprint: cfgval.SSHKeyFingerprint(sshCfg.CAKey.Reveal()),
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
