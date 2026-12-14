package statuspage

import (
	"html/template"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

// Inline monochrome permission-group icons (rendered with currentColor,
// aria-hidden="true", sized to cap height in style.css).
//
// Brand marks are sourced from simple-icons@16.40.0 (CC0-1.0):
//   - github (icons/github.svg)
//   - hetzner (icons/hetzner.svg)
//   - cloudflare (icons/cloudflare.svg)
//
// AWS is not included in simple-icons@16.40.0, so it uses the generic cloud
// icon rather than an imitation mark.
//
// Generic icons are sourced from lucide-static@1.89.0 (ISC):
//   - aws: cloud (icons/cloud.svg)
//   - sign: pen-line (icons/pen-line.svg)
//   - secret-raw: lock-keyhole-open (icons/lock-keyhole-open.svg)
//   - secret-api: key-round (icons/key-round.svg)
//   - ssh: terminal (icons/terminal.svg)
//   - generic: shield (icons/shield.svg)
var permissionIcons = map[string]template.HTML{
	// simple-icons@16.40.0 (CC0-1.0): icons/github.svg
	"github": `<svg class="group-icon" data-icon="github" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" focusable="false"><path d="M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61C4.422 18.07 3.633 17.7 3.633 17.7c-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23.96-.267 1.98-.399 3-.405 1.02.006 2.04.138 3 .405 2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12"/></svg>`,

	// simple-icons@16.40.0 (CC0-1.0): icons/hetzner.svg
	"hetzner": `<svg class="group-icon" data-icon="hetzner" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" focusable="false"><path d="M0 0v24h24V0H0zm4.602 4.025h2.244c.509 0 .716.215.716.717v5.64h8.883v-5.64c0-.509.215-.717.717-.717h2.229c.5 0 .71.23.724.717v14.516c0 .509-.215.717-.717.717h-2.23c-.51 0-.717-.215-.717-.717v-5.735H7.562v5.735c0 .516-.215.717-.716.717H4.602c-.51 0-.717-.208-.717-.717V4.742c0-.509.207-.717.717-.717z"/></svg>`,

	// simple-icons@16.40.0 (CC0-1.0): icons/cloudflare.svg
	"cloudflare": `<svg class="group-icon" data-icon="cloudflare" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" focusable="false"><path d="M16.5088 16.8447c.1475-.5068.0908-.9707-.1553-1.3154-.2246-.3164-.6045-.499-1.0615-.5205l-8.6592-.1123a.1559.1559 0 0 1-.1333-.0713c-.0283-.042-.0351-.0986-.021-.1553.0278-.084.1123-.1484.2036-.1562l8.7359-.1123c1.0351-.0489 2.1601-.8868 2.5537-1.9136l.499-1.3013c.0215-.0561.0293-.1128.0147-.168-.5625-2.5463-2.835-4.4453-5.5499-4.4453-2.5039 0-4.6284 1.6177-5.3876 3.8614-.4927-.3658-1.1187-.5625-1.794-.499-1.2026.119-2.1665 1.083-2.2861 2.2856-.0283.31-.0069.6128.0635.894C1.5683 13.171 0 14.7754 0 16.752c0 .1748.0142.3515.0352.5273.0141.083.0844.1475.1689.1475h15.9814c.0909 0 .1758-.0645.2032-.1553l.12-.4268zm2.7568-5.5634c-.0771 0-.1611 0-.2383.0112-.0566 0-.1054.0415-.127.0976l-.3378 1.1744c-.1475.5068-.0918.9707.1543 1.3164.2256.3164.6055.498 1.0625.5195l1.8437.1133c.0557 0 .1055.0263.1329.0703.0283.043.0351.1074.0214.1562-.0283.084-.1132.1485-.204.1553l-1.921.1123c-1.041.0488-2.1582.8867-2.5527 1.914l-.1406.3585c-.0283.0713.0215.1416.0986.1416h6.5977c.0771 0 .1474-.0489.169-.126.1122-.4082.1757-.837.1757-1.2803 0-2.6025-2.125-4.727-4.7344-4.727"/></svg>`,

	// lucide-static@1.89.0 (ISC): icons/cloud.svg (AWS fallback)
	"aws": `<svg class="group-icon" data-icon="aws" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M17.5 19H9a7 7 0 1 1 6.71-9h1.79a4.5 4.5 0 1 1 0 9"/></svg>`,

	// lucide-static@1.89.0 (ISC): icons/pen-line.svg
	"sign": `<svg class="group-icon" data-icon="sign" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M13 21h8"/><path d="M21.174 6.812a1 1 0 0 0-3.986-3.987L3.842 16.174a2 2 0 0 0-.5.83l-1.321 4.352a.5.5 0 0 0 .623.622l4.353-1.32a2 2 0 0 0 .83-.497z"/></svg>`,

	// lucide-static@1.89.0 (ISC): icons/lock-keyhole-open.svg
	"secret-raw": `<svg class="group-icon" data-icon="secret-raw" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><circle cx="12" cy="16" r="1"/><rect width="18" height="12" x="3" y="10" rx="2"/><path d="M7 10V7a5 5 0 0 1 9.33-2.5"/></svg>`,

	// lucide-static@1.89.0 (ISC): icons/key-round.svg
	"secret-api": `<svg class="group-icon" data-icon="secret-api" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z"/><circle cx="16.5" cy="7.5" r=".5" fill="currentColor"/></svg>`,

	// lucide-static@1.89.0 (ISC): icons/terminal.svg
	"ssh": `<svg class="group-icon" data-icon="ssh" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M12 19h8"/><path d="m4 17 6-6-6-6"/></svg>`,

	// lucide-static@1.89.0 (ISC): icons/shield.svg
	"generic": `<svg class="group-icon" data-icon="generic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/></svg>`,
}

func permissionIconKind(permission string) string {
	switch {
	case githubpolicy.IsPermission(permission), githubpolicy.IsProjectPermission(permission), permission == githubpolicy.PermToken:
		return "github"
	case strings.HasPrefix(permission, "aws:"):
		return "aws"
	case strings.HasPrefix(permission, "hcloud:"), strings.HasPrefix(permission, "hetzner:"):
		return "hetzner"
	case cloudflare.IsPermission(permission):
		return "cloudflare"
	case permission == secretpolicy.PermTokenRaw, secretpolicy.IsStoredPermission(permission):
		return "secret-raw"
	case permission == secretpolicy.PermTokenUse:
		return "secret-api"
	case sshpolicy.IsSignPermission(permission):
		return "sign"
	case strings.HasPrefix(permission, sshpolicy.PermissionPrefix):
		return "ssh"
	default:
		return "generic"
	}
}

// lucide-static@1.89.0 (ISC): icons/x.svg
const revokeIconSVG = template.HTML(`<svg class="revoke-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.25" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>`)

func permissionIcon(kind string) template.HTML {
	if svg, ok := permissionIcons[kind]; ok {
		return svg
	}
	return permissionIcons["generic"]
}
