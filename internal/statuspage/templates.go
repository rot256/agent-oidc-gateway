package statuspage

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"html/template"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
)

//go:generate go run ./ts/gen.go

//go:embed style.css
var statusCSS string

//go:embed countdown.js
var countdownJS []byte

//go:embed swipe-revoke.js
var swipeRevokeJS []byte

//go:embed icon.svg
var iconSVG []byte

//go:embed icon-dark.svg
var iconDarkSVG []byte

// favicon.ico and apple-touch-icon.png are rasterized from icon.svg.
//
//go:embed favicon.ico
var faviconICO []byte

//go:embed apple-touch-icon.png
var appleTouchIconPNG []byte

type staticAsset struct {
	contentType string
	body        []byte
}

// staticAssets are served without a session, like the sign-in page.
var staticAssets = map[string]staticAsset{
	"/static/style.css":       {"text/css; charset=utf-8", []byte(statusCSS)},
	"/static/countdown.js":    {"text/javascript; charset=utf-8", countdownJS},
	"/static/swipe-revoke.js": {"text/javascript; charset=utf-8", swipeRevokeJS},
	"/static/icon.svg":        {"image/svg+xml", iconSVG},
	"/static/icon-dark.svg":   {"image/svg+xml", iconDarkSVG},
	"/favicon.ico":            {"image/x-icon", faviconICO},
	"/apple-touch-icon.png":   {"image/png", appleTouchIconPNG},
}

func assetVersion(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:6])
}

var (
	styleAssetURL       = "/static/style.css?v=" + assetVersion([]byte(statusCSS))
	countdownAssetURL   = "/static/countdown.js?v=" + assetVersion(countdownJS)
	swipeRevokeAssetURL = "/static/swipe-revoke.js?v=" + assetVersion(swipeRevokeJS)
)

var (
	loginTemplate    = parsePage("login", loginPageHTML)
	unlockTemplate   = parsePage("unlock", unlockPageHTML)
	approveTemplate  = parsePage("approval", approvePageHTML)
	sessionsTemplate = parsePage("agents", sessionsPageHTML)
	logTemplate      = parsePage("log", logPageHTML)
	storedTemplate   = parsePage("stored", storedPageHTML)
	errorTemplate    = parsePage("error", errorPageHTML)
)

func parsePage(name, body string) *template.Template {
	return template.Must(template.New(name).Funcs(template.FuncMap{
		"date": displayDate,
		"logValue": func(attr auditlog.Attr) string {
			if t, err := time.Parse(time.RFC3339, attr.Value); err == nil {
				return displayDate(t)
			}
			return attr.Value
		},
		"remaining": formatRemaining,
		"soon":      func(d time.Duration) bool { return d < 2*time.Minute },
		"levelClass": func(level string) string {
			switch level {
			case "WARN":
				return "warning-text"
			case "ERROR":
				return "danger-text"
			default:
				return ""
			}
		},
		"eventLabel": eventLabel,
		"styleURL":   func() string { return styleAssetURL },
		"icon":       permissionIcon,
		"revokeIcon": func() template.HTML { return revokeIconSVG },
		"count": func(n int, singular, plural string) string {
			if n == 1 {
				return "1 " + singular
			}
			return fmt.Sprintf("%d %s", n, plural)
		},
	}).Parse(sharedTemplates + body))
}

func displayDate(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

var auditAcronyms = map[string]string{
	"ui": "UI", "ssh": "SSH", "github": "GitHub", "aws": "AWS",
	"sts": "STS", "id": "ID", "api": "API", "tls": "TLS",
	"ip": "IP", "ca": "CA", "oidc": "OIDC", "pr": "PR",
	"ci": "CI", "spki": "SPKI", "hcloud": "Hetzner", "cloudflare": "Cloudflare", "gateway": "Bxtion",
}

func eventLabel(event string) string {
	switch event {
	case "git_op":
		return "Git Operation"
	case "ui_login_succeeded":
		return "UI Sign-In Succeeded"
	case "ui_login_failed":
		return "UI Sign-In Failed"
	case "ui_login_not_authorized":
		return "UI Sign-In Denied"
	case "ui_login_start_failed":
		return "UI Sign-In Could Not Start"
	case "raw_redeemed":
		return "Raw Secret Redeemed"
	case "session_revoked":
		return "Agent Access Revoked"
	case "session_revoke_denied":
		return "Agent Access Revocation Denied"
	case "all_revoked":
		return "Bxtion Access Revoked"
	case "auto_decision":
		return "Automatic Decision"
	case "intent_approved":
		return "Intent Approved"
	case "intent_replaced":
		return "Intent Replaced"
	case "replaces":
		return "Replaces"
	case "replaced_by":
		return "Replaced By"
	case "intent_expired":
		return "Intent Expired"
	case "intent_revoked":
		return "Intent Revoked"
	case "intent_revoked_policy_change":
		return "Intent Revoked (Policy Change)"
	case "intent_revoke_denied":
		return "Intent Revocation Denied"
	case "intent_cache_cleared":
		return "Intent Cache Cleared"
	case "all_revoke_denied":
		return "Bxtion Access Revocation Denied"
	case "sub":
		return "User"
	case "session":
		return "Authority"
	case "sessions_revoked":
		return "Agents Affected"
	case "principal_id":
		return "Identity ID"
	}
	words := strings.Split(event, "_")
	for i, word := range words {
		if acronym := auditAcronyms[word]; acronym != "" {
			words[i] = acronym
		} else if word != "" {
			words[i] = strings.ToUpper(word[:1]) + word[1:]
		}
	}
	return strings.Join(words, " ")
}

const sharedTemplates = `{{define "head" -}}<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{.Title}} · Bxtion</title>
  <link rel="icon" href="/favicon.ico" sizes="16x16 32x32 48x48">
  <link rel="icon" href="/static/icon.svg" type="image/svg+xml">
  <link rel="icon" href="/static/icon-dark.svg" type="image/svg+xml" media="(prefers-color-scheme: dark)">
  <link rel="apple-touch-icon" href="/apple-touch-icon.png">
  <link rel="stylesheet" href="{{styleURL}}">
  {{if .Script}}<script defer src="{{.Script}}"></script>{{end}}
</head>
<body>
{{end}}
{{- define "csrf" -}}<input type="hidden" name="csrf_token" value="{{.CSRFToken}}">{{end}}
{{- define "bar" -}}
<header class="bar">
  <div class="brand">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="/static/icon-dark.svg">
      <img src="/static/icon.svg" alt="" width="28" height="28">
    </picture>
    {{if .CanViewSessions}}<a href="/">Bxtion</a>{{else}}Bxtion{{end}}
  </div>
  {{if .Navigation}}
  <nav aria-label="Bxtion">
    <a href="/"{{if eq .Navigation "agents"}} aria-current="page"{{end}}>Agents</a>
    <a href="/secrets"{{if eq .Navigation "secrets"}} aria-current="page"{{end}}>Stored Secrets</a>
    <a href="/log"{{if eq .Navigation "log"}} aria-current="page"{{end}}>Log</a>
  </nav>
  {{end}}
  {{if .Actor}}
  <div class="account">
    <span>Signed in as <bdi title="{{.Principal}}">{{.Actor}}</bdi></span>
    <form method="post" action="/logout">
      {{template "csrf" .}}
      <button class="text-button" type="submit">Log Out</button>
    </form>
  </div>
  {{end}}
</header>
{{end}}
{{- define "identityDetails" -}}
<dl class="identity-details">
  {{if .Identity.Fingerprint}}<div class="identity-fingerprint"><dt>SPKI Fingerprint</dt><dd><code>{{.Identity.Fingerprint}}</code></dd></div>{{end}}
  {{if not .Identity.EnrolledAt.IsZero}}<div><dt>Enrolled</dt><dd>{{date .Identity.EnrolledAt}}</dd></div>{{end}}
  {{if not .LastUsedAt.IsZero}}<div><dt>Last Seen</dt><dd>{{date .LastUsedAt}}</dd></div>{{end}}
  {{if not .Identity.CertificateExpires.IsZero}}<div><dt>Certificate Expires</dt><dd>{{date .Identity.CertificateExpires}}</dd></div>{{end}}
  {{if not .Identity.EnrollmentExpires.IsZero}}<div><dt>Enrollment Expires</dt><dd>{{date .Identity.EnrollmentExpires}}</dd></div>{{end}}
  {{if not .AuthorityExpires.IsZero}}<div><dt>Current Access Ends</dt><dd>{{date .AuthorityExpires}}</dd></div>{{end}}
</dl>
{{- end -}}
{{- define "lifetime" -}}
<span class="pill{{if .Class}} {{.Class}}{{end}}">{{.Label}}</span>
{{- end -}}
{{- define "rawSecretWarning" -}}When the agent redeems this grant, its process receives the secret value. It can be copied and used outside Bxtion. Revoking access cannot recall copies. Rotate the secret to invalidate them.{{- end -}}
{{- define "approver" -}}{{if .AutoApproved}}Auto-Approved{{else if .AutoIntentID}}Auto via <code><bdi>auto:{{.AutoIntentID}}</bdi></code>{{if .AutoDecider}} (<bdi>{{.AutoDecider}}</bdi>{{if .AutoModel}} / <bdi>{{.AutoModel}}</bdi>{{end}}{{if .AutoConfidence}}, confidence {{.AutoConfidence}}{{end}}){{end}}{{else}}Approved by {{if .ApproverName}}<bdi title="{{.Approver}}">{{.ApproverName}}</bdi>{{else}}<code><bdi>{{.Approver}}</bdi></code>{{end}}{{end}}{{- end -}}
{{- define "grantRowMeta" -}}{{if .ShowApprover}}{{template "approver" .Grant}}{{if .Grant.LastUsedAt}} · {{end}}{{end}}{{if .Grant.LastUsedAt}}Last used {{.Grant.LastUsedAt}}{{end}}{{- end -}}
{{- define "revokeButton" -}}
<form class="revoke-form" method="post" action="/revoke/grant"><input type="hidden" name="csrf_token" value="{{.CSRFToken}}"><input type="hidden" name="authority_id" value="{{.Grant.AuthorityID}}"><input type="hidden" name="grant_id" value="{{.Grant.GrantID}}"><button class="revoke-x" type="submit" aria-label="{{.Grant.RevokeLabel}}" title="{{.Grant.RevokeLabel}}">{{revokeIcon}}</button></form>
{{- end -}}
{{- define "badgeRevokeButton" -}}
<form class="revoke-form" method="post" action="/revoke/grant"><input type="hidden" name="csrf_token" value="{{.CSRFToken}}"><input type="hidden" name="authority_id" value="{{.Grant.AuthorityID}}"><input type="hidden" name="grant_id" value="{{.Grant.GrantID}}"><button class="badge-revoke" type="submit" aria-label="{{.Grant.RevokeLabel}}" title="{{.Grant.RevokeLabel}}">{{revokeIcon}}</button></form>
{{- end -}}
{{- define "termAside" -}}
<div class="row-aside">
  {{if .ShowMeta}}<span class="row-meta">{{template "grantRowMeta" .Meta}}</span>{{end}}
  {{if .ShowTerm}}
  <div class="aside-term">
    {{template "lifetime" .Term.Lifetime}}
    {{if .Term.ExpiresAt}}<span class="term">Expires {{.Term.ExpiresAt}}{{if .Term.EndsBy}}, no later than {{.Term.EndsBy}}{{end}}</span>{{else if .Term.Lifetime.Note}}<span class="term">{{.Term.Lifetime.Note}}</span>{{end}}
  </div>
  {{end}}
  {{if and .Grant .Grant.CanRevoke}}{{template "revokeButton" .}}{{end}}
</div>
{{- end -}}
{{- define "repoSubtarget" -}}
<li class="repo-branch{{if .Aside.HasContent}} has-aside{{end}}"{{if and .Aside.Grant .Aside.Grant.CanRevoke}} data-swipe-revoke="{{.Aside.Grant.RevokeText}}"{{end}}>
  <div class="branch-main">
    <div class="branch-line">
      <code class="branch-name"><bdi>{{.Row.Target}}</bdi></code>
      {{range .Row.Rights}}<span class="right-badge {{.Class}}">{{.Label}}</span>{{end}}
      {{if and .Row.DefaultBranch.IsDefault (not .Row.DefaultBranchPattern)}}<span class="pill danger">Dangerous: Default Branch</span>{{else if .Row.Dangerous}}<span class="pill danger">Dangerous</span>{{end}}
    </div>
    {{if and .Row.DefaultBranch.IsDefault .Row.DefaultBranchPattern}}<span class="term danger-text">Pattern can match the default branch{{if .Row.DefaultBranchName}} (<code>{{.Row.DefaultBranchName}}</code>){{end}}.</span>{{else if .Row.DefaultBranch.IsUnchecked}}<span class="term warning-text">Default branch: couldn't check</span>{{else if .Row.DefaultBranch.IsNotDefault}}<span class="term">Not the default branch</span>{{end}}
    {{if .Row.BranchOwner}}<span class="term danger-text">Branch belongs to agent <code><bdi>{{.Row.BranchOwner}}</bdi></code>.</span>{{end}}
    {{if .Row.AllowDelete}}<span class="term danger-text">{{if .Row.IsTag}}Allows deleting matching tags.{{else}}Allows deleting matching branches.{{end}}</span>{{end}}
    {{if .Row.AllowUpdate}}<span class="term danger-text">Allows overwriting existing tags.</span>{{end}}
    {{if .Row.EscapedTarget}}<span class="term">Escaped Target <code>{{.Row.EscapedTarget}}</code></span>{{end}}
    {{if .Row.Extension}}<span class="term">Extends existing grant</span>{{end}}
  </div>
  {{if .Aside.HasContent}}{{template "termAside" .Aside}}{{end}}
</li>
{{- end -}}
{{- define "permissionWarning" -}}
<span class="term{{if .Class}} {{.Class}}{{end}}">{{.Prefix}}{{if .Code}}<code>{{if .CodeBdi}}<bdi>{{.Code}}</bdi>{{else}}{{.Code}}{{end}}</code>{{end}}{{if .Bold}}<strong{{if .BoldClass}} class="{{.BoldClass}}"{{end}}>{{.Bold}}</strong>{{end}}{{.Suffix}}</span>
{{- end -}}
{{- define "capabilityWarning" -}}
<span class="term{{if .Class}} {{.Class}}{{end}}">{{if .Target}}<code><bdi>{{.Target}}</bdi></code>: {{end}}{{.Prefix}}{{if .Code}}<code>{{if .CodeBdi}}<bdi>{{.Code}}</bdi>{{else}}{{.Code}}{{end}}</code>{{end}}{{if .Bold}}<strong{{if .BoldClass}} class="{{.BoldClass}}"{{end}}>{{.Bold}}</strong>{{end}}{{.Suffix}}</span>
{{- end -}}
{{- define "permission" -}}
<div class="permission-heading">{{icon .IconKind}}<strong>{{.Action}}</strong>{{if .Raw}}{{if .WarningTipID}} <span class="pill-tip"><span class="pill danger" tabindex="0" aria-describedby="{{.WarningTipID}}">Unsafe</span><span class="tip-body" role="tooltip" id="{{.WarningTipID}}">{{template "rawSecretWarning"}}</span></span>{{else}} <span class="pill danger">Unsafe</span>{{end}}{{else if .GitHubToken}} {{if .WarningTipID}}<span class="pill-tip"><span class="pill danger" tabindex="0" aria-describedby="{{.WarningTipID}}">Dangerous</span><span class="tip-body" role="tooltip" id="{{.WarningTipID}}">{{.GitHubTokenWarning}}</span></span>{{else}}<span class="pill danger">Dangerous</span>{{end}}{{else if .Dangerous}} <span class="pill danger">Dangerous</span>{{end}}</div>
{{if .Target}}<code class="target"><bdi>{{.Target}}</bdi></code>{{end}}
{{if .EscapedTarget}}<span class="term">Escaped Target <code>{{.EscapedTarget}}</code></span>{{end}}
{{if .DefaultBranch.IsNotDefault}}<span class="term">Not the default branch</span>{{end}}
{{if and .RepoID (not .HideVerifiedID)}}
<span class="term">Repository ID {{.RepoID}} (verified when requested)</span>
{{end}}
{{if and .CloudflareResource (not .HideVerifiedID)}}
<span class="term">{{.EvidenceKind}} ID <code>{{.CloudflareResource}}</code> (verified when requested)</span>
{{end}}
{{if .AllowedIPs}}
<span class="term">{{if .ReportedIP}}Configured IP Ceiling{{else}}Allowed IPs{{end}} <code>{{.AllowedIPs}}</code></span>
{{else if and .IPRestricted (not .ReportedIP)}}
<span class="term">Credentials are IP-restricted.</span>
{{end}}
{{$hasTip := ne .WarningTipID ""}}
{{range .Warnings}}{{if not (and $hasTip .SkipWithTip)}}{{template "permissionWarning" .}}{{end}}{{end}}
{{if and (not .StoredGone) .StoredBy}}
<span class="term">Stored by agent <code><bdi>{{.StoredBy}}</bdi></code></span>
{{if .StoredDescription}}<span class="term">Description from <code><bdi>{{.StoredBy}}</bdi></code> (not checked): <q><bdi>{{.StoredDescription}}</bdi></q></span>{{else}}<span class="term">No description given.</span>{{end}}
{{end}}
{{if .Scope}}
<div class="term">Restricted To
  <ul class="scope">{{range .Scope}}<li><code>{{.}}</code></li>{{end}}</ul>
</div>
{{else if .Scoped}}
<span class="term">The requested labels do not match any resources allowed by this grant.</span>
{{end}}
{{if .Extension}}<span class="term">Extends existing grant{{if .RemainingRedemptions}} ({{.RemainingRedemptions}} remaining){{end}}</span>{{end}}
{{- end -}}
{{- define "capabilityGroup" -}}
<li class="permission-row capability-group">
  <div class="permission-main">
    <div class="permission-heading">{{icon "generic"}}<strong><bdi>{{.Name}}</bdi></strong>{{if .Target}} <code class="target"><bdi>{{.Target}}</bdi></code>{{end}}{{if .Partial}} <span class="pill warning">Partial</span>{{end}}</div>
    {{if .Description}}<span class="term capability-description"><bdi>{{.Description}}</bdi></span>{{end}}
    {{with .SharedTerm}}
    <div class="shared-lifetime">
      {{template "lifetime" .Lifetime}}
      {{if .Lifetime.Note}}<span class="term-inline">{{.Lifetime.Note}}</span>{{end}}
    </div>
    {{end}}
    {{if .Term}}<span class="term">{{.Term}}</span>{{end}}
    {{range .Warnings}}{{template "capabilityWarning" .}}{{end}}
    {{range .Ended}}<span class="term warning-text">Ended: <code><bdi>{{.}}</bdi></code></span>{{end}}
    <details class="capability-details">
      <summary>Show permissions</summary>
      {{template "permissionList" .List}}
    </details>
  </div>
</li>
{{- end -}}
{{- define "permissionList" -}}
{{$list := .}}
<ul class="{{.CardClass}}">
  {{range .Capabilities}}{{template "capabilityGroup" .}}{{end}}
  {{range .Entries}}
  {{if .Repo}}
  {{$repo := .Repo}}
  <li class="permission-row permission-group{{if $repo.Unverified}} blocked{{end}}">
    <div class="repo-heading">
      <div class="repo-title">{{icon "github"}}<strong>GitHub</strong> <code><bdi>{{$repo.Name}}</bdi></code>{{if and $repo.ShowRepoID $repo.RepoID}} <span class="term-inline">(ID {{$repo.RepoID}})</span>{{end}}</div>
      {{if $repo.Unverified}}
      <span class="term danger-text">{{if $repo.RepoProblem}}{{$repo.RepoProblem}}{{else}}Repository identity could not be verified.{{end}}</span>
      {{end}}
    </div>
    {{if $repo.RepoRights}}
    <ul class="repo-rights {{if $repo.DetailedRepoRights}}detailed{{else}}compact{{end}}">
      {{range $repo.RepoRights}}
      {{$aside := $list.RowAside .Term .Grant}}
      {{if $repo.DetailedRepoRights}}
      <li{{if $aside.HasContent}} class="has-aside"{{end}}{{if and $aside.Grant $aside.Grant.CanRevoke}} data-swipe-revoke="{{$aside.Grant.RevokeText}}"{{end}}>
        <div class="repo-right-main">
          <div class="repo-right-line">
            <span class="right-badge {{.Badge.Class}}">{{.Badge.Label}}</span>{{if .Dangerous}} <span class="pill danger">Dangerous</span>{{end}}
          </div>
          {{if .CanApprovePR}}<span class="term warning-text">Can approve pull requests.</span>{{end}}
          {{if .EscapedTarget}}<span class="term">Escaped Target <code>{{.EscapedTarget}}</code></span>{{end}}
          {{if .Extension}}<span class="term">Extends existing grant</span>{{end}}
        </div>
        {{if $aside.HasContent}}{{template "termAside" $aside}}{{end}}
      </li>
      {{else}}
      <li class="repo-right-chip"{{if and .Grant .Grant.CanRevoke}} data-swipe-revoke="{{.Grant.RevokeText}}"{{end}}>
        {{if and .Grant .Grant.CanRevoke}}
        <div class="right-badge {{.Badge.Class}} has-revoke"><span>{{.Badge.Label}}</span>{{template "badgeRevokeButton" ($list.Revoke .Grant)}}</div>
        {{else}}
        <span class="right-badge {{.Badge.Class}}">{{.Badge.Label}}</span>
        {{end}}
      </li>
      {{end}}
      {{end}}
    </ul>
    {{end}}
    {{if $repo.WriteBranches}}
    <div class="repo-sublist">
      <h3 class="repo-sublist-heading">Write</h3>
      <ul class="repo-branches">
        {{range $repo.WriteBranches}}{{template "repoSubtarget" ($list.Subtarget .)}}{{end}}
      </ul>
    </div>
    {{end}}
    {{if $repo.BranchPermissions}}
    <div class="repo-sublist">
      <h3 class="repo-sublist-heading">Branch Permissions</h3>
      <ul class="repo-branches">
        {{range $repo.BranchPermissions}}{{template "repoSubtarget" ($list.Subtarget .)}}{{end}}
      </ul>
    </div>
    {{end}}
    {{if $repo.PullRequests}}
    <div class="repo-sublist">
      <h3 class="repo-sublist-heading">Pull Requests</h3>
      <ul class="repo-branches">
        {{range $repo.PullRequests}}{{template "repoSubtarget" ($list.Subtarget .)}}{{end}}
      </ul>
    </div>
    {{end}}
  </li>
  {{else}}
  {{$aside := $list.RowAside .Row.Term .Row.Grant}}
  <li class="permission-row{{if .Row.Unverified}} blocked{{end}}{{if $aside.HasContent}} has-aside{{end}}"{{if and $aside.Grant $aside.Grant.CanRevoke}} data-swipe-revoke="{{$aside.Grant.RevokeText}}"{{end}}>
    <div class="permission-main">
      {{template "permission" .Row}}
    </div>
    {{if $aside.HasContent}}{{template "termAside" $aside}}{{end}}
  </li>
  {{end}}
  {{end}}
</ul>
{{- end -}}
`

const loginPageHTML = `
{{template "head" .}}
<main class="login card">
  <h1>Bxtion</h1>
  <p class="muted">{{.Host}}{{if .Instance}} · {{.Instance}}{{end}}</p>
  <p>{{.Prompt}}</p>
  {{if .Error}}<p class="notice danger" role="alert">{{.Error}}</p>{{end}}
  <form method="post" action="/login">
    {{template "csrf" .}}
    <input type="hidden" name="next" value="{{.Next}}">
    <button class="button primary full" type="submit">Sign In</button>
  </form>
</main>
</body>
</html>
`

const unlockPageHTML = `
{{template "head" .}}
{{template "bar" .}}
<main class="wrap narrow">
  <div class="page-heading"><h1>{{.Title}}</h1><span class="pill warning">Locked</span></div>
  {{if .Error}}<p class="notice danger" role="alert">{{.Error}}</p>{{end}}
  <div class="card panel">
    {{with .Plan}}
    {{if gt (len .Groups) 1}}
    <h2>Key Groups ({{$.GroupsReady}} of {{.Threshold}} Required)</h2>
    <ul class="key-groups">
      {{range .Groups}}
      <li>Group {{.Index}} · {{if .Satisfied}}Ready{{else}}<span class="pill warning">Key Missing</span>{{end}}</li>
      {{end}}
    </ul>
    {{end}}
    {{end}}
    <form method="post" action="/unlock">
      {{template "csrf" .}}
      {{if and .ShowPassphrase .ShowAgeKey}}
      <p class="muted unlock-hint">Enter the credentials required for the missing key groups.</p>
      {{end}}
      {{if .ShowPassphrase}}
      <label for="passphrase">Passphrase</label>
      <input class="field" id="passphrase" name="passphrase" type="password" autocomplete="current-password">
      {{end}}
      {{if .ShowAgeKey}}
      <label for="age_key">Age Secret Key</label>
      <input class="field mono" id="age_key" name="age_key" type="password" autocomplete="off">
      {{end}}
      <button class="button primary full" type="submit">Unlock</button>
    </form>
  </div>
</main>
</body>
</html>
`

const approvePageHTML = `
{{template "head" .}}
{{template "bar" .}}
<main class="wrap review"{{if .CloseTab}} data-close-tab{{end}}>
  <div class="page-heading{{if eq .View.State "approved"}} approved{{end}}">
    <h1>{{.Title}}</h1>
    {{if eq .View.State "pending"}}
    <span class="{{if soon .View.ExpiresIn}}warning-text{{else}}muted{{end}}"{{if .HasRemaining}} data-remaining-seconds="{{.RemainingSeconds}}"{{if .RefreshURL}} data-refresh-url="{{.RefreshURL}}"{{end}}{{end}}>Request expires in <time class="countdown-clock"{{if .ExpiresAt}} datetime="{{.ExpiresAt}}"{{end}}>{{remaining .View.ExpiresIn}}</time></span>
    {{end}}
  </div>
  {{if .Notice}}<p class="notice {{.NoticeClass}}" role="alert">{{.Notice}}</p>{{end}}
  {{if eq .View.State "approved"}}
  <p class="notice success">{{if .CloseTab}}Approved. You can close this tab. {{end}}{{if and .Intent (or .Permissions.Entries .Permissions.Capabilities)}}{{if .View.ApprovedGrantsActive}}This intent and these grants are active.{{else}}This intent and grants were approved.{{end}}{{else if .Intent}}{{if .View.ApprovedGrantsActive}}This intent is active.{{else}}This intent was approved.{{end}}{{else}}{{if .View.ApprovedGrantsActive}}These grants are active.{{else}}Grants were created for the permissions below.{{end}}{{end}}{{if .CanViewSessions}} <a href="/">View active agents</a>{{end}}</p>
  {{else if eq .View.State "declined"}}
  <p class="notice">{{if .CloseTab}}Declined. You can close this tab. {{end}}{{if and .Intent (or .Permissions.Entries .Permissions.Capabilities)}}No intent or grants were created.{{else if .Intent}}No intent was activated.{{else}}No grants were created for the permissions below.{{end}}</p>
  {{else if eq .View.State "expired"}}
  <p class="notice">Ask the agent to submit a new request if access is still needed.</p>
  {{else if eq .View.State "canceled"}}
  <p class="notice">The agent canceled the request before approval.</p>
  {{end}}

  <section class="card panel agent-summary" aria-labelledby="requesting-agent">
    <h2 id="requesting-agent">Requesting Agent</h2>
    <p class="identity-name"><strong><code><bdi>{{.View.Identity.Name}}</bdi></code></strong>{{if .View.Identity.Client}} <span class="muted">· Client <bdi>{{.View.Identity.Client}}</bdi></span>{{end}}</p>
  </section>

  {{if .Intent}}
  {{with .Intent}}
  <section class="card panel" aria-labelledby="intent-heading">
    <div class="section-heading">
      <h2 id="intent-heading">{{if .ReplacesIntentID}}Replace Intent{{else}}Intent{{end}}</h2>
      <span class="muted">{{.LineCount}} {{if eq .LineCount 1}}line{{else}}lines{{end}} · {{.ByteCount}} {{if eq .ByteCount 1}}byte{{else}}bytes{{end}}</span>
    </div>
    {{if .ReplacesIntentID}}
    <p class="muted">Replaces active intent <code>{{.ReplacesIntentID}}</code>. Approving ends the current intent and starts this intent with a fresh lifetime and empty decision cache.</p>
    <div class="intent-compare">
      <div class="intent-compare-pane">
        <h3>Current Intent</h3>
        <pre class="intent-text intent-diff">{{range .CurrentLines}}<span class="diff-line diff-{{.Kind}}"><span class="diff-prefix" aria-hidden="true">{{.Prefix}}</span><bdi>{{.Text}}</bdi></span>{{end}}</pre>
      </div>
      <div class="intent-compare-pane">
        <h3>Proposed Intent</h3>
        <pre class="intent-text intent-diff">{{range .ProposedLines}}<span class="diff-line diff-{{.Kind}}"><span class="diff-prefix" aria-hidden="true">{{.Prefix}}</span><bdi>{{.Text}}</bdi></span>{{end}}</pre>
      </div>
    </div>
    {{else}}
    <pre class="intent-text"><bdi>{{.Text}}</bdi></pre>
    {{end}}
    <dl class="identity-details">
      <div><dt>Intent ID</dt><dd><code>{{.IntentID}}</code></dd></div>
      {{if .ReplacesIntentID}}<div><dt>Replaces</dt><dd><code>{{.ReplacesIntentID}}</code></dd></div>{{end}}
      <div><dt>Lifetime</dt><dd><div class="shared-lifetime">{{template "lifetime" .Term.Lifetime}}{{if .Term.Lifetime.Note}}<span class="term-inline">{{.Term.Lifetime.Note}}</span>{{end}}</div></dd></div>
    </dl>
  </section>
  {{end}}
  {{end}}
  {{if or .Permissions.Entries .Permissions.Capabilities}}
  <section aria-labelledby="requested-permissions">
    <div class="section-heading">
      <h2 id="requested-permissions">Requested Permissions</h2>
      {{with .Permissions.SharedTerm}}
      <div class="shared-lifetime">
        {{template "lifetime" .Lifetime}}
        {{if .Lifetime.Note}}<span class="term-inline">{{.Lifetime.Note}}</span>{{end}}
      </div>
      {{end}}
    </div>
    {{template "permissionList" .Permissions}}
  </section>
  {{end}}

  {{if eq .View.State "pending"}}
    {{if not .AllVerified}}
    <p class="notice warning">Approval is blocked because a target could not be verified. Decline or ask the agent to retry.</p>
    {{end}}
    {{if .CanDecide}}
    <div class="decision-actions">
      <form method="post" action="/approve/{{.View.RequestID}}/decline">
        {{template "csrf" .}}
        <input type="hidden" name="request_nonce" value="{{.View.RequestNonce}}">
        <button class="button decline full" type="submit">Decline</button>
      </form>
      {{if .AllVerified}}
      <form method="post" action="/approve/{{.View.RequestID}}/continue">
        {{template "csrf" .}}
        <input type="hidden" name="approval_terms" value="{{.View.Terms}}">
        <input type="hidden" name="request_nonce" value="{{.View.RequestNonce}}">
        <button class="button primary full" type="submit">Approve</button>
      </form>
      {{end}}
    </div>
    {{end}}
  {{end}}
</main>
</body>
</html>
`

const sessionsPageHTML = `
{{template "head" .}}
{{template "bar" .}}
<main class="wrap">
  {{if .Snapshot.Reload.Error}}
  <div class="notice danger" role="alert">
    <p>Config reload failed at {{date .Snapshot.Reload.At}}. The previous configuration is still in use.</p>
    <p>{{.Snapshot.Reload.Error}}</p>
  </div>
  {{end}}
  {{if or .Snapshot.AuditDropped .Snapshot.AuditWriteErrors}}
  <div class="notice danger" role="alert">
    <p>Audit log delivery degraded: {{if .Snapshot.AuditDropped}}{{.Snapshot.AuditDropped}} dropped{{end}}{{if and .Snapshot.AuditDropped .Snapshot.AuditWriteErrors}}, {{end}}{{if .Snapshot.AuditWriteErrors}}{{.Snapshot.AuditWriteErrors}} write errors{{end}}.</p>
  </div>
  {{end}}
  <div class="page-heading">
    <h1>{{.Title}}{{if .Agents}} <span class="muted count">({{len .Agents}})</span>{{end}}</h1>
    {{if and .CanRevokeAll .Agents}}
    <form method="post" action="/revoke/all">
      {{template "csrf" .}}
      <button class="button decline" type="submit">Revoke All</button>
    </form>
    {{end}}
  </div>
  {{if .Agents}}
  {{if .CanRevokeAll}}<p class="muted">Ending current access revokes grants (including grants on stored secrets) and SSH access, and closes pending requests. Stored secrets and enrollment certificates stay; delete secrets on the <a href="/secrets">Stored Secrets</a> page.</p>{{end}}
  {{else}}
  <p class="muted">No agents currently have active access or pending requests.</p>
  {{end}}
  {{range .Agents}}
  <details class="card agent">
    <summary class="agent-summary-line">
      <span class="agent-summary-id">
        <strong class="agent-name"><code><bdi>{{.Identity.Name}}</bdi></code></strong>{{if .Identity.Client}} <span class="muted">· <bdi>{{.Identity.Client}}</bdi></span>{{end}}{{range .RiskMarkers}} <span class="pill danger">{{.}}</span>{{end}}
      </span>
      <span class="agent-summary-meta muted">
        <span>{{.Summary}}</span>
        {{- with .Permissions.SharedApprover}}<span class="sep" aria-hidden="true">·</span><span>{{template "approver" .}}</span>{{end -}}
        {{- with .Permissions.SharedTerm}}<span class="sep" aria-hidden="true">·</span><span class="summary-term">{{template "lifetime" .Lifetime}}{{if .ExpiresAt}}<span>Expires {{.ExpiresAt}}{{if .EndsBy}}, no later than {{.EndsBy}}{{end}}</span>{{else if .Lifetime.Note}}<span>{{.Lifetime.Note}}</span>{{end}}</span>{{end -}}
        {{- if and (not .Permissions.SharedTerm) .ExpirySummary}}<span class="sep" aria-hidden="true">·</span><span>{{.ExpirySummary}}</span>{{end -}}
      </span>
    </summary>
    <div class="agent-body">
      {{if .ActiveIntents}}
      <div class="agent-intents">
        <h3 class="repo-sublist-heading">Active Intents</h3>
        <ul class="intent-list">
          {{range .ActiveIntents}}
          <li class="intent-item">
            <div class="intent-item-head">
              <code><bdi>{{.ID}}</bdi></code>
              {{template "lifetime" .Term.Lifetime}}
              <span class="term">Approved by <code><bdi>{{.ApprovedBy}}</bdi></code> · Expires {{.ExpiresAt}}{{if .Term.EndsBy}}, no later than {{.Term.EndsBy}}{{end}} · {{count .CachedDecisions "cached decision" "cached decisions"}}</span>
            </div>
            <details class="capability-details">
              <summary>Show intent text</summary>
              <pre class="intent-text"><bdi>{{.Text}}</bdi></pre>
            </details>
            {{if .CanManage}}
            <div class="intent-actions">
              {{if gt .CachedDecisions 0}}
              <form method="post" action="/intents/clear-cache">
                {{template "csrf" $}}
                <input type="hidden" name="authority_id" value="{{.AuthorityID}}">
                <input type="hidden" name="intent_id" value="{{.ID}}">
                <button class="button-compact" type="submit">Clear Cache</button>
              </form>
              {{end}}
              <form method="post" action="/revoke/intent">
                {{template "csrf" $}}
                <input type="hidden" name="authority_id" value="{{.AuthorityID}}">
                <input type="hidden" name="intent_id" value="{{.ID}}">
                <button class="button-compact decline" type="submit">Revoke Intent</button>
              </form>
            </div>
            {{end}}
          </li>
          {{end}}
        </ul>
      </div>
      {{end}}
      {{if or .Permissions.Entries .Permissions.Capabilities}}
      {{template "permissionList" .Permissions}}
      {{else}}
      <p class="agent-empty muted">No active grants.</p>
      {{end}}
      {{if or .HasDetails $.CanRevokeAll}}
      <div class="agent-footer">
        {{if .HasDetails}}
        <details class="agent-details">
          <summary>Details</summary>
          {{template "identityDetails" .}}
        </details>
        {{end}}
        {{if $.CanRevokeAll}}
        <form class="agent-end-form" method="post" action="/revoke/identity">
          {{template "csrf" $}}
          <input type="hidden" name="principal_id" value="{{.PrincipalID}}">
          <button class="button-compact decline agent-end-button" type="submit" aria-label="End Current Access for {{.Identity.Name}}">End Current Access</button>
        </form>
        {{end}}
      </div>
      {{end}}
    </div>
  </details>
  {{end}}

  {{with .Snapshot}}
  {{if or .Clients .Credentials .Secrets .Boxes}}
  <details class="inventory">
    <summary>Configured Resources ({{count (len .Clients) "client" "clients"}}, {{count (len .Credentials) "credential" "credentials"}}, {{count (len .Secrets) "secret" "secrets"}}, {{count (len .Boxes) "box" "boxes"}})</summary>
    {{if .Clients}}
    <table>
      <caption>Clients</caption>
      <thead><tr><th scope="col">Name</th><th scope="col">Bootstrap Token SHA-256</th></tr></thead>
      <tbody>{{range .Clients}}<tr><th scope="row">{{.Name}}</th><td><code>{{.TokenHash}}</code></td></tr>{{end}}</tbody>
    </table>
    {{end}}
    {{if .Credentials}}
    <table>
      <caption>Credentials</caption>
      <thead><tr><th scope="col">Name</th><th scope="col">Loaded</th><th scope="col">Fingerprint</th></tr></thead>
      <tbody>{{range .Credentials}}<tr><th scope="row">{{.Name}}</th><td>{{.Type}} · {{date .LoadedAt}}</td><td><code>{{.Fingerprint}}</code></td></tr>{{end}}</tbody>
    </table>
    {{end}}
    {{if .Secrets}}
    <table>
      <caption>Secrets</caption>
      <thead><tr><th scope="col">Name</th><th scope="col">Delivery</th></tr></thead>
      <tbody>{{range .Secrets}}<tr><th scope="row">{{.Name}}</th><td>
        {{if .Raw}}{{if .Destinations}}<span class="term">Raw delivery enabled</span>{{else}}Raw delivery only{{end}}{{end}}
        {{range .Destinations}}<code class="target">{{.}}</code>{{end}}
      </td></tr>{{end}}</tbody>
    </table>
    {{end}}
    {{if .Boxes}}
    <table>
      <caption>Boxes</caption>
      <thead><tr><th scope="col">Name</th><th scope="col">Host</th><th scope="col">Accounts</th></tr></thead>
      <tbody>{{range .Boxes}}<tr><th scope="row">{{.Name}}</th><td><code>{{.Host}}</code></td><td>{{range .Accounts}}<code class="target">{{.}}</code>{{end}}</td></tr>{{end}}</tbody>
    </table>
    {{end}}
  </details>
  {{end}}
  {{end}}
</main>
</body>
</html>
`

const logPageHTML = `
{{template "head" .}}
{{template "bar" .}}
<main class="wrap">
  <div class="page-heading"><h1>{{.Title}}</h1><span class="muted">Newest First · UTC</span></div>
  {{if .Logs}}
  <ol class="card log">
    {{range .Logs}}
    <li>
      <time>{{date .Time}}</time>
      <div>
        <strong{{with levelClass .Level}} class="{{.}}"{{end}}>{{eventLabel .Message}}</strong>
        {{with .Attrs}}<dl class="log-attributes">{{range .}}<div><dt>{{eventLabel .Key}}</dt><dd>{{if .Name}}<bdi title="{{.Value}}">{{.Name}}</bdi>{{else if .Person}}<code><bdi>{{.Value}}</bdi></code>{{else}}<bdi>{{logValue .Attr}}</bdi>{{end}}</dd></div>{{end}}</dl>{{end}}
      </div>
    </li>
    {{end}}
  </ol>
  {{else}}
  <p class="muted">No events recorded yet.</p>
  {{end}}
</main>
</body>
</html>
`

const storedPageHTML = `
{{template "head" .}}
{{template "bar" .}}
<main class="wrap">
  <div class="page-heading"><h1>{{.Title}}{{if .Owners}} <span class="muted count">({{.Count}})</span>{{end}}</h1><span class="muted">UTC</span></div>
  {{if .Owners}}
  <p class="muted">Values are never shown. Descriptions are written by the agent that stored the secret and are not checked. Agents use a secret only under a grant on it; deleting a secret ends every grant on it.</p>
  {{else}}
  <p class="muted">No stored secrets.</p>
  {{end}}
  {{range .Owners}}
  <section class="card stored-owner" aria-label="Stored by {{.Agent}}">
    <div class="stored-owner-heading">
      <h2>Stored by <code><bdi>{{.Agent}}</bdi></code>{{if .Client}} <span class="muted">· <bdi>{{.Client}}</bdi></span>{{end}} <span class="muted count">({{len .Secrets}})</span></h2>
      {{if $.CanDelete}}
      <form method="post" action="/secrets/delete">
        {{template "csrf" $}}
        <input type="hidden" name="creator_id" value="{{.CreatorID}}">
        <button class="button-compact decline" type="submit" aria-label="Delete all secrets stored by {{.Agent}}">Delete All</button>
      </form>
      {{end}}
    </div>
    <ol class="stored">
      {{range .Secrets}}
      <li>
        <div>
          <code class="target"><bdi>{{.Ref}}</bdi></code>
          {{if .Description}}<span class="term">Description from <code><bdi>{{.StoredBy}}</bdi></code> (not checked): <q><bdi>{{.Description}}</bdi></q></span>{{else}}<span class="term muted">No description</span>{{end}}
          <dl class="log-attributes">
            <div><dt>Stored</dt><dd>{{.Stored}}</dd></div>
            <div><dt>Last Used</dt><dd>{{.LastUsed}}</dd></div>
            <div><dt>Size</dt><dd>{{.Size}}</dd></div>
          </dl>
          {{if .Grants}}
          <ul class="stored-grants">
            {{range .Grants}}<li><code><bdi>{{.Agent}}</bdi></code> {{.Action}} · {{.Term}}</li>{{end}}
          </ul>
          {{else}}
          <span class="term">No agent holds a grant on it.</span>
          {{end}}
        </div>
        {{if $.CanDelete}}
        <form method="post" action="/secrets/delete">
          {{template "csrf" $}}
          <input type="hidden" name="creator_id" value="{{.CreatorID}}">
          <input type="hidden" name="ref" value="{{.Ref}}">
          <button class="button-compact decline" type="submit" aria-label="Delete {{.Ref}}">Delete</button>
        </form>
        {{end}}
      </li>
      {{end}}
    </ol>
  </section>
  {{end}}
</main>
</body>
</html>
`

const errorPageHTML = `
{{template "head" .}}
{{template "bar" .}}
<main class="wrap review">
  <h1>{{.Title}}</h1>
  {{if .Message}}<p>{{.Message}}</p>{{end}}
  {{if not .Actor}}<p><a href="/login">Sign In</a></p>{{end}}
</main>
</body>
</html>
`

// formatRemaining renders the time left on a pending request, rounded up:
// seconds under a minute, minutes under an hour, otherwise hours and
// minutes (the approval window can be a day or longer).
func formatRemaining(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%d s", (d+time.Second-1)/time.Second)
	}
	minutes := int64((d + time.Minute - 1) / time.Minute)
	if minutes < 60 {
		return fmt.Sprintf("%d min", minutes)
	}
	h, m := minutes/60, minutes%60
	if m == 0 {
		return fmt.Sprintf("%d h", h)
	}
	return fmt.Sprintf("%d h %d min", h, m)
}
