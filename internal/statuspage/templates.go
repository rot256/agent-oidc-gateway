package statuspage

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"html/template"
	"strings"
	"time"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/resources"
)

//go:generate go run ./ts/gen.go

//go:embed style.css
var statusCSS string

//go:embed countdown.js
var countdownJS []byte

//go:embed swipe-revoke.js
var swipeRevokeJS []byte

// favicon.ico and apple-touch-icon.png are rasterized from resources/baxter.svg.
//
//go:embed favicon.ico
var faviconICO []byte

//go:embed apple-touch-icon.png
var appleTouchIconPNG []byte

//go:embed fonts/*
var fontAssets embed.FS

//go:embed rename.js
var renameJS []byte

//go:embed log.js
var logJS []byte

//go:embed local-time.js
var localTimeJS []byte

func init() {
	files, err := fontAssets.ReadDir("fonts")
	if err != nil {
		panic(err)
	}
	for _, f := range files {
		path := "fonts/" + f.Name()
		body, err := fontAssets.ReadFile(path)
		if err != nil {
			panic(err)
		}
		mime := "font/woff2"
		if strings.HasSuffix(path, ".txt") {
			mime = "text/plain; charset=utf-8"
		}
		staticAssets["/static/"+path] = staticAsset{mime, body}
	}
}

type staticAsset struct {
	contentType string
	body        []byte
}

// A standalone SVG in a picture or favicon cannot inherit CSS variables.
// Tint the embedded artwork using the bar's foreground and background.
func themeIcon(icon []byte, black, white string) []byte {
	return []byte(strings.NewReplacer(`"#000"`, `"`+black+`"`, `"#fff"`, `"`+white+`"`).Replace(string(icon)))
}

// staticAssets are served without a session, like the sign-in page.
var staticAssets = map[string]staticAsset{
	"/static/rename.js":         {"text/javascript; charset=utf-8", renameJS},
	"/static/log.js":            {"text/javascript; charset=utf-8", logJS},
	"/static/local-time.js":     {"text/javascript; charset=utf-8", localTimeJS},
	"/static/style.css":         {"text/css; charset=utf-8", []byte(statusCSS)},
	"/static/countdown.js":      {"text/javascript; charset=utf-8", countdownJS},
	"/static/swipe-revoke.js":   {"text/javascript; charset=utf-8", swipeRevokeJS},
	"/static/icon.svg":          {"image/svg+xml", themeIcon(resources.LogoSVG, "#3c3c3c", "#fcfcfc")},
	"/static/icon-dark.svg":     {"image/svg+xml", themeIcon(resources.LogoDarkSVG, "#161616", "#e6e6e6")},
	"/static/approved.svg":      {"image/svg+xml", themeIcon(resources.ApprovedSVG, "#3c3c3c", "#fcfcfc")},
	"/static/approved-dark.svg": {"image/svg+xml", themeIcon(resources.ApprovedDarkSVG, "#161616", "#e6e6e6")},
	"/static/declined.svg":      {"image/svg+xml", themeIcon(resources.DeclinedSVG, "#3c3c3c", "#fcfcfc")},
	"/static/declined-dark.svg": {"image/svg+xml", themeIcon(resources.DeclinedDarkSVG, "#161616", "#e6e6e6")},
	"/favicon.ico":              {"image/x-icon", faviconICO},
	"/apple-touch-icon.png":     {"image/png", appleTouchIconPNG},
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
		"date":  displayDate,
		"asset": func(path string) string { return path + "?v=" + assetVersion(staticAssets[path].body) },
		"logValue": func(attr auditlog.Attr) string {
			if t, err := time.Parse(time.RFC3339, attr.Value); err == nil {
				return displayDate(t)
			}
			return attr.Value
		},
		"remaining":  formatRemaining,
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
	"ci": "CI", "spki": "SPKI", "hcloud": "Hetzner", "cloudflare": "Cloudflare", "gateway": "Baxter",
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
		return "Baxter Access Revoked"
	case "auto_decision":
		return "Automatic Decision"
	case "intent_approved":
		return "Approval"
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
		return "Baxter Access Revocation Denied"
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
<html lang="en" class="theme-{{or .Theme "auto"}}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{.Title}} · Baxter</title>
  <link rel="icon" href="{{asset "/favicon.ico"}}" sizes="16x16 32x32 48x48">
  {{if ne .Theme "dark"}}<link rel="icon" href="{{asset "/static/icon.svg"}}" type="image/svg+xml">{{end}}
  {{if ne .Theme "light"}}<link rel="icon" href="{{asset "/static/icon-dark.svg"}}" type="image/svg+xml"{{if ne .Theme "dark"}} media="(prefers-color-scheme: dark)"{{end}}>{{end}}
  <link rel="apple-touch-icon" href="{{asset "/apple-touch-icon.png"}}">
  {{if .Navigation}}<script defer src="{{asset "/static/local-time.js"}}"></script>{{end}}
  <link rel="stylesheet" href="{{styleURL}}">
  {{if .Script}}<script defer src="{{.Script}}"></script>{{end}}
</head>
<body>
{{end}}
{{- define "csrf" -}}<input type="hidden" name="csrf_token" value="{{.CSRFToken}}">{{end}}
{{- define "logo" -}}
<picture>
 {{if ne .Theme "light"}}<source {{if ne .Theme "dark"}}media="(prefers-color-scheme: dark)" {{end}}srcset="{{asset "/static/icon-dark.svg"}}">{{end}}
 <img src="{{asset "/static/icon.svg"}}" alt="Baxter" width="32" height="32">
</picture>
{{- end -}}
{{- define "resultLogo" -}}
<picture>
 {{if ne .Theme "light"}}<source {{if ne .Theme "dark"}}media="(prefers-color-scheme: dark)" {{end}}srcset="{{asset (printf "/static/%s-dark.svg" .ResultIcon)}}">{{end}}
 <img src="{{asset (printf "/static/%s.svg" .ResultIcon)}}" alt="Baxter" width="96" height="96">
</picture>
{{- end -}}
{{- define "navigation" -}}
  {{if .CanViewSessions}}
  <nav aria-label="Baxter">
    <a href="/"{{if eq .Navigation "agents"}} aria-current="page"{{end}}>Agents</a>
    <a href="/secrets"{{if eq .Navigation "secrets"}} aria-current="page"{{end}}>Credentials</a>
    <a href="/log"{{if eq .Navigation "log"}} aria-current="page"{{end}}>Log</a>
  </nav>
  {{end}}
{{- end -}}
{{- define "accountActions" -}}
  {{if .CSRFToken}}
  <form class="theme-switch" aria-label="Theme" method="post" action="/theme">
  <button type="submit" name="theme" value="auto" aria-pressed="{{eq .Theme "auto"}}" aria-label="Auto theme" title="Auto"><svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="9"></circle><path d="M12 3a9 9 0 0 1 0 18z" fill="currentColor"></path></svg></button>
<button type="submit" name="theme" value="light" aria-pressed="{{eq .Theme "light"}}" aria-label="Light theme" title="Light"><svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="4"></circle><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"></path></svg></button>
<button type="submit" name="theme" value="dark" aria-pressed="{{eq .Theme "dark"}}" aria-label="Dark theme" title="Dark"><svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"></path></svg></button>
{{template "csrf" .}}<input type="hidden" name="next" value="{{.NextPath}}">
  {{if .Login}}<input type="hidden" name="login" value="1">{{end}}
  </form>{{end}}
  {{if .Actor}}
  <div class="account">
    <span><bdi title="{{.Principal}}">{{.Actor}}</bdi></span>
    <form method="post" action="/logout">
      {{template "csrf" .}}
      <button class="text-button" type="submit">Log Out</button>
    </form>
  </div>
  {{end}}
{{- end -}}
{{- define "bar" -}}
<header class="bar">
  <div class="wrap bar-inner">
    <div class="bar-start">
      <div class="brand">{{if .CanViewSessions}}<a href="/">{{template "logo" .}}</a>{{else}}{{template "logo" .}}{{end}}</div>
      {{template "navigation" .}}
    </div>
    {{template "accountActions" .}}
  </div>
  <details class="wrap mobile-menu">
    <summary>
      <span class="brand">
        {{if .ResultIcon}}{{template "resultLogo" .}}{{else}}{{template "logo" .}}{{end}}
        {{if .PendingApproval}}<span class="request-question" aria-hidden="true">?</span>{{end}}
      </span>
      <span class="sr-only">Menu</span>
      {{if .Actor}}<bdi title="{{.Principal}}">{{.Actor}}</bdi>{{end}}
    </summary>
    {{template "navigation" .}}
    <div class="menu-actions">{{template "accountActions" .}}</div>
  </details>
</header>
{{end}}
{{- define "identityDetails" -}}
<dl class="identity-details">
  {{if .Label.Name}}<div><dt>Agent ID</dt><dd><code><bdi>{{.Identity.Name}}</bdi></code></dd></div>{{end}}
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
{{- define "rawSecretWarning" -}}When the agent redeems this grant, its process receives the secret value. It can be copied and used outside Baxter. Revoking access cannot recall copies. Rotate the secret to invalidate them.{{- end -}}
{{- define "label" -}}
{{if .Editable}}<details class="rename"><summary class="rename-button" title="{{.ID}}" aria-label="Rename agent {{.ID}}">{{end}}
<strong class="agent-name"><code><bdi title="{{.ID}}">{{or .Name .ID}}</bdi></code></strong>
{{if .Editable}}
<svg class="pen" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M3 21l5-1L21 7l-4-4L4 16zM14 6l4 4"/></svg></summary>
<form method="post" class="rename-form" action="/agents/name">
{{template "csrf" .}}<input type="hidden" name="agent_id" value="{{.ID}}"><input type="hidden" name="next" value="{{.Next}}">
<input class="rename-input" name="name" title="{{.ID}}" value="{{or .Name .ID}}" placeholder="{{.ID}}" aria-label="Display name for {{.ID}}" autocomplete="off" enterkeyhint="done">
<noscript><small>Press Enter to save</small></noscript>
<small class="danger-text" role="alert"></small>
</form></details>{{end}}
{{- end -}}
{{- define "approver" -}}{{if .IntentAnchor}}<a href="#{{.IntentAnchor}}">Approved Intent</a>{{else if or .AutoApproved .AutoIntentID}}<span class="auto-approved">Auto-Approved</span>{{else}}Approved by {{if .ApproverName}}<bdi title="{{.Approver}}">{{.ApproverName}}</bdi>{{else}}<code><bdi>{{.Approver}}</bdi></code>{{end}}{{end}}{{- end -}}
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
      {{if and .Row.DefaultBranch.IsDefault (not .Row.DefaultBranchPattern)}}<span class="pill danger">Dangerous: Default Branch</span>{{else if .Row.Dangerous}}<span class="pill danger">Dangerous</span>{{else if .Row.OutsideAgentPrefix}}<span class="pill warning">Outside agent prefix</span>{{end}}
    </div>
    {{if and .Row.DefaultBranch.IsDefault .Row.DefaultBranchPattern}}<span class="term danger-text">Pattern can match the default branch{{if .Row.DefaultBranchName}} (<code>{{.Row.DefaultBranchName}}</code>){{end}}.</span>{{else if .Row.DefaultBranch.IsUnchecked}}<span class="term warning-text">Default branch: couldn't check</span>{{end}}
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
<span class="term">Stored by agent <code><bdi{{if .StoredLabel}} title="{{.StoredBy}}"{{end}}>{{or .StoredLabel .StoredBy}}</bdi></code></span>
{{if .StoredDescription}}<span class="term">Description from <code><bdi{{if .StoredLabel}} title="{{.StoredBy}}"{{end}}>{{or .StoredLabel .StoredBy}}</bdi></code> (not checked): <q><bdi>{{.StoredDescription}}</bdi></q></span>{{else}}<span class="term">No description given.</span>{{end}}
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
{{$canApprovePR := false}}
<ul class="{{.CardClass}}">
  {{range .Capabilities}}{{template "capabilityGroup" .}}{{end}}
  {{range .Entries}}
  {{if .Repo}}
  {{$repo := .Repo}}
  <li class="permission-row permission-group{{if $repo.Unverified}} blocked{{end}}">
    <div class="repo-heading">
      <div class="repo-title">{{icon "github"}}<strong>GitHub</strong> <code><bdi>{{$repo.Name}}</bdi></code>{{if and $repo.ShowRepoID $repo.RepoID}} <span class="term-inline">(ID {{$repo.RepoID}})</span>{{end}}</div>
      {{with $list.SingleRepoTerm}}
      <div class="shared-lifetime">{{template "lifetime" .Lifetime}}{{with .Lifetime.Note}}<span class="term-inline">{{.}}</span>{{end}}</div>
      {{end}}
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
  {{range $repo.RepoRights}}{{if .CanApprovePR}}{{$canApprovePR = true}}{{break}}{{end}}{{end}}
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
{{if $canApprovePR}}<div class="permission-footnote"><span class="term warning-text">Can approve pull requests.</span></div>{{end}}
{{- end -}}
`

const loginPageHTML = `
{{template "head" .}}
{{template "bar" .}}
<main class="login card">
  <h1>Baxter</h1>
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
{{if .Label.Editable}}<script defer src="{{asset "/static/rename.js"}}"></script>{{end}}
{{template "bar" .}}
<main class="wrap review"{{if .CloseTab}} data-close-tab{{end}}>
  {{if .ResultIcon}}
  <div class="decision {{.ResultIcon}}">
    <div class="decision-mark" aria-hidden="true">{{template "resultLogo" .}}</div>
    <div>
      <div class="page-heading"><h1>{{.Title}}</h1></div>
      <p class="decision-subtitle">{{if eq .View.State "approved"}}Approved.{{else}}Declined.{{end}} You can close this tab.</p>
      {{if or .Permissions.Entries .Permissions.Capabilities}}
        {{if eq .View.State "approved"}}
          {{if .Intent}}
            <p>{{if .View.ApprovedGrantsActive}}This intent and these grants are active.{{else}}This intent and grants were approved.{{end}}</p>
          {{else if not .View.ApprovedGrantsActive}}
            <p>Grants were created for the permissions below.</p>
          {{end}}
        {{else}}
          <p>{{if .Intent}}No intent or grants were created.{{else}}No grants were created for the permissions below.{{end}}</p>
        {{end}}
      {{end}}
    </div>
  </div>
  {{else}}
  <div class="page-heading"><h1>{{.Title}}</h1></div>
  {{end}}
  {{if .HasRemaining}}<span hidden data-remaining-seconds="{{.RemainingSeconds}}" data-refresh-url="{{.RefreshURL}}"><time class="countdown-clock" datetime="{{.ExpiresAt}}">{{remaining .View.ExpiresIn}}</time></span>{{end}}
  {{if .Notice}}<p class="notice {{.NoticeClass}}" role="alert">{{.Notice}}</p>{{end}}
  {{if eq .View.State "expired"}}
  <p class="notice">Ask the agent to submit a new request if access is still needed.</p>
  {{else if eq .View.State "canceled"}}
  <p class="notice">The agent canceled the request before approval.</p>
  {{end}}

  <section class="card panel agent-summary" aria-labelledby="requesting-agent">
    <h2 id="requesting-agent">Agent:</h2>
    <div class="identity-name">{{template "label" .Label}}</div>
  </section>
  {{if .Intent}}
  {{with .Intent}}
  <section class="card panel intent-panel" aria-labelledby="intent-heading">
    <div class="repo-heading">
      <h2 id="intent-heading" class="repo-title"><svg class="group-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M8 13h8M8 17h5"/></svg>{{if .ReplacesText}}Replace Intent{{else}}Intent{{end}}</h2>
      <div class="shared-lifetime">{{template "lifetime" .Term.Lifetime}}{{with .Term.Lifetime.Note}}<span class="term-inline">{{.}}</span>{{end}}</div>
    </div>
    <blockquote class="intent-quote"><pre class="intent-text"><bdi>{{.Text}}</bdi></pre></blockquote>
    {{with .ReplacesText}}
    <details class="current-intent">
      <summary>Current Intent</summary>
      <blockquote class="intent-quote"><pre class="intent-text"><bdi>{{.}}</bdi></pre></blockquote>
    </details>
    {{end}}
  </section>
  {{end}}
  {{end}}
  {{if or .Permissions.Entries .Permissions.Capabilities}}
  <section id="requested-permissions" aria-label="Requested Permissions">
    {{if not .Permissions.SingleRepoTerm}}
      {{with .Permissions.SharedTerm}}
      <div class="shared-lifetime">
        {{template "lifetime" .Lifetime}}
        {{if .Lifetime.Note}}<span class="term-inline">{{.Lifetime.Note}}</span>{{end}}
      </div>
      {{end}}
    {{end}}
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
{{if .CanRevokeAll}}<script defer src="{{asset "/static/rename.js"}}"></script>{{end}}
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
    <h1>{{.Title}}</h1>
  </div>
  {{range .Groups}}
  <section class="client-group">
    <div class="client-head">
      {{if .Agents}}<details class="tree-fold" open><summary aria-label="Toggle agents for {{.Name}}"></summary></details>{{end}}
      <h2 class="client-heading{{if .Blocked}} muted{{end}}"><bdi>{{.Name}}</bdi></h2>
      {{if not .Blocked}}<span class="tree-count muted">{{count .Count "agent" "agents"}}</span>{{end}}
      {{if and $.CanRevokeAll .Name}}
      <form method="post" action="{{if .Blocked}}/clients/unblock{{else}}/clients/block{{end}}">
        {{template "csrf" $}}<input type="hidden" name="client" value="{{.Name}}">
        <button type="submit" class="client-switch" role="switch" aria-checked="{{not .Blocked}}" aria-label="Enable {{.Name}}" title="{{if .Blocked}}Enable new enrollment{{else}}Disable client and invalidate its enrollments{{end}}"><span></span></button>
      </form>
      {{else if .Blocked}}<span class="sr-only">Disabled</span>{{end}}
    </div>
    {{template "agentTree" .Agents}}
  </section>
  {{else}}<p class="muted">No clients configured.</p>{{end}}
</main>
</body>
</html>
{{define "agentTree"}}
<div class="tree-children">
  {{range .}}{{$agent := .}}
  <div class="tree-node">
    {{if .Children}}<details class="tree-fold"><summary aria-label="Toggle children of {{.Identity.Name}}"></summary></details>{{end}}
    <div class="agent-wrap">
    {{template "label" .Label}}
    {{if .Label.Editable}}
    <form class="agent-end-form" method="post" action="/agents/delete">
      {{template "csrf" .Label}}<input type="hidden" name="agent_id" value="{{.Identity.Name}}">
      <button class="revoke-x" type="submit" title="Delete {{.Identity.Name}} and descendants" aria-label="Delete {{.Identity.Name}} and descendants">{{revokeIcon}}</button>
    </form>
    {{end}}
    {{range .RiskMarkers}}<span class="pill danger">{{.}}</span>{{end}}
    <details class="agent">
    <summary class="agent-summary-line muted"><span>{{.Summary}}</span></summary>
    <div class="agent-body">
      {{if .ActiveIntents}}
      <div class="agent-intents">
        <h3 class="repo-sublist-heading">Active Intents</h3>
        <ul class="intent-list">
          {{range .ActiveIntents}}
          <li class="intent-item" id="{{.Anchor}}">
            <div class="intent-item-head">
              {{if .RequestID}}<a href="/approve/{{.RequestID}}">Approved Intent</a>{{else}}Approved Intent{{end}}
              {{template "lifetime" .Term.Lifetime}}
              <span class="term">{{if .Term.EndsBy}}Ends no later than {{.Term.EndsBy}} · {{end}}{{count .CachedDecisions "cached decision" "cached decisions"}}</span>
              {{if .CanManage}}
              <form class="revoke-form" method="post" action="/revoke/intent">
                {{template "csrf" $agent.Label}}
                <input type="hidden" name="authority_id" value="{{.AuthorityID}}">
                <input type="hidden" name="intent_id" value="{{.ID}}">
                <button class="revoke-x" type="submit" title="Revoke Intent" aria-label="Revoke Intent">{{revokeIcon}}</button>
              </form>
              {{end}}
            </div>
            <blockquote class="intent-quote"><pre class="intent-text"><bdi>{{.Text}}</bdi></pre></blockquote>
            {{if and .CanManage (gt .CachedDecisions 0)}}
            <div class="intent-actions">
              <form method="post" action="/intents/clear-cache">
                {{template "csrf" $agent.Label}}
                <input type="hidden" name="authority_id" value="{{.AuthorityID}}">
                <input type="hidden" name="intent_id" value="{{.ID}}">
                <button class="button-compact" type="submit">Clear Cache</button>
              </form>
            </div>
            {{end}}
          </li>
          {{end}}
        </ul>
      </div>
      {{end}}
      {{if or .Permissions.Entries .Permissions.Capabilities}}
      {{with .Permissions.SharedTerm}}<div class="shared-lifetime">{{template "lifetime" .Lifetime}}{{if .ExpiresAt}}<span class="term">Expires {{.ExpiresAt}}{{if .EndsBy}}, no later than {{.EndsBy}}{{end}}</span>{{end}}</div>{{end}}
      {{with .Permissions.SharedApprover}}{{if .IntentAnchor}}{{template "approver" .}}{{end}}{{end}}
      {{template "permissionList" .Permissions}}
      {{else}}
      <p class="agent-empty muted">No active grants.</p>
      {{end}}
      {{if .HasDetails}}
      <div class="agent-footer">
        {{if .HasDetails}}
        <details class="agent-details">
          <summary>Details</summary>
          {{template "identityDetails" .}}
        </details>
        {{end}}
      </div>
      {{end}}
    </div>
    </details>
    </div>
    {{if .Children}}{{template "agentTree" .Children}}{{end}}
  </div>
  {{end}}
</div>
{{end}}
`

const logPageHTML = `
{{template "head" .}}
{{template "bar" .}}
<main class="wrap">
  <h1 class="sr-only">{{.Title}}</h1>
  {{if .Logs}}
  {{$batches := .Batches}}{{if gt (len $batches) 1}}<script defer src="{{asset "/static/log.js"}}"></script>{{end}}
  {{range $index, $batch := $batches}}
  {{if $index}}<details class="log-more"><summary class="button">Load More</summary>{{end}}
  <ol class="card log">
    {{range $batch}}
    <li>
      <time datetime="{{.Time.UTC.Format "2006-01-02T15:04:05Z"}}">{{date .Time}}</time>
      <div>
        <strong{{with .Tone}} class="{{.}}"{{end}}>{{with .ServiceIcon}}{{icon .}}{{else}}<svg class="event-icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="{{.IconPath}}"/></svg>{{end}}{{if .InjectionWarning}}Possible prompt injection{{else}}{{eventLabel .Message}}{{end}}</strong>
        {{with .Attrs}}<dl class="log-attributes">{{range .}}<div><dt>{{eventLabel .Key}}</dt><dd>{{if .Name}}<bdi title="{{.Value}}">{{.Name}}</bdi>{{else if .Person}}<code><bdi>{{.Value}}</bdi></code>{{else}}<bdi>{{logValue .Attr}}</bdi>{{end}}</dd></div>{{end}}</dl>{{end}}
      </div>
    </li>
    {{end}}
  </ol>
  {{if $index}}</details>{{end}}
  {{end}}
  {{else}}
  <p class="muted">No events recorded yet.</p>
  {{end}}
</main>
</body>
</html>
`

const storedPageHTML = `{{define "usage"}}{{if .IsZero}}Not recorded{{else}}{{date .}}{{end}}{{end}}

{{template "head" .}}
{{template "bar" .}}
<main class="wrap">
  <h1 class="sr-only">Credentials</h1>
  {{with .Snapshot}}
  {{if .Credentials}}<table><caption>Credentials</caption>
    <thead><tr><th>Name</th><th>Type</th><th>Last Used</th></tr></thead>
    <tbody>{{range .Credentials}}<tr><th scope="row"><code>{{.Name}}</code></th><td data-label="Type">{{.Type}}</td><td data-label="Last Used">{{template "usage" (index $.Snapshot.CredentialUsage .Name)}}</td></tr>{{end}}</tbody>
  </table>{{end}}
  {{if .Secrets}}<table><caption>Configured Secrets</caption>
    <thead><tr><th>Name</th><th>Delivery</th><th>Last Used</th></tr></thead>
    <tbody>{{range .Secrets}}<tr><th scope="row"><code>{{.Name}}</code></th><td data-label="Delivery">{{if .Raw}}Direct to agent{{if .Destinations}} or via proxy{{end}}{{else}}Proxy only{{end}}</td><td data-label="Last Used">{{template "usage" (index $.Snapshot.CredentialUsage (printf "secret:%s" .Name))}}</td></tr>{{end}}</tbody>
  </table>{{end}}
  {{if .Boxes}}<table><caption>SSH</caption>
    <thead><tr><th>Name</th><th>Host</th><th>Last Connection</th></tr></thead>
    <tbody>{{range $box:=.Boxes}}{{range $account:=.Accounts}}
    <tr><th scope="row"><code>{{$box.Name}}</code></th><td data-label="Host">{{$account}}@{{$box.Host}}</td>
    <td data-label="Last Connection">{{template "usage" (index $.Snapshot.CredentialUsage (printf "box:%s:%s" $box.Name $account))}}</td></tr>
    {{end}}{{end}}</tbody>
  </table>{{end}}
  {{else}}<p class="notice warning">Configured resources are temporarily unavailable.</p>{{end}}
  {{if .Clients}}<table><caption>Clients</caption>
    <thead><tr><th>Name</th><th>Latest Enrollment</th></tr></thead>
    <tbody>{{range .Clients}}<tr><th scope="row"><code>{{.Name}}</code>{{if .Blocked}} Blocked{{end}}</th><td data-label="Latest Enrollment">{{date .LatestEnrollment}}</td></tr>{{end}}</tbody>
  </table>{{end}}
  <h2>Tokenized by Agents</h2>
  {{if .Tokenized}}
  <table><thead><tr><th>Description</th><th>Reference</th><th>Last Used</th>{{if .CanDelete}}<th>Action</th>{{end}}</tr></thead>
  <tbody>{{range .Tokenized}}
    <tr><th scope="row">{{if .Description}}<q><bdi>{{.Description}}</bdi></q>{{else}}No description{{end}}</th>
      <td data-label="Reference"><code><bdi>{{.Ref}}</bdi></code></td><td data-label="Last Used">{{if .LastUsedAt.IsZero}}Never{{else}}{{date .LastUsedAt}}{{end}}</td>
      {{if $.CanDelete}}<td><form method="post" action="/secrets/delete">
        {{template "csrf" $}}<input type="hidden" name="creator_id" value="{{.CreatorID}}">
        <input type="hidden" name="ref" value="{{.Ref}}">
        <button class="button-compact decline" type="submit" aria-label="Delete {{.Ref}}">Delete</button>
      </form></td>{{end}}
    </tr>
  {{end}}</tbody></table>
  {{else}}<p class="muted">No secrets have been added with <code>bx tokenize</code>.</p>{{end}}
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
