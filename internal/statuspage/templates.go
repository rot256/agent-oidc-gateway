package statuspage

import _ "embed"

//go:embed style.css
var statusCSS string

//go:embed bastion-bg.jpg
var bastionBgJPG []byte

const loginPageHTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Gateway</title>
  <link rel="stylesheet" href="/static/style.css">
</head>
<body>
<div class="lg">
  <div class="lg-left">
    <div class="lg-card">
      <div class="lg-logo"><i></i></div>
      <h1>Gateway</h1>
      {{- if .Error}}
      <p class="err-msg">{{.Error}}</p>
      {{- end}}
      <form class="lg-form" method="POST" action="/login">
        <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
        {{- if .Next}}
        <input type="hidden" name="next" value="{{.Next}}">
        {{- end}}
        <button class="lg-btn" type="submit">Sign in</button>
      </form>
    </div>
  </div>
  <div class="lg-right">
    <img src="/static/bastion-bg.jpg" alt="">
    <span class="lg-credit">Peter van de Velde, Coastal Fortress with Stormy Sea</span>
  </div>
</div>
</body>
</html>
`

const unlockPageHTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Unlock</title>
  <link rel="stylesheet" href="/static/style.css">
</head>
<body>
<div class="page">
  <div class="bar">
    <div class="logo"><i></i></div>
    <span class="brand">Gateway</span>
    <span class="host">{{.Host}}/unlock</span>
    <form class="inline-form" method="POST" action="/logout">
      <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
      <button class="out" type="submit">Log out</button>
    </form>
  </div>
  <div class="wrap unlock-wrap">
    <h1>Unlock</h1>
    {{- if .Error}}
    <p class="err-msg">{{.Error}}</p>
    {{- end}}
    <div class="card unlock-card">
      {{- if .Plan}}
      {{- if .Plan.Groups}}
      <div class="kg-list">
        {{- range .Plan.Groups}}
        <div class="kg-row">
          <span class="mono">Group {{.Index}}</span>
          {{- if .Satisfied}}
          <span class="pill ok">satisfied</span>
          {{- else}}
          <span class="pill priv">needed</span>
          {{- end}}
        </div>
        {{- end}}
      </div>
      {{- end}}
      {{- end}}
      <form method="POST" action="/unlock">
        <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
        {{- if .ShowPassphrase}}
        <input class="field" name="passphrase" type="password" placeholder="Passphrase" autocomplete="current-password">
        {{- end}}
        {{- if and .ShowPassphrase .ShowAgeKey}}
        <div class="or">or</div>
        {{- end}}
        {{- if .ShowAgeKey}}
        <input class="field" name="age_key" type="password" placeholder="Age secret key" autocomplete="off">
        {{- end}}
        <button class="btn primary full" type="submit">Unlock</button>
      </form>
    </div>
  </div>
  <div class="status"><span><span class="dot warn"></span>locked</span></div>
</div>
</body>
</html>
`

const lifetimePillTemplate = `{{define "lifetimePills"}}{{if .Label}}<span class="pill life{{if .Never}} never{{end}}" title="{{.Title}}">{{.Label}}</span>{{if .Refresh}} <span class="pill refresh" title="{{.RefreshTitle}}">refresh</span>{{end}}{{end}}{{end}}`

const approvePageHTML = lifetimePillTemplate + `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Approval</title>
  <link rel="stylesheet" href="/static/style.css">
</head>
<body>
<div class="page">
  <div class="bar">
    <div class="logo"><i></i></div>
    <span class="brand">Gateway</span>
    <span class="host">{{.Host}}/approve/{{.View.ShortID}}…</span>
  </div>
  <div class="wrap ap">
    <div class="ap-head">
      <h1>Approval</h1>
      {{- if eq .View.State "pending"}}
      <span class="ap-exp">expires in {{fmtDur .View.ExpiresIn}}</span>
      {{- else}}
      <span class="ap-exp">{{.View.State}}</span>
      {{- end}}
    </div>

    {{- if .Error}}
    <p class="err-msg">{{.Error}}</p>
    {{- end}}

    <div class="card">
      {{- range .Rows}}
      <div class="ar{{if .Lack}} lack{{end}}">
        <span class="ar-t"><span class="ar-n">{{.Target}}{{if .EscapedTarget}}<code class="ar-escaped">{{.EscapedTarget}}</code>{{end}}</span>{{- if .Private}} <span class="pill priv">private</span>{{- end}}{{- if .IPLocked}} <span class="pill iplock"{{if .IPLockTitle}} title="{{.IPLockTitle}}"{{end}}>ip-locked{{if .IPLockLabel}} {{.IPLockLabel}}{{end}}</span>{{- end}}{{- if .SourceIP}} <span class="pill ip" title="Credentials restricted to this agent-reported IP address">ip {{.SourceIP}} (agent-reported)</span>{{- end}}</span>
        <span class="ar-p">{{.PermLabel}}{{- if .Detail}} <span class="ar-b">{{.Detail}}</span>{{- end}}</span>
        <span class="ar-l">{{if .Lack}}not allowed{{else}}{{template "lifetimePills" .Lifetime}}{{end}}</span>
      </div>
      {{- end}}
    </div>

    {{- if and .TargetsVisible (eq .View.State "pending")}}
    <div class="ap-actions">
      <form method="POST" action="/approve/{{.View.RequestID}}/decline">
        <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
        <button class="btn ghost" type="submit"{{if not .AllAllowed}} disabled{{end}}>Decline</button>
      </form>
      <form method="POST" action="/approve/{{.View.RequestID}}/continue">
        <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
        {{- if .CanApprove}}
        <input type="hidden" name="approval_terms" value="{{.View.Terms}}">
        {{- end}}
        <button class="btn primary" type="submit"{{if not .CanApprove}} disabled{{end}}>Approve</button>
      </form>
    </div>
    {{- end}}
  </div>
  <div class="status"><span><span class="dot"></span>gateway-{{.View.Instance}}</span></div>
</div>
</body>
</html>
`

const sessionsPageHTML = lifetimePillTemplate + `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Sessions</title>
  <link rel="stylesheet" href="/static/style.css">
</head>
<body>
<div class="page">
  <div class="bar">
    <div class="logo"><i></i></div>
    <span class="brand">Gateway</span>
    <nav class="nav"><a class="on" href="/">Sessions</a><a href="/log">Log</a></nav>
    <span class="host">{{.Host}}</span>
    <form class="inline-form" method="POST" action="/logout">
      <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
      <button class="out" type="submit">Log out</button>
    </form>
  </div>
  <div class="wrap">
    <div class="tbl-head">
      <h1>Sessions</h1>
      {{- if .CanRevokeAll}}
      <form class="inline-form sp" method="POST" action="/revoke/all">
        <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
        <button class="link" type="submit">Revoke all</button>
      </form>
      {{- end}}
    </div>

    {{- if not .Snapshot.Reload.At.IsZero}}
    <div class="card"><div class="sess"><span class="smeta">Config reload {{.Snapshot.Reload.At.Format "2006-01-02 15:04:05 MST"}}: {{if .Snapshot.Reload.Error}}failed · {{.Snapshot.Reload.Error}}{{else}}succeeded{{end}}</span></div></div>
    {{- end}}
    {{- if not .Snapshot.Sessions}}
    <div class="card"><div class="sess"><span class="smeta">No active sessions</span></div></div>
    {{- end}}

    {{- range $s := .Snapshot.Sessions}}
    <div class="card">
      <div class="sess">
        <span class="sid">{{$s.ShortID}}…</span>
        <span class="smeta">created {{fmtHM $s.CreatedAt}} · idle {{fmtDur $s.IdleFor}}</span>
        {{- if $.CanRevokeAll}}
        <form class="inline-form sp" method="POST" action="/revoke/session">
          <input type="hidden" name="csrf_token" value="{{$.CSRFToken}}">
          <input type="hidden" name="session_id" value="{{$s.ID}}">
          <button class="link" type="submit">Revoke session</button>
        </form>
        {{- end}}
      </div>
      {{- if $s.Grants}}
      <div class="tree">
        {{- range $idx, $g := $s.Grants}}
        <div class="gblock">
          <div class="grant">
            <span class="gname">Grant {{add1 $idx}}</span>
            <span class="gmeta">approved <b>{{fmtHM $g.ApprovedAt}}</b> · last used <b>{{fmtHM $g.LastUsedAt}}</b></span>
            {{- if or $.CanRevokeAll $g.OwnedByActor}}
            <form class="inline-form sp" method="POST" action="/revoke/grant">
              <input type="hidden" name="csrf_token" value="{{$.CSRFToken}}">
              <input type="hidden" name="session_id" value="{{$s.ID}}">
              <input type="hidden" name="grant_id" value="{{$g.ID}}">
              <button class="link" type="submit">Revoke</button>
            </form>
            {{- end}}
          </div>
          {{- range $p := $g.Pairs}}
          <div class="perm-line"><span class="perm">{{$p.Permission}}</span><span class="tgt">{{$p.Target.String}}</span><span class="ar-l">{{template "lifetimePills" (grantPills $g)}}{{if not $g.ExpiresAt.IsZero}} <span class="grant-expiry">expires {{fmtDateTime $g.ExpiresAt}}</span>{{end}}</span></div>
          {{- end}}
        </div>
        {{- end}}
      </div>
      {{- end}}
    </div>
    {{- end}}

    {{- if .Snapshot.Credentials}}
    <h2>Credentials</h2>
    <div class="card">
      {{- range .Snapshot.Credentials}}
      <div class="inv-row">
        <span class="inv-name">{{.Name}}</span>
        <span class="inv-meta">{{.Type}} · {{fmtDateTime .LoadedAt}}</span>
        <span class="inv-fp">{{if .Fingerprint}}{{.Fingerprint}}{{else}}—{{end}}</span>
      </div>
      {{- end}}
    </div>
    {{- end}}

    {{- if .Snapshot.Secrets}}
    <h2>Tokenized Secrets</h2>
    <div class="card">
      {{- range .Snapshot.Secrets}}
      <div class="inv-row">
        <span class="inv-name">{{.Name}}</span>
        <span class="inv-meta">{{range .Destinations}}{{.}} {{end}}</span>
      </div>
      {{- end}}
    </div>
    {{- end}}

    {{- if .Snapshot.Boxes}}
    <h2>Boxes</h2>
    <div class="card">
      {{- range .Snapshot.Boxes}}
      <div class="inv-row">
        <span class="inv-name">{{.Name}}</span>
        <span class="inv-meta">{{.Host}}</span>
        <span class="inv-fp">{{range .Accounts}}{{.}} {{end}}</span>
      </div>
      {{- end}}
    </div>
    {{- end}}
  </div>
  <div class="status"><span><span class="dot"></span>gateway-{{.Snapshot.Instance}}</span></div>
</div>
</body>
</html>
`

const logPageHTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Log</title>
  <link rel="stylesheet" href="/static/style.css">
</head>
<body>
<div class="page">
  <div class="bar">
    <div class="logo"><i></i></div>
    <span class="brand">Gateway</span>
    <nav class="nav"><a href="/">Sessions</a><a class="on" href="/log">Log</a></nav>
    <span class="host">{{.Host}}/log</span>
    <form class="inline-form" method="POST" action="/logout">
      <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
      <button class="out" type="submit">Log out</button>
    </form>
  </div>
  <div class="wrap">
    <div class="log">
      {{- if not .Logs}}
      <div><span class="t">—</span> no events</div>
      {{- end}}
      {{- range .Logs}}
      <div><span class="t">{{fmtHMS .Time}}</span> <span class="{{levelClass .Level}}">{{.Message}}</span>{{range .Attrs}} {{.Key}}={{.Value}}{{end}}</div>
      {{- end}}
    </div>
  </div>
  <div class="status"><span><span class="dot"></span>gateway-{{.Instance}}</span></div>
</div>
</body>
</html>
`
