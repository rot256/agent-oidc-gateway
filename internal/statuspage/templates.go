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
        <button class="lg-btn" type="submit">Sign in with Pocket ID</button>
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
        <input class="field" name="age_key" type="password" placeholder="AGE-SECRET-KEY-1…" autocomplete="off">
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

const approvePageHTML = `<!DOCTYPE html>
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
        <span class="ar-t"><span class="ar-n">{{.Target}}</span>{{- if .Private}} <span class="pill priv">private</span>{{- end}}</span>
        <span class="ar-p">{{.PermLabel}}{{- if .Detail}} <span class="ar-b">{{.Detail}}</span>{{- end}}</span>
        <span class="ar-l">{{.Lifetime}}</span>
      </div>
      {{- end}}
    </div>

    {{- if eq .View.State "pending"}}
    <div class="ap-actions">
      <form method="POST" action="/approve/{{.View.RequestID}}/decline">
        <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
        <button class="btn ghost" type="submit"{{if not .AllAllowed}} disabled{{end}}>Decline</button>
      </form>
      <form method="POST" action="/approve/{{.View.RequestID}}/continue">
        <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
        <button class="btn primary" type="submit"{{if not .AllAllowed}} disabled{{end}}>Approve</button>
      </form>
    </div>
    {{- end}}
  </div>
  <div class="status"><span><span class="dot"></span>gateway-{{.View.Instance}}</span></div>
</div>
</body>
</html>
`

const callbackPageHTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{.Title}}</title>
  <link rel="stylesheet" href="/static/style.css">
</head>
<body>
<div class="page">
  <div class="bar">
    <div class="logo"><i></i></div>
    <span class="brand">Gateway</span>
    {{- if .ShowOwnerNav}}
    <nav class="nav"><a href="/">Sessions</a><a href="/log">Log</a></nav>
    {{- end}}
    <span class="host">{{.Host}}/callback</span>
    {{- if .CSRFToken}}
    <form class="inline-form" method="POST" action="/logout">
      <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
      <button class="out" type="submit">Log out</button>
    </form>
    {{- end}}
  </div>
  <div class="wrap ap">
    <h1>{{.Title}}</h1>
    {{- if .Error}}
    <p class="err-msg">{{.Error}}</p>
    {{- end}}
    {{- if .Rows}}
    <div class="card">
      {{- range .Rows}}
      <div class="ar">
        <span class="ar-t"><span class="ar-n">{{.Target}}</span>{{- if .Private}} <span class="pill priv">private</span>{{- end}}</span>
        <span class="ar-p">{{.PermLabel}}{{- if .Detail}} <span class="ar-b">{{.Detail}}</span>{{- end}}</span>
        <span class="ar-l">{{.Lifetime}}</span>
      </div>
      {{- end}}
    </div>
    {{- end}}
  </div>
  <div class="status"><span><span class="dot"></span>gateway-{{.Instance}}</span></div>
</div>
</body>
</html>
`

const sessionsPageHTML = `<!DOCTYPE html>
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
      <form class="inline-form sp" method="POST" action="/revoke/all">
        <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
        <button class="link" type="submit">Revoke all</button>
      </form>
    </div>

    {{- if not .Snapshot.Sessions}}
    <div class="card"><div class="sess"><span class="smeta">No active sessions</span></div></div>
    {{- end}}

    {{- range $s := .Snapshot.Sessions}}
    <div class="card">
      <div class="sess">
        <span class="sid">{{$s.ShortID}}…</span>
        <span class="smeta">created {{fmtHM $s.CreatedAt}} · idle {{fmtDur $s.IdleFor}}</span>
        <form class="inline-form sp" method="POST" action="/revoke/session">
          <input type="hidden" name="csrf_token" value="{{$.CSRFToken}}">
          <input type="hidden" name="session_id" value="{{$s.ID}}">
          <button class="link" type="submit">Revoke session</button>
        </form>
      </div>
      {{- if $s.Grants}}
      <div class="tree">
        {{- range $idx, $g := $s.Grants}}
        <div class="gblock">
          <div class="grant">
            <span class="gname">Grant {{add1 $idx}}</span>
            <span class="gmeta">approved <b>{{fmtHM $g.ApprovedAt}}</b> · last used <b>{{fmtHM $g.LastUsedAt}}</b> · expires <b>{{fmtGrantEnd $g}}</b>{{- if and $g.Refreshable (not $g.RefreshWindowEnd.IsZero)}} · refresh until <b>{{fmtDateHM $g.RefreshWindowEnd $g.ApprovedAt}}</b>{{- end}}</span>
            <form class="inline-form sp" method="POST" action="/revoke/grant">
              <input type="hidden" name="csrf_token" value="{{$.CSRFToken}}">
              <input type="hidden" name="session_id" value="{{$s.ID}}">
              <input type="hidden" name="grant_id" value="{{$g.ID}}">
              <button class="link" type="submit">Revoke</button>
            </form>
          </div>
          {{- range $p := $g.Pairs}}
          <div class="perm-line"><span class="perm">{{$p.Permission}}</span><span class="tgt">{{$p.Target.String}}</span></div>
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
        <span class="inv-fp">{{if .Profile}}{{.Profile}}{{else}}plain{{end}}</span>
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
