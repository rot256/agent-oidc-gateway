# Fixed bearers

Use `gw run` (or `gw hcloud`) to pass short-lived forwarding, Cloudflare, and
Hetzner project bearers to programs without writing tokens to disk:

```sh
gw add token:use=example@https://api.example.com
gw wait
EXAMPLE_TOKEN=gwref:token/example@https://api.example.com \
  GW_CA_FILE=/etc/gateway/ca.crt \
  gw run my-client

gw add cloudflare:dns-edit=zone.example
gw wait
CF_API_TOKEN=gwref:cloudflare/dns-edit@zone.example \
  GW_CA_FILE=/etc/gateway/ca.crt \
  gw run my-cf-tool

gw add hcloud:read=staging
gw wait
GW_HCLOUD_PROJECT=staging GW_CA_FILE=/etc/gateway/ca.crt gw run terraform plan
```

For each `gwref:token/...` or `gwref:cloudflare/...` environment variable
`<NAME>`, `gw run` supplies the bearer in `<NAME>`, the forwarding base URL in
`<NAME>_GW_URL`, and (when `GW_CA_FILE` names a PEM file rather than `system`)
the generated CA bundle path in `<NAME>_GW_CA_FILE`. `gw` does not cache
bearers on disk; it asks the gateway to reuse the caller's live bearer for that
audience and peer IP and mints one only if none is live. See [Run
programs](/gw/v1/docs/run) and [Hetzner tools](/gw/v1/docs/hcloud) for complete
`gw run` details.

## HTTP API

Direct API clients issue a bearer by sending `POST /gw/v1/bearers` with the
workspace client certificate and JSON `audience` set to one of:

- `token/example@https://api.example.com` — configured secret and exact HTTPS destination.
- `cloudflare/dns@zone.example` — configured Cloudflare scope and zone (or `account` for an account-level scope).
- `hetzner/example` — Hetzner project covering both Cloud and Storage Boxes. Each operation checks the identity's live grants for that project. Optional `"grant_id"` restricts a bearer to one grant (forwarding and Cloudflare always bind to one grant).

The response contains `id`, `token`, and `expires_at`. Pass `"reuse": true` to
return an existing live bearer owned by the same identity and peer IP for that
audience, extending its expiry up to `now + derived_ttl` (any extension is
capped by the enrollment and presenting client certificate deadlines, plus the
grant deadline for grant-bound bearers or the latest live grant deadline for
project-wide Hetzner bearers; an already-later expiry is kept), minting a new
bearer only if none matches.
Delete an unused bearer
with `DELETE /gw/v1/bearers/{id}` using the same enrolled identity. Up to 64
bearers may be live at once per identity; on HTTP 429, honor `Retry-After` or
delete an unused bearer.

Check a bearer with `GET /gw/v1/bearers/{id}?audience=<encoded-audience>`
from the issuing identity and egress IP (`expires_at` is returned; add
`include=value` to also receive `token`, or 404 on mismatch or expiry).

Use the same egress and IP address family for issuance and proxy requests. The
gateway binds each bearer to the TLS connection peer IP (ignoring forwarded-IP
headers); changing egress or switching between IPv4 and IPv6 returns HTTP 401,
and clients sharing a NAT or CONNECT proxy share that IP binding. Configure the
consuming HTTP client to trust the gateway service TLS CA:

- Forwarding requests go to `/fwd/https/<upstream-host[:port]>/<upstream-path>` with the bearer in the secret's configured injection header. Uploads and responses stream concurrently on HTTP/1.x and HTTP/2. If the response finishes first, the unfinished upload stops. On HTTP/1.x, a response sent before the upload ends closes the connection after the response. With `Expect: 100-continue` on HTTP/1.x, Go cannot send early final headers while reading the upload, so the proxy stops the upload before sending the response. If the origin sends early headers but still needs the rest of the upload, omit `Expect` or use HTTP/2. Cloudflare requests use the advertised Cloudflare API base URL with `Authorization: Bearer <token>`.
- Hetzner Cloud requests go to `/hcloud/<project>/v1` and Hetzner Storage Boxes requests go to `/hetzner/<project>/v1` with `Authorization: Bearer <token>`.

`derived_ttl` (default and maximum 2 hours) is how long a bearer stays valid
after gw issues or reuses it; it is separate from grant lifetimes, and API
calls made with the bearer do not extend it. A bearer initially expires at
the earliest of
`now + derived_ttl`, the issuing client certificate's expiry, the enrollment
deadline, and its backing grant deadline (the bound grant, or the latest live
grant for the project on a project-wide Hetzner bearer).
Each `"reuse": true` call extends that expiry forward up to `now + derived_ttl`,
with any extension capped by the presenting client certificate's expiry, the
enrollment deadline, and that backing grant deadline; reuse never
shortens a bearer, so an already-later expiry is kept (proxy use does not extend
it). Deleting the
bearer, releasing or revoking its backing grants, or ending the identity's
authority stops active proxy use immediately.
