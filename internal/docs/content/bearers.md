# Fixed bearers

For command-line use, see [Run programs](/gw/v1/docs/run) for forwarding
references and token exports. Upgrade the gateway before updating clients
to a version that retrieves cached bearer values.

For a tool that uses a bearer token, send `POST /gw/v1/bearers` with your client certificate. Set the JSON field `audience` to one of these values.

- `token/example@https://api.example.com` selects a configured secret and its exact HTTPS destination.
- `cloudflare/dns@zone.example` selects a configured scope and zone. Use `account` for an account-level scope.
- `hetzner/example` selects a Hetzner project. Use one bearer for both Cloud and Storage Boxes. Each operation uses the live grants for that identity and project. The optional JSON field `grant_id` restricts the bearer to one of those grants. Forwarding and Cloudflare always use one grant, and `grant_id` can select it.

The response contains `id`, `token`, and `expires_at`. Delete an unused bearer with `DELETE /gw/v1/bearers/{id}` using the same enrolled identity. Up to 64 bearers may be live at once. If issuance returns 429, use `Retry-After` or delete an unused bearer.

Check a bearer with `GET /gw/v1/bearers/{id}?audience=<encoded-audience>`
using the issuing identity and egress IP. A live match returns
`expires_at`. Add `include=value` to retrieve the live bearer value in
`token`. An unavailable bearer or a mismatched identity, egress IP, or
audience returns 404.

Use the same egress and IP address family for issuance and proxy requests.
The gateway binds the bearer to the IP it sees on the TLS connection and
ignores forwarded-IP headers. Clients behind a shared NAT or CONNECT proxy
may share that IP. Anyone who obtains the token can use it from that egress.
Changing egress or switching between IPv4 and IPv6 can cause a 401. Use the
gateway service's trusted TLS CA in the consuming tool.

- For forwarding, send requests to `/fwd/https/<upstream-host[:port]>/<upstream-path>` with the token in the configured injection header. For Cloudflare use `Authorization: Bearer <token>` and the Cloudflare API host.
- For Hetzner Cloud, use `/hcloud/<project>/v1`. For Hetzner Storage Boxes, use `/hetzner/<project>/v1`. Send `Authorization: Bearer <token>`.

The bearer expires at the earliest of its server TTL, the issuing certificate's
expiry, and the enrollment deadline. For a bearer restricted to one grant, its
grant deadline at issuance also caps expiry. The default TTL is two hours and
the operator can lower it with `lifetimes.derived_ttl`.

Deleting the bearer or ending the identity's authority stops active proxy use.
Releasing or revoking a grant, or letting it expire, ends operations that use
that grant. A project-wide bearer stops working when its last matching grant
ends.
