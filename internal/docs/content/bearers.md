# Fixed bearers

For a tool that uses a bearer token, send `POST /gw/v1/bearers` with your client certificate. Use one of these audience strings.

- `token/example@https://api.example.com` selects a configured secret and its exact HTTPS destination.
- `cloudflare/dns@zone.example` selects a configured scope and zone. Use `account` for an account-level scope.
- `hetzner/example` selects a Hetzner project. Supply `grant_id` from your grants if more than one permission or scope applies. Each bearer uses the Cloud or Storage Box permission and scope of one grant.

The response contains `id`, `token`, and `expires_at`. Delete an unused bearer with `DELETE /gw/v1/bearers/{id}` using the same enrolled identity. Up to 64 bearers may be live at once. If issuance returns 429, use `Retry-After` or delete an unused bearer.

Use the same source IP for issuance and proxy requests. Use the gateway service's trusted TLS CA in the consuming tool.

- For forwarding, send requests to `/fwd/https/<upstream-host[:port]>/<upstream-path>` with the token in the configured injection header. For Cloudflare use `Authorization: Bearer <token>` and the Cloudflare API host.
- For Hetzner Cloud, use `/hcloud/<project>/v1`. For Hetzner Storage Boxes, use `/hetzner/<project>/v1`. Send `Authorization: Bearer <token>`.

The bearer expires at the earliest of its server TTL, the issuing certificate's expiry, the enrollment deadline, and the backing grant's deadline at issuance. The default TTL is two hours and the operator can lower it with `lifetimes.derived_ttl`. Releasing access, revoking the grant, or deleting the bearer ends active proxy use.
