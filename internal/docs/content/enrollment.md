# Set up a workspace identity

Get the agent HTTPS origin, server public-key pin, and bootstrap token from
the gateway owner. Keep the token and the workspace private key out of command
arguments, logs, and version control. Verify both the hostname and the supplied
pin before sending the token or presenting a client certificate.

1. Generate a workspace ML-DSA-65 key and a signed PEM certificate request.
2. Send `POST /gw/v1/enroll` with `Authorization: Bearer <bootstrap-token>` and
   JSON `{"origin":"https://gateway.example","slug":"workspace","csr":"<PEM CSR>"}`.
   The gateway chooses the numeric suffix of the workspace name.
3. Save the returned `certificate` next to its private key. Use both as client
   TLS credentials. Do not send the bootstrap token on subsequent calls.
4. Send `POST /gw/v1/renew` with the current certificate and `{}` before the
   certificate expires. If `renewed` is true, replace the leaf certificate.
   A renewal keeps the same name, key, and grants.

`GET /gw/v1/capabilities` returns the current leaf's `not_before` and
`not_after` and the separate `enrollment_expires_at` deadline. Renewal cannot
extend the enrollment deadline.

After `gw init` replaces an enrollment, it removes superseded workspace keys
and their generated configuration. Run `gw env aws` again if you use AWS
configuration exported before re-enrollment. Recreate any tool settings you
saved inside the prior isolated AWS home.

If `gw init` reports a leftover generation it cannot remove, clear any mount
under the reported path and remove that generation before retrying enrollment.
