# Set up a workspace identity

Get the agent HTTPS origin (`GW_ORIGIN`), pinned server leaf certificate PEM
path (`GW_SERVER_CERT`), and bootstrap token (`GW_CLIENT_TOKEN_FILE` or
`GW_CLIENT_TOKEN`) from the gateway operator, then enroll the workspace with
`gw init`:

```sh
export GW_ORIGIN=https://gateway.example:8443
export GW_SERVER_CERT=/etc/gateway/gateway.crt
GW_CLIENT_TOKEN_FILE=/run/secrets/gw_token gw init
```

Pass `--name <slug>` to choose the agent name (lowercase ASCII letters and
digits in nonempty segments separated by single hyphens, max 40 chars; cannot
end in `-<digits>`). The first enrollment of a slug gets the bare slug; later
enrollments of the same slug get `<slug>-2`, `<slug>-3`, and so on, never
reused even after earlier enrollments expire. By default, the slug comes from the current working directory's name when `GW_DIR`
is set, or the directory holding `.gw` otherwise (with trailing `-<digits>`
segments stripped). Keep the bootstrap
token and workspace private key out of command arguments, logs, and version
control. `gw` strips bootstrap token variables from every child process it
launches.

When `GW_DIR` is set, it must be a clean absolute path. `gw` stores state at
exactly that path, creating it with mode `0700` on `gw init` when its parent
passes ownership and mode checks, and never searches for or falls back to a
workspace `.gw`. A `GW_DIR` that is set but empty is an error.
When `GW_DIR` is unset, `gw` walks upward from the working directory to find
`.gw` (stopping at `GW_CEILING_DIRECTORIES`) and creates `.gw` in the current
directory on `gw init`. `gw` does not write `.gitignore` files or check Git
tracking, so state stored in a workspace `.gw` is not protected from being
committed, and it shows up as untracked in `git status`. Sandboxed or shared
setups should set `GW_DIR` to a private directory outside the workspace.

On subsequent commands, `gw` authenticates with mutual TLS and renews the leaf
certificate automatically on demand up to `enrollment_expires_at` (shown by
`gw caps --full` and `gw status`). Renewal keeps the same name, key, and active grants.

When an enrollment expires, is disabled, points to a rotated client CA, or
was written by a `gw` version that this one cannot read, commands say so;
run `gw init` again to enroll a new identity. `gw init`
leaves a workspace already enrolled with this gateway as it is, and does not
replace an enrollment with another gateway, or one in a workspace found in a
parent directory rather than in `GW_DIR` or the current directory, unless run
as `gw init --replace`. `gw init`
removes superseded workspace keys and their generated configuration; running
`gw aws` or `gw run` afterward generates fresh AWS configuration for the new
identity (recreate any tool settings you saved inside a prior isolated AWS
home). If `gw init` reports a leftover generation it cannot remove, clear any
mount under the reported path and remove that generation before retrying.

## HTTP API

Direct API clients must verify both the server hostname and the pinned server
leaf public key before sending the bootstrap token or presenting a client
certificate:

1. Generate an ML-DSA-65 private key and a signed PEM PKCS#10 CSR.
2. Send `POST /gw/v1/enroll` with `Authorization: Bearer <bootstrap-token>` and
   JSON `{"origin":"https://gateway.example:8443","slug":"workspace","csr":"<PEM CSR>"}`.
   (`POST /gw/v1/enroll/check` with `{"origin":"..."}` verifies the bootstrap
   token and returns the current client issuer SPKI digest without allocating a
   name.)
3. Save the returned `certificate` with its private key and present them via
   client TLS on subsequent `/gw/v1/*` requests without the bootstrap token.
4. Send `POST /gw/v1/renew` with the current client certificate and `{}` before
   `not_after`. If `renewed` is true, replace the leaf certificate.
   `GET /gw/v1/capabilities` reports `not_before`, `not_after`, and
   `enrollment_expires_at`; renewal cannot extend `enrollment_expires_at`.
