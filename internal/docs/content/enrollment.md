# Set up a workspace identity

Get the agent HTTPS origin (`GW_ORIGIN`), pinned server leaf certificate PEM
path (`GW_SERVER_CERT`), and bootstrap token (`GW_CLIENT_TOKEN_FILE` or
`GW_CLIENT_TOKEN`) from the gateway operator. With those set, the first `gw`
command that needs the gateway enrolls the workspace on its own, prints
`gw: enrolled with the gateway as <name>` once on stderr, and carries on.
`gw init` does the same enrollment explicitly:

```sh
export GW_ORIGIN=https://gateway.example:8443
export GW_SERVER_CERT=/etc/gateway/gateway.crt
export GW_CLIENT_TOKEN_FILE=/run/secrets/gw_token
gw init   # optional: any command that needs the gateway enrolls first
```

You never pick a name. The gateway hands out a short, readable name such as
`brisk-otter` (an adjective and a noun from word lists built into the gateway),
adding a number such as `brisk-otter-2` only when it cannot find an unused
pair. It never hands out a name twice, even after the enrollment holding it
expires. The name is the agent's identity in the audit log, on the approval
and Agents pages, and in its branch namespace `agent/<name>/` (the `{agent}`
placeholder in access rules); `gw init` and `gw caps` print it. Keep the
bootstrap token and workspace private key out of command arguments, logs, and
version control. `gw` strips bootstrap token variables from every child
process it launches. Without a bootstrap token, a command that finds no
enrollment fails with "workspace not found; run "gw init" to enroll".

When `GW_DIR` is set, it must be a clean absolute path. `gw` stores state at
exactly that path, creating it with mode `0700` when it enrolls and its parent
passes ownership and mode checks, and never searches for or falls back to a
workspace `.gw`. A `GW_DIR` that is set but empty is an error.
When `GW_DIR` is unset, `gw` walks upward from the working directory to find
`.gw` (stopping at `GW_CEILING_DIRECTORIES`). A new enrollment always goes to
`.gw` in the current directory, never into a `.gw` in a parent directory that
holds none. `gw` does not write `.gitignore` files or check Git tracking, so state stored in a workspace `.gw` is not protected from being
committed, and it shows up as untracked in `git status`. Sandboxed or shared
setups should set `GW_DIR` to a private directory outside the workspace.

On subsequent commands, `gw` authenticates with mutual TLS and renews the leaf
certificate automatically on demand up to `enrollment_expires_at` (shown by
`gw caps --full` and `gw status`). Renewal keeps the same name, key, and active grants.

`gw` never replaces an identity the gateway still accepts. Running `gw init`
again then reports the existing name (`status: unchanged`) and changes
nothing; use a different `GW_DIR` for a second identity.

When the gateway rejects the identity (its enrollment expired, its client was
cut off or removed, its certificate expired, or the client CA was rotated),
`gw init` replaces it with a new identity and a new name, and prints
`gw: the gateway no longer accepts <old> (<reason>); enrolled as <new>`. A
command that finds its certificate expired, or whose daily renewal is refused,
does the same on its own when a bootstrap token is set. A rejection the
gateway reports in answer to a later request ends that command with an error
that says to run `gw init`. `gw git`, `gw aws`, and `gw run aws` enroll before git or the AWS CLI starts,
and `gw run` replaces an expired certificate in an existing workspace before
starting the program, because the gw helpers those tools run never see the
bootstrap token; they enroll when there is no usable enrollment, costing no
gateway request once enrolled. `gw hcloud` without a project and `gw cf`
without `GW_CLOUDFLARE_GRANT` run the native tool when nothing is enrolled.

Two enrollments are only replaced by `gw init --replace`, never implicitly: one
for a different gateway origin than `GW_ORIGIN`, and a rejected one that `gw`
found in a parent directory rather than in `GW_DIR` or the current directory.
`gw` explains which case applies; set `GW_DIR` to another directory instead to
keep the existing enrollment.

If the stored enrollment cannot be read, inspect the workspace. To start a
fresh enrollment, set `GW_DIR` to a new empty directory and run `gw init`.

Replacing an identity removes superseded workspace keys and their generated
configuration; running `gw aws` or `gw run` afterward generates fresh AWS
configuration for the new identity (recreate any tool settings you saved inside
a prior isolated AWS home). Grants belong to an identity, so the new identity
starts with none. If `gw init` reports a leftover generation it cannot remove,
clear any mount under the reported path and remove that generation before
retrying.

## HTTP API

Direct API clients must verify both the server hostname and the pinned server
leaf public key before sending the bootstrap token or presenting a client
certificate:

1. Generate an ML-DSA-65 private key and a signed PEM PKCS#10 CSR.
2. Send `POST /gw/v1/enroll` with `Authorization: Bearer <bootstrap-token>` and
   JSON `{"origin":"https://gateway.example:8443","csr":"<PEM CSR>"}`. The
   response's `name` is the name the gateway chose.
   (`POST /gw/v1/enroll/check` with `{"origin":"..."}` verifies the bootstrap
   token and returns the current client issuer SPKI digest without allocating a
   name.)
3. Save the returned `certificate` with its private key and present them via
   client TLS on subsequent `/gw/v1/*` requests without the bootstrap token.
4. Send `POST /gw/v1/renew` with the current client certificate and `{}` before
   `not_after`. If `renewed` is true, replace the leaf certificate.
   `GET /gw/v1/capabilities` reports `not_before`, `not_after`, and
   `enrollment_expires_at`; renewal cannot extend `enrollment_expires_at`.
