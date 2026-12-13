# Hetzner tools

Set `GW_CA_FILE` to the absolute path of the gateway service CA PEM. Use
`GW_CA_FILE=system` if your tool already trusts the gateway. A separate CA is
added to the tool's existing Go root trust through `SSL_CERT_FILE`. Go
subprocesses inherit that setting.

```sh
gw add hcloud:read=PROJECT hetzner:storage:read=PROJECT
gw wait
gw hcloud server list
gw hcloud storage-box list
```

When exactly one project has a live grant or standing access, `gw hcloud`
selects it automatically. Set `GW_HCLOUD_PROJECT` to choose among several
(including when a live grant competes with standing access on another project).
To resolve raw secret references, use `gw run hcloud`.

`gw hcloud` gives the native CLI an empty config and isolated home, and clears
inherited `HCLOUD_*` and `HETZNER_*` settings. Run plain `hcloud` to manage
your own contexts. Local commands such as help and version run without
contacting the gateway. An explicit project requires a live grant for service
commands. If you leave the project unset and have no live grant, the native
CLI reports that it needs a token.

`gw` does not cache bearers on disk. On each run, it asks the gateway to
reuse the live project bearer for the same identity and egress IP
(restarting its `derived_ttl` validity) and mints one only if none is live. Use `gw run` to pass
that value directly to a program.

Explicit `--endpoint`, `--hetzner-endpoint` and `--config` flags keep their
native precedence. Use the gateway endpoints for gateway operations. An
explicit endpoint override can send the bearer to the selected server. Only
the gateway accepts the bearer, and gateway use is bound to the peer IP that
issued it and to the project's live grants.

## Terraform and other tools

Use `GW_HCLOUD_PROJECT=PROJECT gw run terraform plan`. When the gateway
also advertises AWS, `gw run` supplies AWS settings automatically; set
`GW_AWS_TARGET` to narrow to one AWS grant.

Leave the Terraform hcloud provider's `token`, `endpoint` and
`endpoint_hetzner` settings unset so it uses the environment supplied by
`gw run`. Provider v1.71.0 can try the public Storage endpoint when
`endpoint_hetzner` is set and `endpoint` is empty.

A bearer is valid for the gateway's `derived_ttl` (default two hours) from
when gw last issued or reused it—or less if the enrollment, client
certificate, or backing grants end first. API calls made with it, including
a running operation, do not extend it.
Re-running `gw run` or `gw hcloud` reuses the live bearer and slides its
expiry forward to `now + derived_ttl` (within those caps), or mints a fresh
one if it has expired. A bearer remains usable from its issuing egress IP
until expiry or loss of access.

## HTTP API

`gw hcloud` and `gw run` mint a project bearer (`audience: "hetzner/<project>"`)
from `POST /gw/v1/bearers` and point tools at `/hcloud/<project>/v1` (Hetzner
Cloud) and `/hetzner/<project>/v1` (Hetzner Storage Boxes) with
`Authorization: Bearer <token>`. Request bodies buffered for policy inspection
are capped at 64 MiB (returning HTTP 413 when exceeded). Policy refusals are
JSON in Hetzner's error shape (`{"error":{"code":...,"message":...}}`) with
the gateway's own codes, never Hetzner's, so Hetzner clients take no
Hetzner-specific path for them: a call no grant covers is `grant_missing` with
the pair in `need` and the `gw add` command in `message` (or, when policy
would refuse the pair, `refused` in `need` and "ask the human" in `message`);
other refusals are `permission_denied` or `invalid_request`. Refusals for a
failing upstream stay plain-text HTTP 502, which Hetzner clients retry by
status. Upstream responses
buffered in memory — pre-flight policy lookups (resource and collection
fetches) and record-scoped DNS zone reads buffered for projection — are also
capped at 64 MiB (returning HTTP 502 when exceeded), while all other upstream
responses stream without a gateway size limit. See
[Fixed bearers](/gw/v1/docs/bearers) for bearer issuance, inspection, and
deletion routes.
