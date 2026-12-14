# Hetzner tools

Set `BX_CA_FILE` to the absolute path of Bastion service CA PEM. Use
`BX_CA_FILE=system` if your tool already trusts Bastion. A separate CA is
added to the tool's existing Go root trust through `SSL_CERT_FILE`. Go
subprocesses inherit that setting.

```sh
bx add hcloud:read=PROJECT hetzner:storage:read=PROJECT
bx wait
bx hcloud server list
bx hcloud storage-box list
```

When exactly one project has a live grant or standing access, `bx hcloud`
selects it automatically. Set `BX_HCLOUD_PROJECT` to choose among several
(including when a live grant competes with standing access on another project).
To resolve raw secret references, use `bx run hcloud`.

`bx hcloud` gives the native CLI an empty config and isolated home, and clears
inherited `HCLOUD_*` and `HETZNER_*` settings. Run plain `hcloud` to manage
your own contexts. Local commands such as help and version run without
contacting Bastion. An explicit project requires a live grant for service
commands. If you leave the project unset and have no live grant, the native
CLI reports that it needs a token.

`bx` does not cache bearers on disk. On each run, it asks Bastion to
reuse the live project bearer for the same identity and egress IP
(restarting its `derived-ttl` validity) and mints one only if none is live. Use `bx run` to pass
that value directly to a program.

Explicit `--endpoint`, `--hetzner-endpoint` and `--config` flags keep their
native precedence. Use Bastion endpoints for Bastion operations. An
explicit endpoint override can send the bearer to the selected server. Only
Bastion accepts the bearer, and Bastion use is bound to the peer IP that
issued it and to the project's live grants.

## Terraform and other tools

Use `BX_HCLOUD_PROJECT=PROJECT bx run terraform plan`. When Bastion
also advertises AWS, `bx run` supplies AWS settings automatically; set
`BX_AWS_TARGET` to narrow to one AWS grant.

Leave the Terraform hcloud provider's `token`, `endpoint` and
`endpoint_hetzner` settings unset so it uses the environment supplied by
`bx run`. Provider v1.71.0 can try the public Storage endpoint when
`endpoint_hetzner` is set and `endpoint` is empty.

A bearer is valid for Bastion's `derived-ttl` (default two hours) from
when bx last issued or reused it—or less if the enrollment, client
certificate, or backing grants end first. API calls made with it, including
a running operation, do not extend it.
Re-running `bx run` or `bx hcloud` reuses the live bearer and slides its
expiry forward to `now + derived-ttl` (within those caps), or mints a fresh
one if it has expired. A bearer remains usable from its issuing egress IP
until expiry or loss of access.

## HTTP API

`bx hcloud` and `bx run` mint a project bearer (`audience: "hetzner/<project>"`)
from `POST /gw/v1/bearers` and point tools at `/hcloud/<project>/v1` (Hetzner
Cloud) and `/hetzner/<project>/v1` (Hetzner Storage Boxes) with
`Authorization: Bearer <token>`. Request bodies buffered for policy inspection
are capped at 64 MiB (returning HTTP 413 when exceeded). Policy refusals are
JSON in Hetzner's error shape (`{"error":{"code":...,"message":...}}`) with
Bastion's own codes, never Hetzner's, so Hetzner clients take no
Hetzner-specific path for them: a call no grant covers is `grant_missing` with
the pair in `need` and the `bx add` command in `message` (or, when policy
would refuse the pair, `refused` in `need` and "ask the human" in `message`);
other refusals are `permission_denied` or `invalid_request`. Refusals for a
failing upstream stay plain-text HTTP 502, which Hetzner clients retry by
status. Upstream responses
buffered in memory — pre-flight policy lookups (resource and collection
fetches) and record-scoped DNS zone reads buffered for projection — are also
capped at 64 MiB (returning HTTP 502 when exceeded), while all other upstream
responses stream without a Bastion size limit. See
[Fixed bearers](/gw/v1/docs/bearers) for bearer issuance, inspection, and
deletion routes.
