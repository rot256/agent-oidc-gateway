# Hetzner tools

Set `GW_CA_FILE` to the absolute path of the gateway service CA PEM. Use
`GW_CA_FILE=system` if your tool already trusts the gateway. A separate CA is
added to the tool's existing Go root trust through `SSL_CERT_FILE`. Go
subprocesses inherit that setting.

```sh
gw request hcloud:read=PROJECT hetzner:storage:read=PROJECT --wait
gw hcloud server list
gw hcloud storage-box list
```

When exactly one project has a live grant, `gw hcloud` selects it
automatically. Set `GW_HCLOUD_PROJECT` to choose among several.
To resolve raw secret references, use `gw run hcloud`.

`gw hcloud` gives the native CLI an empty config and isolated home, and clears
inherited `HCLOUD_*` and `HETZNER_*` settings. Run plain `hcloud` to manage
your own contexts. Local commands such as help and version run without
contacting the gateway. An explicit project requires a live grant for service
commands. If you leave the project unset and have no live grant, the native
CLI reports that it needs a token.

The workspace caches the project bearer ID and expiry. Before reuse, the
gateway checks the bearer and returns its value to the same identity and
egress IP. Use `gw run` to pass that value directly to a program.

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

The bearer expires within two hours of issue (or sooner if the grant
ends) and cannot refresh during an operation. Re-running `gw run`
obtains a fresh bearer once the cached one is expired or close to
expiry. An issued bearer remains usable from its issuing egress IP
until expiry or loss of access.

## HTTP API

`gw hcloud` and `gw run` mint a project bearer (`audience: "hetzner/<project>"`)
from `POST /gw/v1/bearers` and point tools at `/hcloud/<project>/v1` (Hetzner
Cloud) and `/hetzner/<project>/v1` (Hetzner Storage Boxes) with
`Authorization: Bearer <token>`. Request bodies buffered for policy inspection
are capped at 64 MiB (returning HTTP 413 when exceeded). Upstream responses
buffered in memory — pre-flight policy lookups (resource and collection
fetches) and record-scoped DNS zone reads buffered for projection — are also
capped at 64 MiB (returning HTTP 502 when exceeded), while all other upstream
responses stream without a gateway size limit. See
[Fixed bearers](/gw/v1/docs/bearers) for bearer issuance, inspection, and
deletion routes.
