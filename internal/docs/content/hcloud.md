# Hetzner tools

`bx hcloud` runs the installed CLI against a local HTTPS relay. It supplies
the relay's CA through `SSL_CERT_FILE`. Set `BX_CA_FILE` only if you need to
add extra roots from a PEM file.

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
inherited `HCLOUD_*` and `HETZNER_*` settings. Use the native executable’s full path to manage
your own contexts. Local commands such as help and version run without
contacting Baxter. An explicit project requires a live grant for service
commands. If you leave the project unset and have no live grant, the native
CLI reports that it needs a token.

Each invocation supplies a new local token to the CLI. Keep the supplied
endpoints for Baxter operations. An explicit `--endpoint` or
`--hetzner-endpoint` overrides the corresponding URL and sends the local
token to that server.

## Terraform and other tools

Use `BX_HCLOUD_PROJECT=PROJECT bx run terraform plan`. Programs launched
through `bx run` can also use the [AWS relay](/gw/v1/docs/aws).

Leave the Terraform hcloud provider's `token`, `endpoint` and
`endpoint_hetzner` settings unset so it uses the environment supplied by
`bx run`. Provider v1.71.0 can try the public Storage endpoint when
`endpoint_hetzner` is set and `endpoint` is empty.

## HTTP API

`bx hcloud` and `bx run` obtain a project bearer
(`audience: "hetzner/<project>"`) from `POST /gw/v1/bearers`. Only the
relay uses it when talking to Baxter. The server can reuse a live bearer
for the same identity, project and peer IP. The relay sends requests to
`/hcloud/<project>/v1` (Hetzner Cloud) and `/hetzner/<project>/v1`
(Hetzner Storage Boxes). Request bodies buffered for policy inspection
are capped at 64 MiB (returning HTTP 413 when exceeded). Policy refusals are
JSON in Hetzner's error shape (`{"error":{"code":...,"message":...}}`) with
Baxter's own codes, never Hetzner's, so Hetzner clients take no
Hetzner-specific path for them: a call no grant covers is `grant_missing` with
the pair in `need` and the `bx add` command in `message` (or, when policy
would refuse the pair, `refused` in `need` and "ask the human" in `message`);
other refusals are `permission_denied` or `invalid_request`. Refusals for a
failing upstream stay plain-text HTTP 502, which Hetzner clients retry by
status. Upstream responses
buffered in memory — pre-flight policy lookups (resource and collection
fetches) and record-scoped DNS zone reads buffered for projection — are also
capped at 64 MiB (returning HTTP 502 when exceeded), while all other upstream
responses stream without a Baxter size limit. See
[Fixed bearers](/gw/v1/docs/bearers) for bearer issuance, inspection, and
deletion routes.
