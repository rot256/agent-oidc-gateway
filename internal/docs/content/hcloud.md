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

Use `GW_HCLOUD_PROJECT=PROJECT gw run terraform plan`. Set
`GW_AWS_TARGET` on the same invocation to supply both providers'
settings.

Leave the Terraform hcloud provider's `token`, `endpoint` and
`endpoint_hetzner` settings unset to use the exported environment.
Provider v1.71.0 can try the public Storage endpoint when
`endpoint_hetzner` is set and `endpoint` is empty.

```sh
(
    private_dir="$(mktemp -d)" || exit
    trap 'rm -f -- "$private_dir/hcloud.env"; rmdir -- "$private_dir"' EXIT
    status="$(gw env hcloud --out "$private_dir/hcloud.env")" || exit
    printf '%s\n' "$status"
    . "$private_dir/hcloud.env" || exit
    terraform plan
)
```

The explicit export writes the bearer to a new 0600 file and reports its
path and expiry on stdout.
The file refuses to load while shell tracing or verbose input is enabled.
Turn off both with `set +x` and `set +v` before sourcing it.
The bearer expires at the reported time, within two hours of issue, and
cannot refresh during an operation. Grants can end sooner. Create a fresh
export before retrying an expired operation. Removing the file removes the
exported copy. An issued bearer remains usable from its issuing egress IP
until expiry or loss of access.
