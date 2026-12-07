# Hetzner tools

Set `GW_CA_FILE` to the absolute path of the gateway service CA PEM. Use
`GW_CA_FILE=system` if your tool already trusts the gateway. A separate CA is
added to the tool's existing Go root trust through `SSL_CERT_FILE`. Go
subprocesses inherit that setting.

```sh
gw request hcloud:read=PROJECT hetzner:storage:read=PROJECT --wait
gw use hcloud PROJECT
gw hcloud server list
gw hcloud storage-box list
```

`GW_HCLOUD_PROJECT` takes precedence over the workspace selection. When exactly
one project has a live grant, you can leave both unset. Clear a saved selection
with `gw use none hcloud`.

`gw hcloud` gives the native CLI an empty config and isolated home, and uses
gateway credentials when available. Run plain `hcloud` to manage your own
contexts. When an API command reports a missing token, run `gw env hcloud`
with a private output file to diagnose project, grant or trust settings.
With a working gateway setup, even a local CLI command can issue a bearer.

Explicit `--endpoint`, `--hetzner-endpoint` and `--config` flags keep their
native precedence. Use the gateway endpoints for gateway operations. An
explicit endpoint override can send the bearer to the selected server. Only
the gateway accepts the bearer, and gateway use is bound to the peer IP that
issued it and to the project's live grants.

## Terraform and other tools

Leave the Terraform hcloud provider's `token`, `endpoint` and
`endpoint_hetzner` settings unset to use the exported environment.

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

The export writes a new 0600 file and reports its path and expiry on stdout.
The bearer expires at the reported time, within two hours of issue, and
cannot refresh during an operation. Grants can end sooner. Create a fresh
export before retrying an expired operation. Removing the file removes the
local copy while the bearer remains usable until expiry or loss of access.
