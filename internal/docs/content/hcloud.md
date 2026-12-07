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

`gw hcloud` gives the native CLI an empty config and isolated home, and clears
inherited `HCLOUD_*` and `HETZNER_*` settings. Run plain `hcloud` to manage
your own contexts. An unconfigured workspace can run local hcloud commands.
When gateway settings are present, `gw hcloud` checks access before
launching any command. The first call can issue a bearer even for local use.

`gw` keeps each project's bearer in a private file in the enrollment
generation and checks with the gateway before reusing it. It replaces a
deleted bearer or one close to expiry. The gateway allows
64 live bearers per identity. For a series of native calls, source one export
in a subshell and run plain `hcloud` in that shell.

Explicit `--endpoint`, `--hetzner-endpoint` and `--config` flags keep their
native precedence. Use the gateway endpoints for gateway operations. An
explicit endpoint override can send the bearer to the selected server. Only
the gateway accepts the bearer, and gateway use is bound to the peer IP that
issued it and to the project's live grants.

## Terraform and other tools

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

The export writes a new 0600 file and reports its path and expiry on stdout.
The file refuses to load while shell tracing or verbose input is enabled.
Turn off both with `set +x` and `set +v` before sourcing it.
The bearer expires at the reported time, within two hours of issue, and
cannot refresh during an operation. Grants can end sooner. Create a fresh
export before retrying an expired operation. Removing the file removes the
exported copy. An issued bearer remains usable from its issuing egress IP
until expiry or loss of access.
