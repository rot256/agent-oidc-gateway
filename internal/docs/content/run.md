# Run programs with gateway access

`gw run PROG [ARGS...]` passes every argument after the program name to
the program. Use an explicit shell for shell syntax. The program uses your
current directory and terminal, and its own exit status becomes the
command's exit status. The Go runtime on Linux can reopen closed standard
descriptors and reset some inherited signal dispositions before launch.

For AWS and Hetzner tools, set the provider variables on the invocation:

```sh
GW_AWS_TARGET=AWS_TARGET GW_HCLOUD_PROJECT=PROJECT gw run terraform plan
```

Set `GW_AWS_SOURCE_IP` alongside `GW_AWS_TARGET` when the selected grant
requires it. `GW_AWS_TEMPLATE` is an alternative to `GW_AWS_TARGET`.
With `gw run aws`, the helper combines compatible live grants when AWS asks
for credentials and no target is set. For Hetzner service commands, gw
selects a sole live project up front. If a selection is required, set the
variable shown in the error. Other programs get provider wiring when their
provider variables are set.

An explicit AWS or Hetzner selection requires a reachable gateway and a live
matching grant before launch, even for version checks. With provider selectors
and references unset, local commands such as `gw run aws --version` and
`gw run hcloud version` work offline.

AWS tools use an isolated home and a read-only configuration.
To choose a Terraform CLI config explicitly, set `TF_CLI_CONFIG_FILE` to
an absolute path. Hetzner tools use the gateway’s Cloud and Storage
endpoints when a project grant is available.

Use `gw run` to pass a bearer directly to the program. The workspace
caches the bearer ID and expiry. The gateway supplies the bearer value
when the program starts.

## Forwarding references

Set an environment variable to a whole forwarding reference and run the
program that needs it:

```sh
gw request token:use=example@https://api.example.com --wait
EXAMPLE_TOKEN=gwref:token/example@https://api.example.com gw run my-client
```

The program receives the bearer in `EXAMPLE_TOKEN` and the forwarding base
URL in `EXAMPLE_TOKEN_GW_URL`. Leave both companion names
`EXAMPLE_TOKEN_GW_URL` and `EXAMPLE_TOKEN_GW_CA_FILE` unset before launch.
Configure the program to send the bearer to the supplied URL in the
secret's configured header.

For Cloudflare, use `gwref:cloudflare/SCOPE@ZONE` or
`gwref:cloudflare/SCOPE@account`, matching the scope and target of the grant.
Configure your client for the supplied API base URL and use the bearer in the
`Authorization` header.

Set `GW_CA_FILE` to the gateway service CA PEM path, or to `system` if
the consuming tool already trusts the gateway. For either forwarding reference,
the program receives the generated CA bundle path in its `_GW_CA_FILE`
companion when a PEM path is supplied. Configure the client to use that bundle.

## Raw secret references

With an approved [raw grant](/gw/v1/docs/raw), set the variable to
`gwref:raw/SECRET` or append `#GRANT_ID` to require a specific grant:

```sh
DEPLOY_KEY=gwref:raw/deploy-key gw run deploy
```

`gw run` redeems all raw references together just before starting the program.
Each grant used spends one redemption, even if several variables use it.
The program receives the values in its environment, where it can read and
copy them. References in arguments and inside other environment values pass
through literally.

Once the program starts, the redemption is spent regardless of how it exits.
Without an explicit provider selection, `aws` or `hcloud` can start and then
fail because a provider grant is missing. Request the provider grants first
and use `gw caps` to check your remaining raw redemptions.

By default, a missing or exhausted grant stops the launch without spending
any redemptions. Set `GW_ALLOW_MISSING=1` to omit the affected variables and
run with the rest. After a lost response, use `gw status` to check remaining
redemptions before retrying. A launch that fails after redemption can still
spend a use.

## Tokenized secret references

To pass a secret stored with [gw tokenize](/gw/v1/docs/tokenize), set the
variable to the returned `gwref:own/<name>-<id>` reference:

```sh
API_KEY=gwref:own/service-0123456789abcdef0123456789abcdef gw run my-tool
```

Tokenized references are redeemed in the same pre-launch batch as raw
references, require no approval or redemption budget, and can only be redeemed
by the identity that stored them. Stored secrets are lost on gateway restart.
Set `GW_ALLOW_MISSING=1` to omit variables whose stored secrets are missing or
expired.

## Export a forwarding bearer

Use a private directory and a new filename when a separate shell needs a
token file. The command displays the file path and expiry when stdout is redirected.

```sh
private_dir="$(mktemp -d)" || exit
gw env token example@https://api.example.com --out "$private_dir/token.env" > "$private_dir/status" || exit
. "$private_dir/token.env"
```

This explicit export writes the bearer to disk. The file sets `GW_TOKEN`, `GW_TOKEN_GW_URL`, and `GW_TOKEN_GW_CA_FILE`
when a separate CA bundle is needed. Turn off shell tracing and verbose
input with `set +x` and `set +v` before sourcing it. Delete the file after
use. An issued bearer remains usable from its issuing egress IP until it
expires or access ends.
