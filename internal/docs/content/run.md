# Run programs with Baxter access

`bx run PROG [ARGS...]` passes every argument after the program name to
the program. Use an explicit shell for shell syntax. The program uses your
current directory and terminal, and its own exit status becomes the
command's exit status. The Go runtime on Linux can reopen closed standard
descriptors before launch. In `bx run` and tool wrappers, Go exposes
inherited `SIG_IGN` only for `SIGHUP` and `SIGINT`; inherited `SIGQUIT`,
`SIGTERM`, `SIGPIPE`, `SIGUSR1`, and `SIGUSR2` dispositions are not
preserved for the child.

For the AWS CLI, run `bx aws`. For SDK calls and other tools, use `bx run`.

```sh
AWS_DEFAULT_REGION=us-east-1 bx run python report.py
BX_HCLOUD_PROJECT=staging bx run terraform plan
```

`bx run` starts the same local [AWS relay](/gw/v1/docs/aws) as `bx aws`.
It removes ambient AWS credentials and endpoint overrides, disables shared
AWS configuration and metadata lookups, and sets `AWS_ENDPOINT_URL` and
`AWS_CA_BUNDLE`. AWS access is checked on the first API call and on each
subsequent request. Local commands such as `bx run aws --version` need no
AWS grant.

Generic programs retain `HOME`. The AWS CLI gets an isolated home.
Keep the agent's home directory free of credentials, since a program
can still open files on its own.

For [Hetzner](/gw/v1/docs/hcloud), `bx run hcloud` selects a sole live
project when possible. For other programs, set `BX_HCLOUD_PROJECT`.
An explicit project selection requires access before launch.

Use `bx run` to pass a bearer directly to the program. `bx` does not cache
bearers on disk; on each launch Baxter reuses the caller's live bearer
(restarting its `derived-ttl` validity) or mints one if none is live.

## Forwarding references

Set an environment variable to a whole forwarding reference and run the
program that needs it:

```sh
bx add token:use=example@https://api.example.com
bx wait
EXAMPLE_TOKEN=bxref:token/example@https://api.example.com bx run my-client
BX_TOKEN=bxref:token/example@https://api.example.com bx run sh -c 'my-client --token "$BX_TOKEN" --url "$BX_TOKEN_BX_URL"'
```

Use any environment variable name the program expects (such as
`EXAMPLE_TOKEN` or `BX_TOKEN`). The program receives the bearer in that
variable and the forwarding base URL in `<NAME>_BX_URL`, without writing
credentials to disk. Leave both companion names `<NAME>_BX_URL` and
`<NAME>_BX_CA_FILE` unset before launch. Configure the program to send the
bearer to the supplied URL in the secret's configured header.

For Cloudflare, use `bxref:cloudflare/SCOPE@ZONE` or
`bxref:cloudflare/SCOPE@account`, matching the scope and target of the grant.
Configure your client for the supplied API base URL and use the bearer in the
`Authorization` header.

Set `BX_CA_FILE` to Baxter service CA PEM path, or to `system` if
the consuming tool already trusts Baxter. For either forwarding reference,
the program receives the generated CA bundle path in its `_BX_CA_FILE`
companion when a PEM path is supplied. Configure the client to use that bundle.

## Raw secret references

With an approved [raw grant](/gw/v1/docs/raw), set the variable to
`bxref:raw/SECRET` or append `#GRANT_ID` to require a specific grant:

```sh
DEPLOY_KEY=bxref:raw/deploy-key bx run deploy
```

`bx run` redeems all raw references together just before starting the program.
Each grant used spends one redemption, even if several variables use it.
The program receives the values in its environment, where it can read and
copy them. References in arguments and inside other environment values pass
through literally.

Once the program starts, the redemption is spent regardless of how it exits.
An AWS or Hetzner request can fail after launch. Check provider access
before combining it with a limited raw grant. Use `bx caps --full` to
check remaining raw redemptions.

By default, a missing or exhausted grant stops the launch without spending
any redemptions. Set `BX_ALLOW_MISSING=1` to omit the affected variables and
run with the rest. After a lost response, use `bx status --full` to check remaining
redemptions before retrying. A launch that fails after redemption can still
spend a use.

## Stored secret references

To pass a secret stored with [bx tokenize](/gw/v1/docs/tokenize), set the
variable to its `bxref:stored/<id>` reference:

```sh
API_KEY=bxref:stored/0123456789abcdef0123456789abcdef bx run my-tool
```

Stored secret references are redeemed in the same pre-launch batch as raw
references. Each needs a live `token:redeem` grant on the reference (the agent
that stored the secret gets one when storing it) and restarts that grant's
idle timeout; there is no redemption budget. Without a grant, `bx run` exits 4
and prints the `bx add` that asks for one. Set `BX_ALLOW_MISSING=1` to omit
variables whose stored secrets are missing or not granted.
