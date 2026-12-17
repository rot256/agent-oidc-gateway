# Run programs with Baxter access

`bx run PROG [ARGS...]` passes every argument after the program name to
the program. Use an explicit shell for shell syntax. The program uses your
current directory and terminal, and its own exit status becomes the
command's exit status. The Go runtime on Linux can reopen closed standard
descriptors before launch. In `bx run` and tool wrappers, Go exposes
inherited `SIG_IGN` only for `SIGHUP` and `SIGINT`; inherited `SIGQUIT`,
`SIGTERM`, `SIGPIPE`, `SIGUSR1`, and `SIGUSR2` dispositions are not
preserved for the child.

Ctrl-C interrupts the foreground process group directly. If you interrupt
an interactive job from another process, signal its whole process group.
For a job without a foreground terminal, `bx run` forwards a SIGINT sent to
its own PID to the child.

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

## Forwarding references

Set an environment variable to a whole forwarding reference and run the
program that needs it:

```sh
bx add token:use=example@https://api.example.com
bx wait
EXAMPLE_TOKEN=bxref:token/example@https://api.example.com bx run my-client
EXAMPLE_TOKEN=bxref:token/example@https://api.example.com bx run sh -c \
  'curl --cacert "$EXAMPLE_TOKEN_BX_CA_FILE" -H "Authorization: Bearer $EXAMPLE_TOKEN" "$EXAMPLE_TOKEN_BX_URL/v1/items"'
```

For each reference, the program receives a token for the local relay in
the original variable, its HTTPS URL in `<NAME>_BX_URL`, and the CA bundle
path in `<NAME>_BX_CA_FILE`. Leave both companion names unset before launch.
Use all three values together. The relay accepts the token only for the
duration of this invocation and the selected destination.

Send the local token in the configured header. For Cloudflare, use
`bxref:cloudflare/SCOPE@ZONE` or `bxref:cloudflare/SCOPE@account` with
the `Authorization` header. The relay supplies its own CA. Set `BX_CA_FILE`
only to add extra roots from an absolute PEM file path.

For example, with a secret named `openai-api-key` configured for the OpenAI API,
a Python program using `OpenAI()` can read its settings from the environment.

```sh
OPENAI_API_KEY=bxref:token/openai-api-key@https://api.openai.com \
  bx run sh -c '
    export OPENAI_BASE_URL="$OPENAI_API_KEY_BX_URL/v1"
    export SSL_CERT_FILE="$OPENAI_API_KEY_BX_CA_FILE"
    exec python app.py
  '
```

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
