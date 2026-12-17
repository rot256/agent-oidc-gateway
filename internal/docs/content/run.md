# Run programs with Baxter access

`bx run PROG [ARGS...]` passes every argument after the program name to
the program. Use an explicit shell for shell syntax. The program uses your
current directory and terminal, and its own exit status becomes the
command's exit status. The Go runtime on Linux can reopen closed standard
descriptors before launch. In `bx run` and tool wrappers, Go exposes
inherited `SIG_IGN` only for `SIGHUP` and `SIGINT`; inherited `SIGQUIT`,
`SIGTERM`, `SIGPIPE`, `SIGUSR1`, and `SIGUSR2` dispositions are not
preserved for the child.

For AWS and Hetzner tools, run the tool under `bx run`:

```sh
bx run terraform plan
BX_AWS_TARGET=AWS_TARGET BX_HCLOUD_PROJECT=PROJECT bx run terraform plan
```

`bx run` always strips ambient AWS credentials and overrides shared credential
files (`AWS_SHARED_CREDENTIALS_FILE`, `AWS_CREDENTIAL_PROFILES_FILE`, and
`BOTO_CONFIG` set to `/dev/null`, with `AWS_SDK_LOAD_CONFIG=1` and
`AWS_EC2_METADATA_DISABLED=true`). In an enrolled workspace with a supported
path, it wires a read-only `AWS_CONFIG_FILE` that fetches Baxter credentials
lazily on first AWS use, combining compatible live grants when no target is
set. When `BX_ORIGIN` and a bootstrap token are set, `bx run aws` enrolls on
first use even without a workspace (warning and continuing offline if
enrollment fails while selectors and references are unset), whereas generic
programs such as `bx run terraform plan` without selectors, references, or an
existing workspace stay offline without enrolling; in an existing workspace
with an expired certificate, `bx run` attempts to replace the identity before
writing `AWS_CONFIG_FILE` (once the workspace holds a locally usable identity
and no other selectors or references requiring Baxter are set, preparation
costs no Baxter request while credential vending remains lazy). When no
published generation exists, or when the workspace or `bx` path contains
characters outside the supported AWS path alphabet, `AWS_CONFIG_FILE` is set to
`/dev/null` so generic programs and SDKs load cleanly and find no credentials.
If an existing workspace retains an expired generation (because no bootstrap
token is set, replacement fails with selectors and references unset, or an
inherited parent identity requires explicit `bx init` replacement),
`AWS_CONFIG_FILE` still points at that retained generation: local commands such
as `aws --version` still run, while AWS calls fail in the credential helper
instead of falling back to ambient credentials. If Baxter is unreachable or has no AWS
grants, an AWS call likewise fails via the credential helper instead of falling
back to ambient credentials. Set `BX_AWS_TARGET` and, when required,
`BX_AWS_SOURCE_IP` to select one AWS grant. For Hetzner service commands,
`bx run hcloud` selects a sole live project up front; for other programs such as
Terraform, set `BX_HCLOUD_PROJECT`. If a selection is required, set the
variable shown in the error.

An explicit AWS or Hetzner selection requires a reachable Baxter and a live
matching grant before launch, even for version checks. With provider selectors
and references unset, local commands such as `bx run aws --version` and
`bx run hcloud version` still run offline (with a warning if initial enrollment
or expired-certificate replacement fails).

For generic programs, `bx run` preserves your `HOME` (so configs such as
`~/.gitconfig` and `~/.terraformrc` remain reachable). Only `bx aws` and
`bx run aws` replace `HOME` with an isolated directory. Because `bx run` points
AWS SDKs at Baxter via standard environment variables while keeping
`HOME`, some SDKs may still read files under `~/.aws` — do not keep AWS
credentials in the agent's home directory. Hetzner tools use Baxter’s
Cloud and Storage endpoints when a project grant is available.

For forwarded secrets, `bx` gives the child a fresh local bearer. The relay
obtains a separate bearer from Baxter over the authenticated connection.
Baxter can reuse that bearer across launches while the grant is live.

## Forwarding references

Set an environment variable to a whole forwarding reference and run the
program that needs it:

```sh
bx add token:use=example@https://api.example.com
bx wait
EXAMPLE_TOKEN=bxref:token/example@https://api.example.com bx run my-client
BX_TOKEN=bxref:token/example@https://api.example.com bx run sh -c '
  export SSL_CERT_FILE="$BX_TOKEN_BX_CA_FILE"
  exec my-client --url "$BX_TOKEN_BX_URL"
'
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

Each launch starts a local HTTPS relay on an available loopback port.
Use the URL from `<NAME>_BX_URL` and the CA bundle in `<NAME>_BX_CA_FILE`
for the lifetime of the program. Set `BX_CA_FILE` only to add extra roots.
The local bearer and URL change on the next launch.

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
Without an explicit provider selection, `aws` or `hcloud` can start and then
fail because a provider grant is missing. Request the provider grants first
and use `bx caps --full` to check your remaining raw redemptions.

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
