# AWS credentials

Request an `aws:assume` grant (naming a template from `bx caps --full`, or
`TEMPLATE@EXACT-RESOURCE-ARN` to narrow to one resource), then run AWS commands
with `bx aws` or `bx run`:

```sh
bx add aws:assume=read@arn:aws:s3:::example-bucket/object
bx wait
bx aws sts get-caller-identity --region us-east-1
```

When the operator makes an AWS rule approval-free, `aws:assume` is standing
access: no `bx add` is needed, `bx caps` lists the rule under `standing`, and
with only one such target `BX_AWS_TARGET` is not needed either. If the
template binds credentials to your source IP, Bastion keeps one public IP
for you. When it has none, `bx aws` and `bx run` look up your public IP (as
`--source-ip auto` does, or use `BX_AWS_SOURCE_IP`), send it and retry; when
an AWS command fails with an AWS error (exit status 254 or 255, or 1 for a
failed S3 transfer) after your address changed, bx looks it up once and sends the new one for the next
command. None of this prints anything. Only an
address the template does not allow, or a lookup that cannot be done, is
reported.

To recheck the address, bx runs aws as its child instead of in its place, and
a few signals reach aws differently. Ctrl-C and Ctrl-\ on a terminal, and any
signal sent to bx's process group, reach aws directly, as they would anyway.
A SIGINT sent to bx's process ID alone does not reach aws. A SIGTERM or
SIGHUP sent to bx's process group reaches aws twice, directly and forwarded
by bx. Most aws commands end on the first; `aws amplifygen3 local run` takes
the second as an interrupt of its dev server's shutdown, and about 1 in 70
such stops takes 12 seconds instead of a fraction of one. To
stop it, send SIGINT to the process group or SIGTERM to bx's process ID.

AWS fetches Bastion credentials lazily when a command needs them. By default,
one credential covers your live AWS grants when they share the same template and
source IP binding (using the latest deadline when overlapping grants cover the
same target and IP). To select one grant explicitly, set `BX_AWS_TARGET` and, if
needed, `BX_AWS_SOURCE_IP`.

Unlike native `aws`, `bx aws` uses an isolated home and a read-only default
profile. It does not read or modify your AWS config, credentials, or cached
sessions, including during `sso logout`. Use `--region` or `AWS_DEFAULT_REGION`
for the CLI region. Set an endpoint with `--endpoint-url`,
`AWS_ENDPOINT_URL`, or a service-specific variable such as
`AWS_ENDPOINT_URL_STS`. These settings and `AWS_REGION` pass through
unchanged. Paths your shell expands before calling `bx aws`, such as
`~/upload.txt`, are also unchanged.

If grants use different templates or source IP bindings, or if their combined
policy exceeds STS's 2,048-character or packed size limit, Bastion lists
targets and IPs you can select with `BX_AWS_TARGET` (and `BX_AWS_SOURCE_IP`).
Run `bx caps --full` for the full list of configured `aws_templates` and `live_grants`.

By default, AWS templates bind vended credentials to an agent-reported source IP
unless the operator explicitly disables it (`source_ip_from_agent=false` in
`bx caps --full`). When `--source-ip` is omitted on `bx add` for a bound template,
`bx` automatically looks up the public IPv4 address seen by
`checkip.amazonaws.com` (the same as `--source-ip auto`), honoring `HTTPS_PROXY`
(`http://` or `https://`), `NO_PROXY`, and `BX_PROXY_CA_FILE`, and requires a
public IPv4 response. Pass `--source-ip <ip>` to override when AWS traffic takes
a different route, uses IPv6, or cannot reach `checkip.amazonaws.com`:

```sh
bx add aws:assume=readonly
bx add aws:assume=readonly --source-ip 203.0.113.10
bx wait
```

The HTTP API (`POST /gw/v1/requests`, `POST /gw/v1/aws/credentials`, and
`bx add --json`) does not perform an automatic lookup and rejects requests
to a bound template without `source_ip` using error code `source_ip_required`.

`bx run PROG [ARGS...]` always strips ambient AWS credentials and overrides
shared AWS credential files (`AWS_SHARED_CREDENTIALS_FILE`,
`AWS_CREDENTIAL_PROFILES_FILE`, and `BOTO_CONFIG` to `/dev/null`, with
`AWS_SDK_LOAD_CONFIG=1` and `AWS_EC2_METADATA_DISABLED=true`) for tools using
the standard AWS shared config and credential chains. In an enrolled workspace
with a supported path, it wires a read-only `AWS_CONFIG_FILE` whose default
profile calls the installed `bx` binary and combines compatible live AWS
grants, just like `bx aws`. Credential vending itself stays lazy until the tool
requests credentials. When `BX_ORIGIN` and a bootstrap token are set and the
workspace has no usable enrollment (none yet, or an expired certificate),
`bx aws` and `bx run aws` enroll once before starting the AWS CLI, and `bx run`
replaces an expired certificate in an existing workspace (failing if
`BX_AWS_TARGET` is set, or warning and continuing otherwise); once the
workspace holds a locally usable identity and no selectors requiring Bastion or
references are set, preparation contacts nothing until credentials are
requested. For generic programs, `bx run` preserves your `HOME`; `bx aws` and
`bx run aws` also use an isolated `HOME` so AWS CLI commands such as
`sso logout` cannot touch caller caches. The installed `bx` path and the
workspace path (or `BX_DIR`) used for AWS config may contain only ASCII letters,
digits, spaces, and `. _ - + / @ , :`. When no published generation exists (for
example when no workspace is enrolled, when initial enrollment fails with
selectors unset, or for a generic `bx run` outside any workspace), `bx run` and
`bx aws` set `AWS_CONFIG_FILE=/dev/null` so SDKs and local commands such as
`aws --version` load cleanly and find no credentials. When an existing
workspace retains an expired generation (for example when no bootstrap token is
set, when replacement fails with selectors unset, or when an inherited parent
identity requires explicit `bx init` replacement), `bx run` and `bx aws` still
wire `AWS_CONFIG_FILE` to that retained generation so local commands such as
`aws --version` still run, while AWS API calls fail in the credential helper
instead of falling back to ambient credentials. In an enrolled workspace
whose workspace or `bx` path contains unsupported characters, `bx run` still
launches generic programs with `AWS_CONFIG_FILE=/dev/null` (no helper), while
`bx aws` and `bx run aws` report the path error. To resolve raw secret
references with the AWS CLI, use `bx run aws`.

Because `bx run` preserves `HOME` for generic programs and directs AWS SDKs to
Bastion through standard environment variables, some SDKs (such as the PHP
SDK web-identity provider or JS SDK v2 SSO bearer tokens) and explicit runtime
configuration (such as JVM system properties via `JAVA_TOOL_OPTIONS` or
credentials set in code) can still read files under `~/.aws`. Do not store AWS
credentials in the agent's home directory.

For EKS, `aws eks update-kubeconfig` writes only cluster details and an
`aws eks get-token` exec plugin (no credentials). Set `KUBECONFIG` (or pass
`--kubeconfig`) to a shared path when running `bx aws eks update-kubeconfig`
followed by `bx run kubectl`, since `bx aws` uses an isolated home while
`bx run kubectl` keeps your `HOME`:

```sh
bx run terraform plan

KUBECONFIG="$PWD/kubeconfig" bx aws eks update-kubeconfig --name "$cluster" --region us-east-1
KUBECONFIG="$PWD/kubeconfig" bx run kubectl get pods
```

Avoid `aws ... login` commands (such as `aws codeartifact login`), which write
bearer tokens into tool config files on disk. Tokens passed to other tools (for
example in index URLs) can also be exposed by those tools in subprocess
arguments or logs.

## HTTP API

Inspect `aws_templates` and `live_grants` via `GET /gw/v1/capabilities` and
request access via `POST /gw/v1/requests` (include `"source_ip"` whenever the
template has `"source_ip_from_agent": true`, which is the default):

```json
{"pairs":[{"permission":"aws:assume","target":"read@arn:aws:s3:::example-bucket/object","source_ip":"198.51.100.10"}]}
```

With live grants, send `{}` to `POST /gw/v1/aws/credentials` using your
workspace's client certificate to combine compatible grants (HTTP 409 lists
candidate targets when explicit selection is required), or send an exact target
(plus `"source_ip"` when the template has `"source_ip_from_agent": true`;
omitting it while you hold a grant for the target returns HTTP 400 with code
`source_ip_required`, and with nothing granted or standing HTTP 403
`grant_missing`). For standing access, `source_ip_required` means Bastion
has no source IP for you yet: resend with `"source_ip"`, with or without the
target, which Bastion keeps until you send another. `ReportedSourceIP` in
the response names the address standing credentials are bound to:

```json
{"target":"read@arn:aws:s3:::example-bucket/object","source_ip":"198.51.100.10"}
```

The response contains `AccessKeyId`, `SecretAccessKey`, `Token`, and
`Expiration` (UTC). Treat it as secret. Each grant limits its own actions,
resources, and conditions. The credential lasts at most 15 minutes and
expires by the earliest deadline across the included grants, certificate,
and enrollment.

AWS can authorize a single API call using permissions from more than one
included grant (for example S3 `CopyObject` across two granted objects); every
authorization check must still be allowed by an included grant. Releasing or
revoking any included grant stops Bastion from issuing that combined
credential and cancels uncommitted issuance; credentials already vended remain
usable under their inline policy limits until they expire.
