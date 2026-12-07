# AWS credentials

Run AWS commands with `gw aws` or `gw run aws`. AWS fetches gateway
credentials when a command needs them. By default, one credential covers
your live AWS grants when they use the same template and source IP binding.
If you hold overlapping grants for the same target and IP, the gateway uses
the one with the latest deadline.

```sh
gw aws sts get-caller-identity --region us-east-1
```

Unlike native `aws`, `gw aws` uses an isolated home and a read-only default
profile. It does not read or modify your AWS config, credentials, or cached
sessions, including during `sso logout`. Use `--region` or `AWS_DEFAULT_REGION`
for the CLI region. Set an endpoint with `--endpoint-url`,
`AWS_ENDPOINT_URL`, or a service-specific variable such as
`AWS_ENDPOINT_URL_STS`. These settings and `AWS_REGION` pass through
unchanged. Paths your shell expands before calling `gw aws`, such as
`~/upload.txt`, are also unchanged.

To select one grant, set `GW_AWS_TARGET` and, if needed, `GW_AWS_SOURCE_IP`.

If grants use different templates or source IP bindings, the gateway lists
targets and IPs you can select. It also asks you to select a target if the
combined policy exceeds STS's 2,048-character or packed size limit. Run
`gw caps` for the full list of live grants.

`gw request --source-ip auto` looks up the public IPv4 address seen by
`checkip.amazonaws.com`, honoring `HTTPS_PROXY` (`http://` or `https://`),
`NO_PROXY`, and `GW_PROXY_CA_FILE`, and requires a public IPv4 response. If
AWS traffic takes a different route, or connects over IPv6, supply the
source IP explicitly.

`gw run PROG [ARGS...]` always strips ambient AWS credentials and overrides
shared AWS credential files (`AWS_SHARED_CREDENTIALS_FILE`,
`AWS_CREDENTIAL_PROFILES_FILE`, and `BOTO_CONFIG` to `/dev/null`, with
`AWS_SDK_LOAD_CONFIG=1` and `AWS_EC2_METADATA_DISABLED=true`) for tools using
the standard AWS shared config and credential chains. In an enrolled workspace
with a supported path, it wires a read-only `AWS_CONFIG_FILE` whose default
profile calls the installed `gw` binary and combines compatible live AWS
grants, just like `gw aws`. With AWS selectors unset, AWS credential
preparation does not contact the gateway until the tool requests credentials.
For generic programs, `gw run` preserves your `HOME`; `gw aws` and `gw run aws`
also use an isolated `HOME` so AWS CLI commands such as `sso logout` cannot
touch caller caches. The installed `gw` path and the workspace path (or
`GW_DIR`) used for AWS config may contain only ASCII letters, digits, spaces,
and `. _ - + / @ , :`. In an unenrolled workspace, both `gw run` and `gw aws`
set `AWS_CONFIG_FILE=/dev/null` so SDKs and local commands such as
`aws --version` load cleanly and find no credentials. In an enrolled workspace
whose workspace or `gw` path contains unsupported characters, `gw run` still
launches generic programs with `AWS_CONFIG_FILE=/dev/null` (no helper), while
`gw aws` and `gw run aws` report the path error. Set `GW_AWS_TARGET` and, if
needed, `GW_AWS_SOURCE_IP` to narrow to one grant. To resolve raw secret
references with the AWS CLI, use `gw run aws`.

Because `gw run` preserves `HOME` for generic programs and directs AWS SDKs to
the gateway through standard environment variables, some SDKs (such as the PHP
SDK web-identity provider or JS SDK v2 SSO bearer tokens) and explicit runtime
configuration (such as JVM system properties via `JAVA_TOOL_OPTIONS` or
credentials set in code) can still read files under `~/.aws`. Do not store AWS
credentials in the agent's home directory.

For EKS, `aws eks update-kubeconfig` writes only cluster details and an
`aws eks get-token` exec plugin (no credentials). Set `KUBECONFIG` (or pass
`--kubeconfig`) to a shared path when running `gw aws eks update-kubeconfig`
followed by `gw run kubectl`, since `gw aws` uses an isolated home while
`gw run kubectl` keeps your `HOME`:

```sh
gw run terraform plan

KUBECONFIG="$PWD/kubeconfig" gw aws eks update-kubeconfig --name "$cluster" --region us-east-1
KUBECONFIG="$PWD/kubeconfig" gw run kubectl get pods
```

Avoid `aws ... login` commands (such as `aws codeartifact login`), which write
bearer tokens into tool config files on disk. Tokens passed to other tools (for
example in index URLs) can also be exposed by those tools in subprocess
arguments or logs.

Check `GET /gw/v1/capabilities` for the configured `aws_templates` and your
`live_grants`. Request `aws:assume` with the template name, or use
`TEMPLATE@EXACT-RESOURCE-ARN` to restrict the grant to one resource.
This example requests access to one S3 object.

```json
{"pairs":[{"permission":"aws:assume","target":"read@arn:aws:s3:::example-bucket/object"}]}
```

With live grants, send `{}` to `POST /gw/v1/aws/credentials` using your
workspace's client certificate to combine them. The gateway returns
HTTP 409 and lists the candidate targets if you need to choose one.
To use one grant, send its exact target.

```json
{"target":"read@arn:aws:s3:::example-bucket/object"}
```

If the template has `source_ip_from_agent` enabled, use a single public
IPv4 or IPv6 address inside the template's `source_ips`, if set. Send
that address in the grant request and when fetching credentials for
that exact target. A request to combine grants uses the approved IP
bindings. A template with fixed `source_ips` uses those ranges.

The response contains `AccessKeyId`, `SecretAccessKey`, `Token`, and
`Expiration` (UTC). Treat it as secret. Each grant limits its own actions,
resources, and conditions. The credential lasts at most 15 minutes and
expires by the earliest deadline across the included grants, certificate,
and enrollment.

AWS can authorize a single API call using permissions from more than one
grant. For example, S3 `CopyObject` can read an object covered by one grant
and write to an object covered by another. The same grants could authorize
a separate download and upload. Every authorization check still needs
permission from an included grant.

Releasing or revoking any included grant stops the gateway from returning
that combined credential and cancels issuance that has yet to commit to
delivery. The next request can use the remaining live grants. Credentials
already issued can still be used under their original limits until they
expire.
