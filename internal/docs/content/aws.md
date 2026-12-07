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
These variables also work in a shell using a targetless `gw env aws` export.

If grants use different templates or source IP bindings, the gateway lists
targets and IPs you can select. It also asks you to select a target if the
combined policy exceeds STS's 2,048-character or packed size limit. Run
`gw caps` for the full list of live grants.

`gw request --source-ip auto` looks up the public IPv4 address seen by
`checkip.amazonaws.com`, honoring `HTTPS_PROXY` (`http://` or `https://`),
`NO_PROXY`, and `GW_PROXY_CA_FILE`, and requires a public IPv4 response. If
AWS traffic takes a different route, or connects over IPv6, supply the
source IP explicitly.

Use `GW_AWS_TARGET=TARGET gw run PROG [ARGS...]` with a tool that reads
AWS config. The tool inherits an isolated home and obtains
credentials through `gw`.
To resolve raw secret references, use `gw run aws`.

To reuse the shell settings across several commands, write them to a file
and source it. Keep `GW_ORIGIN` and `GW_SERVER_CERT` set in that
shell. The settings file contains no AWS credentials, and its AWS config
calls the installed `gw` binary for this workspace enrollment (regenerate
the file if you re-enroll or move `gw`). The installed `gw` path and the
workspace path (or `GW_DIR`) used for AWS config may contain only ASCII
letters, digits, spaces, and `. _ - + / @ , :`. It changes `HOME` for the
shell, so source it in a subshell or a dedicated shell. Use the export for
tools that read AWS config, and for tools that read files an AWS command
writes.

Some AWS commands configure another tool: `aws eks update-kubeconfig`
writes a kubeconfig and `aws codeartifact login` writes tool settings such
as `.pypirc`. Under `gw aws` these files land in the isolated home, not in
your own, and the credential command they install (for example
`aws eks get-token`) also needs the gateway settings. Run the setup and the
tool that uses it in the same subshell:

```sh
gw env aws > aws-env.sh &&
  ( . ./aws-env.sh && aws sts get-caller-identity --region us-east-1 )

( . ./aws-env.sh &&
  aws eks update-kubeconfig --name "$cluster" --region us-east-1 &&
  kubectl get pods )
```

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
