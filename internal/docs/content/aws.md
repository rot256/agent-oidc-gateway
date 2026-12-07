# AWS credentials

Run AWS commands with `gw aws`. AWS loads gateway credentials when a
command needs them. When exactly one grant matches, gw uses it
automatically. Set `GW_AWS_TARGET` to choose among several grants.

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

Set `GW_AWS_SOURCE_IP` alongside `GW_AWS_TARGET` when the grant
requires a specific source IP.

`gw aws-ip` shows the public IPv4 address seen by the lookup service. It
honors `HTTPS_PROXY` and `NO_PROXY`. If AWS traffic takes a different route,
or connects over IPv6, supply its source IP explicitly.

Use `GW_AWS_TARGET=TARGET gw run PROG [ARGS...]` with a tool that reads
AWS config. The tool inherits an isolated home and obtains
credentials through the same gateway helper.

To reuse the shell settings across several commands, write them to a file
and source it. Keep `GW_ORIGIN` and `GW_SERVER_CERT` set in that
shell. The settings file contains no AWS credentials. It changes `HOME`
for the shell, so source it in a subshell or a dedicated shell. Use the
export for tools that read AWS config, and for tools that read files an
AWS command writes.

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

With a live grant, send the same target to `POST /gw/v1/aws/credentials`
using your workspace's client certificate.

```json
{"target":"read@arn:aws:s3:::example-bucket/object"}
```

If the template has `source_ip_from_agent` enabled, send the same
`source_ip` in the grant request and the credential request. Use a single
public IPv4 or IPv6 address inside the template's `source_ips`, if set.
Otherwise omit `source_ip`. A template with fixed `source_ips` restricts
the credentials to those ranges without a client-supplied address.

The response contains `AccessKeyId`, `SecretAccessKey`, `Token`, and
`Expiration` (UTC). Treat it as secret. Credentials last at most 15 minutes
and stop working by the grant, certificate, or enrollment deadline, whichever
comes first. Send a new request before `Expiration` to refresh them. Releasing
a grant blocks new credential requests but does not recall credentials
already issued.
