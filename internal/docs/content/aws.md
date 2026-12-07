# AWS credentials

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
