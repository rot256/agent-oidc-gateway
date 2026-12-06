## Getting and using credentials

Request access through the gateway as usual. On approval, take the entry in
`tokens` whose `aws_target` matches your request. For an approval-free rule,
`request_access` returns the token. For a human approval, `access_status`
returns it. The token is shown once: store it immediately in a file under
`.gw/` in your workspace (for example `/abs/path/to/workspace/.gw/aws-token`,
mode `0600`) and keep `.gw/` out of Git. If you lose it, call `rotate_token`
for the pair to get a replacement. Never put the token in a command line you
log, a commit or a shared file.

The credentials endpoint accepts the raw `gwt_…` token as the
`Authorization` header value (no `Bearer ` prefix needed; `Bearer gwt_…` also
works). The AWS SDKs send `AWS_CONTAINER_AUTHORIZATION_TOKEN` as exactly that
header value.

Set these in the environment of the AWS CLI or SDK, using absolute paths:

```sh
export AWS_CONTAINER_CREDENTIALS_FULL_URI={{credentials_uri}}
export AWS_CONTAINER_AUTHORIZATION_TOKEN="$(cat /abs/path/to/workspace/.gw/aws-token)"
export AWS_CA_BUNDLE=/abs/path/to/gateway-ca.crt
export AWS_REGION=us-east-1
aws sts get-caller-identity
aws s3 cp s3://example-bucket/config/widgets.json -
```

`AWS_CA_BUNDLE` must name the gateway CA certificate file (the `ca_cert_path`
in `capabilities().agent`, when the operator has set it). The AWS SDK uses one
bundle for the gateway's credentials endpoint and for AWS's own endpoints, so
if the gateway's CA is private and your system trust store lacks it, set
`AWS_CA_BUNDLE` to a file containing both the gateway CA and the public CAs
(for example `cat /abs/path/to/gateway-ca.crt /etc/ssl/certs/ca-certificates.crt
> /abs/path/to/workspace/.gw/aws-ca-bundle.pem`). A
`CERTIFICATE_VERIFY_FAILED` or `x509: certificate signed by unknown authority`
error means trust is missing: fix the bundle. Never disable certificate
verification (`--no-verify-ssl`, `AWS_CA_BUNDLE=""`, `verify=False`, and similar).

Use a Region allowed by the template and an AWS profile without competing
credentials (unset `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and
`AWS_SESSION_TOKEN`, and avoid a `AWS_PROFILE` that supplies credentials). The Go v2 SDK
and botocore accept remote HTTPS endpoints and restrict plain HTTP to loopback
and ECS/EKS credential addresses. The SDK fetches temporary credentials again as
they expire while the gateway grant is active.

An exact resource ARN narrows the template to calls AWS can authorize against
that ARN alone. Calls that need other ARNs or require `Resource: "*"` may fail.
Omitting the ARN requests the whole template. Each returned token is tied to
its approved template and scope.

## Grant lifetime and credential lifetime are independent

The grant lifetime (set by `lifetime` and `refresh` on the pair, for example
`12h`) controls how long you may keep asking the gateway for credentials. Each
set of STS credentials the gateway hands out is separate and short: it lasts at
most 15 minutes, and never beyond the grant deadline. The SDK silently fetches
fresh credentials from the gateway endpoint as they near expiry, so a long grant
does not make an individual credential long-lived. When the grant reaches its
deadline, the endpoint stops vending and the credentials' policy denies AWS
actions from that deadline onward. If the grant is revoked early, the endpoint
stops vending at once, but credentials you already hold keep working until they
expire (at most 15 minutes). A process that caches credentials
itself (a copied `AWS_ACCESS_KEY_ID`, a long job) must re-fetch from the
endpoint rather than assume the grant length. Derived access, such as an open
connection or service token, can have a separate lifetime.

AWS requires an AssumeRole session of at least 15 minutes. The gateway can
still issue credentials with less grant time remaining.

## Source-IP locks

Templates may also enforce a source-IP lock in AWS IAM:

- If `capabilities()` shows `ip-locked: <CIDRs>`, vended credentials only work
  from those public egress CIDRs over public AWS endpoints. Requests from other
  IPs or through VPC endpoints (where `aws:SourceIp` is absent) are denied
  unless made by an AWS service on your behalf (`aws:ViaAWSService`).
- If `capabilities()` shows `requires source_ip`, pass a single globally
  routable public unicast IPv4 or IPv6 address (no CIDR range; private,
  loopback, link-local, CGNAT, documentation, and benchmarking ranges are
  rejected) in the pair's `source_ip` field on
  `request_access`. Find the IPv4 address AWS sees with
  `curl -fsS https://checkip.amazonaws.com` (note that IPv6 and split egress
  paths can differ). If the template also lists an allowed CIDR ceiling, your
  `source_ip` must fall inside it. The approver sees your reported IP, and
  every vend under that grant locks credentials to that exact IP (`/32` or
  `/128`). If your egress IP changes, request access again with the new IP.
  For `source_ip_from_agent` templates, `rotate_token` always requires
  `source_ip` to select the exact handle to rotate (check your live grants in
  `capabilities(session_key)` if you lost a response).
  The automatic (`access: none`) path is excluded for `source_ip_from_agent`
  templates without an operator `source_ips` ceiling, so those pairs require
  human approval (or are rejected if no human approver is configured).
  Because `source_ip` is agent-reported, it limits credential leakage from an
  honest host rather than constraining a malicious agent; any configured
  operator CIDR list is the hard ceiling.
