## Getting the token

Request access through the gateway as usual. On approval, take the entry in
`tokens` whose `aws_target` equals exactly the target you requested (the bare
template name, or `<template>@<exact-arn>`; for a template that needs a
`source_ip`, the entry whose `source_ip` is yours). For an approval-free rule,
`request_access` returns the token. For a human approval, `access_status`
returns it. The token is shown once: write it immediately to a file under `.gw/`
in your workspace (for example `/work/.gw/aws-token`, mode `0600`; `/work` stands
for your absolute workspace path) and keep `.gw/` out of Git. If you lose it,
call `rotate_token` for the same permission and target. Never put the token in a
command line you log, a commit or a shared file.

The credentials endpoint accepts the raw `gwt_…` token as the `Authorization`
header value (`Bearer gwt_…` also works).

Use a Region allowed by the template (stated above) as `AWS_REGION`. The actions
and resources the template may use are stated only in the template description
above; the gateway does not show the underlying policy.

## Make the gateway the only credential source

The AWS CLI and SDKs try several credential sources in a fixed order, and the
first one that has credentials wins: access keys in the environment, shared
config and credentials profiles, web identity, then container credentials.
Credentials already present on the machine would silently win over the gateway's
and your calls would run under the wrong identity, even after the grant ends.
Clear them and point the tools at files you control:

```sh
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_SECURITY_TOKEN AWS_ACCESS_KEY AWS_SECRET_KEY \
      AWS_WEB_IDENTITY_TOKEN_FILE AWS_ROLE_ARN AWS_ROLE_SESSION_NAME AWS_DEFAULT_PROFILE \
      AWS_CONTAINER_CREDENTIALS_RELATIVE_URI AWS_CONTAINER_CREDENTIALS_FULL_URI \
      AWS_CONTAINER_AUTHORIZATION_TOKEN AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE
export AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true
```

Then verify which identity you have: `aws sts get-caller-identity` must show
`assumed-role/<role>/grant-…`. Any other ARN means another source won.

## Trusting the gateway's TLS certificate

Never disable certificate verification (`--no-verify-ssl`, `verify=False`, an
empty `AWS_CA_BUNDLE`, and similar). A `CERTIFICATE_VERIFY_FAILED` or
`x509: certificate signed by unknown authority` error means trust is missing;
fix the trust, not the check.

The CA certificate is `ca_cert_path` in `capabilities().agent`.
**`AWS_CA_BUNDLE` does not apply to the credentials fetch.** It sets the CA for
calls to AWS services, but the container-credentials request that reaches this
gateway uses its own HTTP client. With the Go SDK v2 version this gateway is
built against, `AWS_CA_BUNDLE` leaves the request failing with `x509:
certificate signed by unknown authority` (verified); the AWS CLI v2 and botocore
container-credentials fetchers likewise build their own HTTP session (read in
their source, not verified here). Choose by trust:

**A. The gateway's certificate chains to a CA your system already trusts.** Use
the container-credentials variables directly:

```sh
export AWS_CONTAINER_CREDENTIALS_FULL_URI={{credentials_uri}}
export AWS_CONTAINER_AUTHORIZATION_TOKEN="$(cat /work/.gw/aws-token)"
export AWS_CONFIG_FILE=/dev/null AWS_REGION=<region>
aws sts get-caller-identity
```

**B. The gateway uses a private CA (works for every client).** Use a
`credential_process` that fetches the credentials with `curl --cacert`. It works
for the AWS CLI, boto3 and the Go SDK (verified with the Go SDK), refreshes
automatically from the `Expiration` field, and needs `curl` and `jq`. Keep the
token in a mode-0600 header file so it never appears in a process list:

```sh
umask 077
printf 'Authorization: %s\n' "$(cat /work/.gw/aws-token)" > /work/.gw/aws-header
cat > /work/.gw/aws-creds.sh <<'EOF'
#!/bin/bash
set -euo pipefail
curl -fsS --cacert '<ca_cert_path>' -H @/work/.gw/aws-header '{{credentials_uri}}' \
  | jq '{Version: 1, AccessKeyId, SecretAccessKey, SessionToken: .Token, Expiration}'
EOF
chmod 700 /work/.gw/aws-creds.sh
printf '[profile gateway]\ncredential_process = /work/.gw/aws-creds.sh\nregion = <region>\n' > /work/.gw/aws-config
export AWS_CONFIG_FILE=/work/.gw/aws-config AWS_PROFILE=gateway AWS_REGION=<region>
aws sts get-caller-identity
```

(Go SDK only, an alternative to B: the Go standard library honours
`SSL_CERT_FILE` for the credentials fetch, verified, but it replaces the system
roots for every request of that process. Point it at a file containing both the
gateway CA and the public CAs, or calls to AWS will fail verification, and set it
before the process starts.)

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
expire (at most 15 minutes). A process that caches credentials itself (a copied
`AWS_ACCESS_KEY_ID`, a long job) must re-fetch from the endpoint rather than
assume the grant length. Derived access, such as an open connection or service
token, can have a separate lifetime.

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
