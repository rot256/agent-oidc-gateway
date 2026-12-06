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

## Fetch credentials with a credential process

Use one method for every client (AWS CLI, boto3, the Go SDK): a
`credential_process` that fetches the credentials from the gateway with `curl`.
It is the only recipe here, on purpose:

- The container-credentials variables (`AWS_CONTAINER_CREDENTIALS_FULL_URI`)
  rank below several other sources, including legacy `~/.aws` and `~/.boto`
  files, so credentials already on the machine can silently win, and each
  client verifies the gateway's certificate with its own trust store.
  **`AWS_CA_BUNDLE` does not apply to that fetch** (the pinned Go SDK v2 then
  fails with `x509: certificate signed by unknown authority`, verified), so a
  private gateway CA cannot be supplied through it.
- With `curl --cacert` you control exactly which CA verifies the gateway, and an
  explicit profile with a `credential_process` outranks the legacy providers.

Never disable certificate verification (`--no-verify-ssl`, `verify=False`,
`curl -k`, an empty `AWS_CA_BUNDLE`, and similar). A `CERTIFICATE_VERIFY_FAILED`,
`x509: certificate signed by unknown authority` or curl error 60 means trust is
missing; fix the CA. The CA certificate is `ca_cert_path` in
`capabilities().agent`. If it is absent because the gateway's certificate chains
to a CA your system already trusts, drop `--cacert` from the script below.

The script needs `bash`, `curl` and `jq`. Keep the token in a mode-0600 header
file so it never appears in a process list. Replace `<ca_cert_path>`; the Region
in the profile and in `AWS_REGION` must be one this template allows (stated
above). `/work` stands for your absolute workspace path:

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
printf '[profile gateway]\ncredential_process = /work/.gw/aws-creds.sh\nregion = {{region}}\n' > /work/.gw/aws-config
```

Then make the gateway the only credential source. The CLIs and SDKs try several
sources in a fixed order and the first with credentials wins (access keys in the
environment, shared credentials and config profiles, legacy `AWS_CREDENTIAL_FILE`
and `~/.boto`, web identity, container credentials), so credentials already on
the machine would silently win, even after the grant ends. Clear them, select
the profile and set both Region variables (boto3 reads `AWS_DEFAULT_REGION`):

```sh
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_SECURITY_TOKEN AWS_ACCESS_KEY AWS_SECRET_KEY \
      AWS_CREDENTIAL_FILE AWS_DEFAULT_PROFILE AWS_WEB_IDENTITY_TOKEN_FILE AWS_ROLE_ARN AWS_ROLE_SESSION_NAME \
      AWS_CONTAINER_CREDENTIALS_RELATIVE_URI AWS_CONTAINER_CREDENTIALS_FULL_URI \
      AWS_CONTAINER_AUTHORIZATION_TOKEN AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE
export AWS_CONFIG_FILE=/work/.gw/aws-config AWS_SHARED_CREDENTIALS_FILE=/dev/null BOTO_CONFIG=/dev/null
export AWS_PROFILE=gateway AWS_REGION={{region}} AWS_DEFAULT_REGION={{region}} AWS_EC2_METADATA_DISABLED=true
aws sts get-caller-identity
```

`aws sts get-caller-identity` runs after all of this is set. Its ARN must be
`assumed-role/<role>/grant-…`; any other ARN means another source won.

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
