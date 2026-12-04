# AWS credential vending

See [the example gateway config](../../examples/gateway.yaml) for the `aws`
section and its access-list rule. Each template names an IAM role, a base JSON
session policy, and optionally an external ID, allowed endpoint Regions, maximum
duration in seconds, and a public description. Agents see templates in
`capabilities` and can read `docs("aws:example-role")`.

## AWS setup

1. Give the gateway a principal that can call `sts:AssumeRole` and
   `sts:SetSourceIdentity` on the configured role ARNs. Set `aws.access_key_id`
   and `aws.secret_access_key` in the SOPS-encrypted config for an assume-only
   IAM user, or leave both unset for the standard AWS credential chain.
   An assumed gateway identity must allow the gateway to set a fresh source
   identity for each grant. AWS preserves an existing source identity across
   role chaining.
2. Trust that principal in each role's trust policy with `sts:AssumeRole` and
   `sts:SetSourceIdentity`. The session name starts with `grant-` and contains
   the first 58 characters of the gateway grant ID. The source identity is
   `gateway-<grant-id>`, using a hyphen because STS forbids colons in this
   field. If configured, require the template's external ID in the trust
   policy.
3. Give the role the task's permissions and allow `sts:GetScopedCredentials`
   on `*`. The gateway calls a regional STS endpoint. Set `aws.region` for the
   target partition, or use the AWS SDK's configured Region with a fallback of
   `us-east-1`. The global STS endpoint does not support scope-down.

The gateway includes the template's policy in both the role session and its
scope-down layer. It adds explicit denies for the grant deadline, any resource
restriction, and endpoint Regions outside the allowlist. The role session can
call `GetScopedCredentials`. The delivered credentials explicitly deny all
STS actions requiring authorization. AWS actions such as `GetCallerIdentity`
that require no permission can still return identity information.

Region restrictions apply to the AWS endpoint called through
`aws:RequestedRegion`. For global services such as Route 53, account for the
service's global endpoint Region. Give dependencies their own explicit
permissions in the template. An exact-resource grant blocks operations that
need other resources or require `Resource: "*"`. AWS documents services that
may reject scoped credentials and KMS data-key caching limitations. Verify
service-specific behavior before relying on a narrow policy for that service.
[GetScopedCredentials permissions and restrictions](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_getscopedcredentials.html)

## Grants and delivery

The permission is `aws:assume`. The target is `<template>` or
`<template>@<exact-resource-arn>`. In `credential_groups`, a template-only
rule covers that whole template and its exact-resource requests. A rule with a
resource ARN covers only that ARN on that template. Normal approval and
`access: none` both use these rules. See the [agent instructions](agent.md)
for how to give the token to the AWS SDK or CLI.

The gateway sets the AssumeRole duration to the lesser of the remaining grant
lifetime and `max_duration_seconds` (defaults to 900 seconds, with a supported
range of 900–3600 for role chaining). The scoped credential lasts at most 15 minutes and expires before the parent
session or the grant deadline.
Requests share a per-token cache. Within 30 seconds of expiry, a request can
open a new STS session if at least 900 seconds of grant time remain. The AWS
SDK for Go v2 starts checking for a refresh five minutes before expiry, and
botocore starts earlier. Repeated endpoint calls within that window can return
the same cached credentials. Each inline policy must fit within 2,048
characters. AWS also applies a separate packed-size limit. Successful issuance
logs the utilization AWS reports.

## Revocation

Revoking a grant immediately disables its gateway token. Previously delivered
AWS credentials can still be used until their expiration or the IAM grant
deadline. The maximum residual lifetime is 15 minutes.
The gateway never delivers the parent credentials.

For an urgent per-grant revocation, an AWS administrator can attach an explicit
`Deny` to the role on `Action: "*"` and `Resource: "*"`, with
`StringEquals` on `aws:SourceIdentity` set to the exact audit value
`gateway-<grant-id>`. To revoke older sessions for the whole role, use IAM's
Revoke active sessions action, which adds an `aws:TokenIssueTime` cutoff.
Scoped children share their parent's issue time. IAM policy propagation can
delay either revocation.
[Revoke role sessions](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html)
