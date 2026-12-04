# AWS credential vending

**Use dedicated template roles. Never map them in EKS access entries, legacy
`aws-auth` mappings, Vault AWS IAM auth, or other systems that trust an AWS
role as a login identity.** A vended credential proves membership in the
template role even when its grant is restricted to one resource.
`GetCallerIdentity` requires no permissions and IAM denies cannot block
identity verification. EKS authenticates with a presigned request and Vault
AWS IAM auth uses a signed POST. Both authorize the resulting identity
independently of the gateway grant. Check the template role ARNs against those
systems before enabling a template.
[EKS authentication](https://docs.aws.amazon.com/eks/latest/best-practices/identity-and-access-management.html) ·
[Vault AWS auth](https://developer.hashicorp.com/vault/docs/auth/aws) ·
[GetCallerIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html)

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
   `sts:SetSourceIdentity`. Require `sts:RoleSessionName` to match `grant-gr_*`
   and `sts:SourceIdentity` to match `gateway-gr_*` using `StringLike`. The
   session name includes the first 58 characters of the grant ID. The source
   identity includes its full ID and uses a hyphen because STS forbids colons.
   If configured, require the template's external ID in the trust policy.
   Set each role's IAM `MaxSessionDuration` to one hour.
3. Allow the task's permissions and `sts:GetScopedCredentials` on `*` in both
   the role's permissions and the template's `session_policy`. The gateway
   uses regional STS. Set `aws.region` for the target partition, or use the
   AWS SDK's configured Region with a fallback of `us-east-1`. The global
   STS endpoint does not support scope-down.

The gateway sends the template JSON unchanged to AssumeRole and again as the
first scope-down layer. AWS validates it. The second scope-down layer adds
explicit denies for the grant deadline, any resource restriction, Regions
outside the allowlist, and all STS actions requiring authorization. The
first scope-down layer makes the template apply even to permissions granted
directly to the role session by a resource policy.

Region restrictions apply to the endpoint called through
`aws:RequestedRegion`. For global services such as Route 53, account for the
service's global endpoint Region. Give dependencies their own explicit
permissions in the template. An exact-resource grant blocks operations that
need other resources or require `Resource: "*"`. AWS documents services that
may reject scoped credentials and KMS data-key caching limitations.
[GetScopedCredentials permissions and restrictions](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_getscopedcredentials.html)

## Grants and delivery

The permission is `aws:assume`. The target is `<template>` or
`<template>@<exact-resource-arn>`. In `credential_groups`, a template-only
rule covers that whole template and its exact-resource requests. A rule with a
resource ARN covers only that ARN on that template. Normal approval and
`access: none` both use these rules. See the [agent instructions](agent.md)
for how to give the token to the AWS SDK or CLI.

AssumeRole requires at least 900 seconds. The gateway requests the remaining
grant time clamped to 900 seconds and the template's `max_duration_seconds`
(900–3600, default 900). Keep the default. A higher value extends the parent
session, which the gateway discards after issuance, and adds no time to the
15-minute cap on vended credentials.

The endpoint can issue credentials even in the final second of a grant. The
STS credential can outlive the grant by up to 15 minutes. Its policy denies
AWS actions requiring authorization at the grant deadline captured at
issuance. Requests share a per-target grant cache and can trigger refresh
within 30 seconds of credential expiry. After an issuance failure the endpoint
keeps serving unexpired cached credentials and backs off from 5 seconds to a
maximum of 60 seconds. If the cache is empty or expired it returns HTTP 503
with `Retry-After`. The Go SDK begins checking for refresh five minutes before
expiry, and botocore starts earlier.

Each inline policy must fit within 2,048 characters, and AWS applies a
separate packed-size limit. Successful issuance logs the utilization AWS reports.

## What can outlive revocation

The 15-minute limit applies to the AWS credentials delivered by the gateway.
Derived access can have a separate lifetime:

- Console federation can use a separate console session duration. Whether
  federation accepts these scoped credentials or preserves their policy layers
  remains unverified. Keep template roles' `MaxSessionDuration` at one hour.
  [AWS console federation](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_enable-console-custom-url.html)
- ECR and CodeArtifact can issue authorization tokens that last up to 12 hours
  when permitted. CodeArtifact token issuance requires
  `sts:GetServiceBearerToken`, which the gateway's final layer denies. Review
  token-issuing permissions as part of template setup.
  [ECR tokens](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_GetAuthorizationToken.html) ·
  [CodeArtifact tokens](https://docs.aws.amazon.com/codeartifact/latest/ug/tokens-authentication.html)
- Open connections can persist after the credential expires. Workloads started
  with `iam:PassRole` run with their own role. Permissions that can create
  standing access, such as IAM writes or `kms:CreateGrant`, can also leave
  access behind. Keep these permissions off templates unless you intend to
  allow that persistent access.

## Emergency revocation

1. Revoke the grant in the gateway first to stop vending. Disable fresh
   approvals or automatic grants for affected templates as needed. A role-wide
   cutoff alone still lets a live gateway grant obtain a newer session.
2. For urgent per-grant revocation, attach an explicit `Deny` on
   `Action: "*"` and `Resource: "*"` with `StringEquals` on
   `aws:SourceIdentity` set to the exact audit value `gateway-<grant-id>`.
   Apply it to every IAM role covered by the grant, including roles for other
   templates on the same grant. To revoke older sessions role-wide, use IAM's
   **Revoke active sessions** on each affected role. This adds an
   `aws:TokenIssueTime` cutoff, and scoped children share their parent's issue
   time. Allow for IAM propagation.
3. Contain any derived access in the system that issued it. Remove unintended
   role mappings and revoke derived tokens or terminate connections and
   workloads as appropriate.
   [Revoke role sessions](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html)

### Compromised gateway key

Stop AWS vending in the gateway. In IAM, deactivate the compromised access
key and attach an explicit deny-all (`Action: "*"`, `Resource: "*"`) to the
assume-only user. Then revoke sessions issued before the current time on
every template role the compromised principal could assume, including roles
with no known active grants. If the gateway uses a role through the standard
credential chain, contain that role and revoke its sessions as well.
Investigate and contain derived access separately before restoring vending.
