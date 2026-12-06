# AWS policy verification

The AWS gateway uses three policy placements. `AssumeRole` receives the
template session policy. The first `GetScopedCredentials` reapplies that same
template as an independent scope-down layer. The second applies the generated
grant policy. Testing the grant policy by itself would miss a widening bug:
its `Allow` with `NotAction: sts:*` is meant to intersect with the template,
not grant every non-STS action by itself. Listing both documents as identity
policies unions their allows. See [gateway AWS setup](../internal/aws/README.md)
and [AWS scope-down evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_getscopedcredentials.html).

## What each tool can establish

| Tool | Verifies for this gateway | Limits, credentials, cost and stability |
| --- | --- | --- |
| Go structural tests and STS fake | Inspect generated JSON, exact conditions and canonical CIDRs, the 2,048-character limit, clock boundaries and the three signed requests. Checks the credential/token used at each stage (fresh values on refresh), unchanged template JSON, grant restrictions, durations, source identity and session name. | The fake does not authenticate signatures or enforce AWS policy, compressed token size, or service request context. No credentials or external services. Deterministic clock in the local gateway test. |
| [Act Security IAM Simulate](https://github.com/act-security-labs/iam-simulate) (formerly Cloud Copilot) | Independently evaluates the generated JSON with `NotAction`, `NotResource`, IPv4/IPv6 `NotIpAddress`, `Null`, `BoolIfExists`, date and region predicates. The template is an identity policy and the grant a boundary, so an allow must survive both. Missing keys are omitted from the request map. | Models policy decisions **if** both policies are applied. The fake verifies their placement and the live sandbox checks real enforcement. The offline engine does not model `GetScopedCredentials`, token packing, FAS (forward access session) hops, request context creation, or role-session resource-policy interactions. No AWS credentials or API charges. Node and lockfile install required once. Fixed clock, no network on evaluation. |
| [Moto IAM-like auth](https://docs.getmoto.org/en/latest/docs/iam.html) and [STS coverage](https://docs.getmoto.org/en/latest/docs/services/sts.html) | Useful for mocking `AssumeRole` and AWS service API plumbing with dummy credentials. | Moto calls its authorizer basic and lists `GetScopedCredentials` as unimplemented. It is not a credible oracle for source-IP, FAS or session-layer intersection. No cloud cost. A second emulator would add dependencies without replacing the existing fake or semantic tests. |
| [LocalStack IAM enforcement](https://docs.localstack.cloud/aws/developer-tools/security-testing/iam-policy-enforcement/) and [STS coverage](https://docs.localstack.cloud/aws/services/sts/) | Service emulation and a separate IAM simulator are useful for broader AWS integration suites. | Current enforcement is documented for Base/Ultimate plans, not a credential-free Community baseline. Published STS coverage does not demonstrate `GetScopedCredentials` or nested session-policy and source-context parity. Dummy AWS credentials for emulated APIs, product account/auth token and plan as applicable, Docker/image overhead and version drift. Not selected. |
| [Parliament](https://github.com/duo-labs/parliament) and [Cedar](https://github.com/cedar-policy/cedar) | Parliament lints IAM JSON. Cedar has its own evaluator and IP extension. An [IAM-to-Cedar Go importer](https://pkg.go.dev/github.com/harn3ss/open-infra/policyengine) models a subset, including CIDR conditions. | Neither is a native STS emulator. The importer would need qualification for `NotResource`, dates, missing keys and layer intersection. Translating IAM to a new policy language risks validating the translation instead of the emitted IAM. No credentials or cloud cost for local tools. Deterministic, but model or lint coverage can change. |
| [IAM SimulateCustomPolicy](https://docs.aws.amazon.com/IAM/latest/APIReference/API_SimulateCustomPolicy.html) | AWS evaluates representative action/ARN pairs with typed `ip`, `boolean`, `date` and `string` context entries for `aws:SourceIp`, `aws:ViaAWSService`, `aws:CurrentTime` and `aws:RequestedRegion`. Model intersection with the template in `PolicyInputList` and the grant in the single `PermissionsBoundaryPolicyInputList`. Try an action absent from the template to check that the boundary cannot add permissions. | Signed AWS credentials with only `iam:SimulateCustomPolicy` on `*`. No resources created, no charge for the simulator. The API has no STS scope-down input and does not simulate role-session resource policies. Missing supplied context can produce an [implicit-deny diagnostic](https://docs.aws.amazon.com/IAM/latest/UserGuide/policies_policy-simulator-how-to.html), so the harness skips missing network context only on probes that reference those keys. Synthetic FAS context is not evidence that a real service supplies it. API throttling and catalog/engine changes are possible. |
| [Access Analyzer ValidatePolicy](https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_ValidatePolicy.html) | Static IAM grammar, action/condition catalog and best-practice findings. Validate the template and grant **individually** as `IDENTITY_POLICY`, following all result pages. A broad allow finding on the standalone grant is not an allowance in the composed session. | Signed AWS credentials with `access-analyzer:ValidatePolicy` on `*` in a supported Region. Free, no analyzer resource needed. No concrete request/IP decision, no token issuance or session intersection. Rules and findings can change. |
| [Access Analyzer CheckNoNewAccess](https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_CheckNoNewAccess.html) and [CheckAccessNotGranted](https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_CheckAccessNotGranted.html) | Symbolically compare a new policy against a known baseline, or check that selected actions/resources are not granted. For example, check a grant cannot grant `sts:AssumeRole`, or compare with a baseline with the *same* expiry and resource. It reasons over policy conditions, not operator-supplied request context. | Require the named `access-analyzer:` action on `*`. As of December 2026, the [published examples](https://aws.amazon.com/iam/access-analyzer/pricing/) price custom checks at $0.002 per API call. These calls do not issue credentials or model the independent scoped layers. Avoid checking a changing deadline against a fixed baseline or treating an unsupported condition as proof. Not run by this harness. |
| Live STS and S3 sandbox | Issues real credentials through the gateway handler and inspects both scope layers. Proves real source-IP allows and denies, region/resource/deadline denies, the final `GetScopedCredentials` authorization deny and template narrowing against same-account bucket grants. Optional VPC route proves missing `aws:SourceIp`. | Needs an isolated AWS account, dedicated roles and real S3 fixtures. GitHub-hosted egress can rotate and differ between destinations, IAM changes need propagation, and clocks matter at the cutoff. S3 and runner costs apply. This is the only layer that can verify actual authorization and token issuance. |

## Run without AWS

From the repository root, with the Go toolchain in `go.mod`:

```sh
go test -race ./...
go test -run '^$' -fuzz '^FuzzGrantPolicy$' -fuzztime 15s ./internal/aws
npm ci --ignore-scripts --prefix internal/aws/testdata/iam-offline
go test -tags awsoffline -count=1 -run '^TestAWSOffline' ./internal/aws
```

The structural matrix crosses ten lock modes, three region configurations,
three resource configurations and two date representations. Fuzzing varies
valid target lengths, fixed host prefixes, regions and times. The independent
offline engine adds semantic probes for outside/missing IP, missing
`aws:ViaAWSService`, synthetic service hops, IPv4/IPv6, an adjacent IP still
inside the operator ceiling, just before/at/after the deadline, resource and
region exclusion, the STS deny and template intersection. It requires Node
20+ but no account or cloud calls after `npm ci`. The browser integration
scenario also checks the fixed dual-stack lock on the fake STS request. The
ordinary Go suite checks an agent IPv6 lock inside a dual-stack ceiling.

## Set up the live tests

Use a **dedicated, non-production commercial AWS account**. The workflow is
manual and is restricted to `main`. Build tag `awslive` on its own does not
contact AWS. Each test also requires its own opt-in variable.

### 1. GitHub OIDC and runner permissions

Create the account OIDC provider `https://token.actions.githubusercontent.com`
with client ID (audience) `sts.amazonaws.com`. Create a GitHub environment named
`aws-live` and restrict its deployment branches to `main`. Use required
reviewers if you want a human gate before a run.

This repository uses GitHub's default **immutable** subject format. Read the
configured prefix without requesting or printing an OIDC token.

```sh
gh api repos/rot256/agent-oidc-gateway/actions/oidc/customization/sub \
  --jq '{use_default, use_immutable_subject, sub_claim_prefix}'
```

With `use_default: true` and `use_immutable_subject: true`, the prefix is
`repo:rot256@7559534/agent-oidc-gateway@1483515672`. Both workflow modes run in
the same `aws-live` environment, so GitHub appends `:environment:aws-live`.
The exact `sub` is
`repo:rot256@7559534/agent-oidc-gateway@1483515672:environment:aws-live`.
Do not append a branch suffix. An environment job puts the branch in a separate
`ref` claim, which IAM checks independently. The workflow pins the repository ID,
`main`, the environment and the AWS audience. If adapting it to another
repository, update the repository ID guard and use that repository's actual
subject in AWS. A repository with a custom subject template needs its own
exact subject. See [GitHub's OIDC subject reference](https://docs.github.com/en/actions/reference/security/oidc)
and [AWS's GitHub OIDC condition keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html#condition-keys-wif).

Create a dedicated IAM runner role with this trust policy, substituting your
sandbox account ID for `<account>`.

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"Federated": "arn:aws:iam::<account>:oidc-provider/token.actions.githubusercontent.com"},
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {"StringEquals": {
      "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
      "token.actions.githubusercontent.com:sub": "repo:rot256@7559534/agent-oidc-gateway@1483515672:environment:aws-live",
      "token.actions.githubusercontent.com:ref": "refs/heads/main"
    }}
  }]
}
```

Attach the following permissions to that runner role. The simulator-only path
needs only the first statement. The second is for the sandbox tests. Do not
configure an OIDC-provided source identity on the runner role. The gateway must
be able to set a fresh source identity on the template role, and STS does not
allow changing an inherited one.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": "iam:SimulateCustomPolicy", "Resource": "*"},
    {"Effect": "Allow", "Action": ["sts:AssumeRole", "sts:SetSourceIdentity"], "Resource": "<template-role-arn>"}
  ]
}
```

### 2. Sandbox template and S3 fixtures

Skip this section for simulator-only runs. Create a dedicated template role in
the same account with `MaxSessionDuration: 3600`. Use this trust policy. To run
locally under a different identity, explicitly trust that sandbox principal too
and grant it the same minimal runner permissions. No external ID is used by
the live harness.

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"AWS": "<runner-role-arn>"},
    "Action": ["sts:AssumeRole", "sts:SetSourceIdentity"],
    "Condition": {"StringLike": {
      "sts:RoleSessionName": "grant-gr_*",
      "sts:SourceIdentity": "gateway-gr_*"
    }}
  }]
}
```

Create a general purpose bucket in the **same Region** as the runner
configuration and in the same AWS account as the template role. Use a
DNS-compatible bucket name without dots. Leave Block Public Access enabled and
use SSE-S3 (not SSE-KMS) for these fixtures. Upload three small dummy objects
at exactly `allowed.txt`, `sibling.txt` and `layer-only.txt` at the bucket root.
The suite never writes or deletes anything. Give the template role only these
permissions:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": "sts:GetScopedCredentials", "Resource": "*"},
    {"Effect": "Allow", "Action": "s3:GetObject", "Resource": [
      "arn:aws:s3:::<bucket>/allowed.txt",
      "arn:aws:s3:::<bucket>/sibling.txt",
      "arn:aws:s3:::<bucket>/layer-only.txt"
    ]}
  ]
}
```

Add the following bucket policy for the layer-only object. The fixed role ARN
condition restricts the wildcard principal to that role's sessions. Do not
use an unrestricted public allow or expose any real data.

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": "*",
    "Action": "s3:GetObject",
    "Resource": "arn:aws:s3:::<bucket>/layer-only.txt",
    "Condition": {"ArnEquals": {"aws:PrincipalArn": "<template-role-arn>"}}
  }]
}
```

**Verify once against AWS.** The harness omits `layer-only.txt` from the template
session policy, but leaves it in the role's identity policy so its absence
there cannot explain a downstream deny. Confirm that the parent can read it
via the same-account bucket grant and that the first and final scoped sessions
cannot. This fixture depends on how S3 treats wildcard `Principal` plus exact
`aws:PrincipalArn` for the parent session and the scope-down layers. The first
AWS run may require fixture changes if the parent positive control fails.
That failure does not establish that the template is safe.

`sibling.txt` separates the final exact-resource deny from the template's
narrower allow. The region negative uses the real,
correct S3 endpoint with a deliberately different allowlist, so a redirect or
wrong-region signature is never counted as a deny. The wrong IP test works the
same way with credentials locked to an unrelated public host address. The
agent-mode test tries both addresses inside the same operator ceiling and
requires that only the grant bound to the runner's address works.

### 3. Run by workflow or locally

Set these **GitHub environment variables** on `aws-live`. No access key or other
long-lived credential is needed.

| Variable | Value |
| --- | --- |
| `AWS_LIVE_ACCOUNT_ID` | 12-digit sandbox account ID |
| `AWS_LIVE_REGION` | Region of the regional STS endpoint and fixture bucket |
| `AWS_LIVE_OIDC_ROLE_ARN` | Runner role ARN |
| `AWS_LIVE_TEMPLATE_ROLE_ARN` | Template role ARN (sandbox mode only) |
| `AWS_LIVE_BUCKET` | Fixture bucket name (sandbox mode only) |

From **Actions → AWS live policy verification → Run workflow**, select
`simulator` or `simulator-and-sandbox`. The first requires only the OIDC role
and `iam:SimulateCustomPolicy`. For a local run, use an AWS SDK credential chain
for the authorized sandbox identity:

```sh
export AWS_PROFILE=<sandbox-profile> AWS_REGION=<region>
export GATEWAY_AWS_LIVE_SIMULATOR=1
go test -tags awslive -count=1 -v -run '^TestAWSLivePolicySimulator$' ./internal/aws

export GATEWAY_AWS_LIVE_ROLE_ARN=<template-role-arn> GATEWAY_AWS_LIVE_BUCKET=<bucket>
export GATEWAY_AWS_LIVE_SANDBOX=1
go test -tags awslive -count=1 -v -run '^TestAWSLiveSandbox$' ./internal/aws
```

Substitute actual values for the angle-bracketed placeholders before running.
The public test discovers its IPv4 via `checkip.amazonaws.com`. Set
`GATEWAY_AWS_LIVE_SOURCE_IP` when you know the S3 egress address differs
(for example with a proxy, dual-stack DNS or split routing). If the allowed-IP
control fails, verify the AWS-observed egress or use a runner with fixed egress.
The deadline test waits about 25 seconds and uses the same credentials for
both requests, checking that the underlying STS expiry is still in the future.
An expired-token, transport, bad-region or nonexistent-object response is not
accepted as an authorization deny. Live error output reports only a local
stage and an error class or allowlisted AWS code. It omits SDK messages and
request dumps, which can include signed session-token headers.

### 4. Optional live VPC endpoint probe

On an EC2 instance or runner with an S3 gateway endpoint in the bucket Region,
associate that endpoint with the subnet's route table. The endpoint policy
must allow `s3:GetObject` to `allowed.txt` for the template role. The host also
needs connectivity to regional STS to issue credentials. Run with the same
AWS and sandbox settings as above, and set:

```sh
export GATEWAY_AWS_LIVE_VPCE=1 GATEWAY_AWS_LIVE_VPCE_ID=<vpce-id>
go test -tags awslive -count=1 -v -run '^TestAWSLiveVPCEndpoint$' ./internal/aws
```

The positive control permits the read only with the named `aws:SourceVpce`.
The corresponding IP-locked grant must return `AccessDenied` on that route,
which [does not supply `aws:SourceIp`](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-sourceip).
Do not run the public-egress suite on the same S3 endpoint route. The hosted
workflow does not create a VPC, an endpoint, or an EC2 runner.

### Costs and remaining limits

IAM and STS have no separate API charge. Expect a few dozen S3 requests and a
few bytes of S3 Standard storage per sandbox run, normally fractions of a cent
($0.0004 per 1,000 Standard GETs in the US pricing example). GitHub Actions
minutes, networking/proxies and optional CloudTrail data events are separate.
An S3 gateway endpoint has no additional endpoint charge, but an EC2 runner,
NAT gateway or interface endpoint can cost more than the test itself. See
[S3 pricing](https://aws.amazon.com/s3/pricing/) and [gateway endpoint costs](https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-s3.html).
Delete fixture objects, bucket, temporary network resources and test roles
when no longer needed.

The simulator and public/VPC harness have not been executed against AWS in this
checkout. The offline and simulator matrices model FAS with supplied context;
the live harness does not exercise a real service-to-service hop. For a
deployment that depends on one, use the actual service and dependencies with
a separate fixture, as described in the [manual AWS checks](../internal/aws/README.md#verifying-against-real-aws-before-relying-on-it).
