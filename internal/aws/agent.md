Request access through the gateway as usual. On approval, take the entry in
`tokens` whose `aws_target` matches your request. For an approval-free rule,
`request_access` returns the token. For a human approval, `access_status` returns
it. Save it when returned. The endpoint accepts the raw `gwt_…` token in the
`Authorization` header.

Set these in the environment of the AWS CLI or SDK:

```sh
export AWS_CONTAINER_CREDENTIALS_FULL_URI=https://agent.example.com/aws/creds/example-role
export AWS_CONTAINER_AUTHORIZATION_TOKEN="$GATEWAY_AWS_TOKEN"
export AWS_REGION=us-east-1
```

Use the agent listener's HTTPS origin and the returned token's `destination`.
Use a Region allowed by the template and an AWS profile without competing
credentials. The Go v2 SDK and botocore accept remote HTTPS endpoints and restrict plain
HTTP to loopback and ECS/EKS credential addresses. The SDK fetches temporary
credentials again as they expire while the gateway grant is active.

An exact resource ARN narrows the template to calls AWS can authorize against
that ARN alone. Calls that need other ARNs or require `Resource: "*"` may fail.
Omitting the ARN requests the whole template. Each returned token is tied to
its approved template and scope.

AWS requires an AssumeRole session of at least 15 minutes. The gateway can
still issue credentials with less grant time remaining. Once the grant ends
or is revoked, the endpoint stops vending. Delivered STS credentials last up
to 15 minutes and their policy denies AWS actions requiring authorization
from the grant deadline onward. Derived access, such as an open connection
or service token, can have a separate lifetime.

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
