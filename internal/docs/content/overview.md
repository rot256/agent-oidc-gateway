# Gateway agent API

Use the agent HTTPS listener for enrollment and access. The owner UI is on a
separate listener.

- [Enrollment](/gw/v1/docs/enrollment) explains how to set up a workspace identity.
- [Requests](/gw/v1/docs/requests) explains how to inspect, request, and release access.
- [Run programs](/gw/v1/docs/run) explains how to pass selected access and forwarding bearers to a program.
- [Fixed bearers](/gw/v1/docs/bearers) explains how to issue and delete derived bearer tokens.
- [GitHub](/gw/v1/docs/github) lists pull request, issue, and workflow operations.
- [AWS credentials](/gw/v1/docs/aws) explains how to redeem an AWS grant.
- [Hetzner tools](/gw/v1/docs/hcloud) explains how to run hcloud and Terraform with Hetzner grants.
- [Raw secrets](/gw/v1/docs/raw) explains how to request and redeem a raw secret.
- [Tokenized secrets](/gw/v1/docs/tokenize) explains how to store and redeem agent-supplied secrets in gateway memory.
- [SSH](/gw/v1/docs/ssh) explains SSH certificates, Git transport, commit signing, and box access.
- [Capabilities](/gw/v1/capabilities) lists this identity and the gateway's configured permissions.

Only enrollment accepts a bootstrap token. Other routes, including these docs,
require the workspace's client certificate. The permission catalog describes
what can be requested. It does not imply that a provider operation is available
on this listener.

Use `gw --version` to see your installed version. Capabilities reports
`gateway_version` and `min_gw_version`. If the gateway returns HTTP 426,
upgrade gw to the reported minimum or later. This compatibility check uses
the `gw/<version>` User-Agent on `/gw/v1/` requests with a semantic version.
The gateway checks access before returning an upgrade instruction. Clients
without a recognizable version proceed through the usual access checks.
