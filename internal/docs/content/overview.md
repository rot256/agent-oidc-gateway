# Gateway agent API

Use the agent HTTPS listener for enrollment and access. The owner UI is on a
separate listener.

- [Enrollment](/gw/v1/docs/enrollment) explains how to set up a workspace identity.
- [Requests](/gw/v1/docs/requests) explains how to inspect, request, and release access.
- [Capabilities](/gw/v1/capabilities) lists this identity and the gateway's configured permissions.

Only enrollment accepts a bootstrap token. Other routes, including these docs,
require the workspace's client certificate. The permission catalog describes
what can be requested. It does not imply that a provider operation is available
on this listener. This version does not expose provider credential or operation
routes.
