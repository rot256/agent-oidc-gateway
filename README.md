# Baxter

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="resources/baxter-dark.svg">
  <img align="right" src="resources/baxter.svg" width="112" height="112" alt="Baxter, a schnauzer carrying a key">
</picture>

Baxter is a credential gateway for autonomous agents. It holds credentials on a host separate from the agents, enforces scoped, time-limited grants, and records audit events. Agents use the `bx` client. Requests require human approval through the OIDC UI, unless the operator configures an approval-free rule or lets a decider approve requests that fall within an intent a human has approved.
