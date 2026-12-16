# Baxter

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="resources/baxter-dark.svg">
  <img align="right" src="resources/baxter.svg" width="112" height="112" alt="Baxter, a schnauzer carrying a key">
</picture>

Baxter is a self-hosted credential gateway for AI agents.

You give Baxter your credentials. Your agents use familiar tools like `git`, `gh`, and `ssh`. Baxter proxies their requests and checks each action against what you’ve approved for that agent.

You might let an agent read a repository at any time and give it an hour to push to one branch. When you don’t know up front what access a task will need, the agent can describe its **intent** in plain language.

> I’ll find out why CI is failing in `acme/widgets` and open a pull request with a fix.

You approve the intent once. As the agent works, Baxter decides which requests fit that intent. That lets the agent rerun a failed job, push a fix, and open the pull request without stopping for approval at each step.

[Deploy Baxter](docs/deploy.md) · [Set up an agent](docs/setup.md)
