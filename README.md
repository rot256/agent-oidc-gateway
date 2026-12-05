# agent-oidc-gateway

A credential gateway for autonomous agents. It holds credentials on a host separate from the agents, enforces scoped, time-limited grants, and records audit events. Requests require human approval through the OIDC UI unless the operator configures an approval-free rule.

## Status

The gateway includes:

- SOPS-encrypted configuration loader with strict YAML validation, recipient/backend allowlists, and in-process `age-plugin-sym` passphrase unlock
- OIDC UI login via discovery, authorization code + PKCE `S256` + `state` + `nonce`, asymmetric ID-token verification, and configurable groups/username claims (see [docs/identity-providers.md](docs/identity-providers.md))
- In-memory session, grant, refresh, lease renewal, and revocation service (re-checking approver policy on refresh and renewal)
- Streamable HTTP MCP server (`capabilities`, `request_access`, `access_status`, `refresh_access`, `release_access`, `docs`) over TLS 1.3 (`X25519MLKEM768`), authenticated per client with `Authorization: Bearer gwc_…` tokens (`sha256:` digests) and session-to-client binding
- Owner and approver web UI (OIDC login, unlock, approve/decline, live sessions, revocation, log tail)
- Direct SSH with session-bound certificates for GitHub git transport, commit signing, and box SSH proxying
- Typed GitHub REST tools for pull requests, issues, and CI
- Tokenized HTTPS forwarding, policy-aware Hetzner Cloud and Storage Box API proxies, scoped Cloudflare token minting, and temporary AWS credentials

## Build and run

Requires Go 1.27.4 or newer (see `go.mod`).

```sh
go build ./...
go test -race ./...
```

Configure an ECDSA certificate and key file for the agent-facing listener (from Tailscale, ACME, or a private CA). The [TLS certificate instructions](docs/design.md#tls-certificates) include OpenSSL examples and client trust setup.

Run the gateway against a SOPS-encrypted config file. For the example 2-of-2 policy, supply both recipients and require two key groups with a threshold of two. Keep the `# gateway-bootstrap` comments above the five bootstrap sections. The example SOPS rule uses `unencrypted_comment_regex` to leave those sections readable during locked startup.

```sh
gateway \
  -config /etc/gateway/gateway.sops.yaml \
  -allowed-recipients age1REPLACE_ME_INSTANCE_AGE_PUBLIC_KEY,age1sym1REPLACE_ME_PASSPHRASE_SYM_RECIPIENT \
  -min-key-groups 2 \
  -min-shamir-threshold 2 \
  -age-key-file /run/credentials/gateway/instance.age
```

Run `gateway -version` to print the build version without a config. The gateway runs credential handling and its listeners in one process.

See [docs/deploy.md](docs/deploy.md) and [examples/gateway.yaml](examples/gateway.yaml) for deployment instructions and a full example configuration, [docs/design.md](docs/design.md) for the full architecture, threat model, protocol flows, and configuration reference, and [docs/identity-providers.md](docs/identity-providers.md) for OIDC provider requirements.

## Contributing

Run the relevant checks locally before opening a PR. CI runs automatically on pushes to `land/**` merge-candidate branches and can also be dispatched manually.
