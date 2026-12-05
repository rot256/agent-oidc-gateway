# agent-oidc-gateway

A credential gateway for autonomous agents. It holds credentials on a host separate from the agents, requires human OIDC/passkey approval per request, enforces scoped time-limited grants, and logs all activity.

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

The agent-facing listener requires an ECDSA certificate and key file (from Tailscale, ACME, or a private CA); see the **TLS certificates** section of [docs/design.md](docs/design.md#tls-certificates) for `openssl` examples and client trust setup.

Run the gateway against a SOPS-encrypted config file. For the example 2-of-2 policy, supply both recipients and require two key groups with a threshold of two. Keep the `# gateway-bootstrap` comments above the five bootstrap sections in the example config so SOPS can leave them readable during locked startup.

```sh
gateway \
  -config /etc/gateway/gateway.sops.yaml \
  -allowed-recipients age1REPLACE_ME_INSTANCE_AGE_PUBLIC_KEY,age1sym1REPLACE_ME_PASSPHRASE_SYM_RECIPIENT \
  -min-key-groups 2 \
  -min-shamir-threshold 2 \
  -age-key-file /run/credentials/gateway/instance.age
```

See [docs/deploy.md](docs/deploy.md) and [examples/gateway.yaml](examples/gateway.yaml) for deployment instructions and a full example configuration, [docs/design.md](docs/design.md) for the full architecture, threat model, protocol flows, and configuration reference, and [docs/identity-providers.md](docs/identity-providers.md) for OIDC provider requirements.
