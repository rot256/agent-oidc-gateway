# agent-oidc-gateway

A credential gateway for autonomous agents. It holds credentials on a host separate from the agents, requires human OIDC/passkey approval per request, enforces scoped time-limited grants, and logs all activity.

## Status

Phase 1 is implemented:

- SOPS-encrypted configuration loader with strict YAML validation, recipient/backend allowlists, and in-process `age-plugin-sym` passphrase unlock
- OIDC UI login via discovery, authorization code + PKCE `S256` + `state` + `nonce`, asymmetric ID-token verification, and configurable groups/username claims (see [docs/identity-providers.md](docs/identity-providers.md))
- In-memory session, grant, refresh, lease renewal, and revocation service (re-checking approver policy on refresh and renewal)
- Streamable HTTP MCP server (`capabilities`, `request_access`, `access_status`, `refresh_access`, `release_access`, `docs`) over TLS 1.3 (`X25519MLKEM768`), authenticated per client with `Authorization: Bearer gwc_…` tokens (`sha256:` digests) and session-to-client binding
- Owner and approver web UI (OIDC login, unlock, approve/decline, live sessions, revocation, log tail)

Upstream credential serving (direct SSH server, GitHub git worker and typed REST tools, commit signing, box SSH proxying, and tokenized API secret forwarding) is planned for later phases.

## Build and run

Requires Go 1.24+.

```sh
go build ./...
go test -race ./...
```

The agent-facing listener requires an ECDSA certificate and key file (from Tailscale, ACME, or a private CA); see the **TLS certificates** section of [docs/design.md](docs/design.md#tls-certificates) for `openssl` examples and client trust setup.

Run the gateway against a SOPS-encrypted config file:

```sh
gateway \
  -config /etc/gateway/gateway.sops.yaml \
  -allowed-recipients age1... \
  -age-key-file /run/credentials/gateway/instance.age
```

See [docs/deploy.md](docs/deploy.md) and [examples/gateway.yaml](examples/gateway.yaml) for deployment instructions and a full example configuration, [docs/design.md](docs/design.md) for the full architecture, threat model, protocol flows, and configuration reference, and [docs/identity-providers.md](docs/identity-providers.md) for OIDC provider requirements.
