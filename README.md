# agent-oidc-gateway

A credential gateway for autonomous agents. It holds credentials on a host separate from the agents, requires human OIDC/passkey approval per request, enforces scoped time-limited grants, and logs all activity.

## Status

Phase 1 is implemented:

- SOPS-encrypted configuration loader with strict YAML validation, recipient/backend allowlists, and in-process `age-plugin-sym` passphrase unlock
- OIDC authorization via Pushed Authorization Requests (PAR), PKCE, `prompt=consent`, `max_age=0`, and token introspection (targeting providers such as Pocket ID)
- In-memory session, grant, refresh, lease renewal, and revocation service
- Streamable HTTP MCP server (`capabilities`, `request_access`, `access_status`, `refresh_access`, `release_access`, `docs`) over TLS 1.3 (`X25519MLKEM768`)
- Owner and approver web UI (OIDC login, unlock, approve/decline, live sessions, revocation, log tail)
- `gw-connect` transport helper and `gw-gencert` private `.internal` CA/leaf certificate generator

Upstream credential serving (GitHub git worker and typed REST tools, commit signing, box SSH proxying, and tokenized API secret forwarding) is planned for later phases.

## Build and run

Requires Go 1.24+.

```sh
go build ./...
go test -race ./...
```

Generate a private `.internal` CA and agent-facing leaf certificate:

```sh
gw-gencert -out-dir ./certs -dns-name gateway.internal
```

Run the gateway against a SOPS-encrypted config file:

```sh
gateway \
  -config /etc/gateway/gateway.sops.yaml \
  -allowed-recipients age1... \
  -age-key-file /run/credentials/gateway/instance.age
```

See [docs/design.md](docs/design.md) for the full architecture, threat model, protocol flows, and configuration reference.
