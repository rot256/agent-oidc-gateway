# Tokenized secrets

`gw tokenize` stores an agent-supplied secret in gateway memory and returns a
`gwref:own/<id>` reference bound to this workspace's enrolled identity.

## Store a secret

Pipe the secret on standard input. `gw tokenize` refuses a terminal on stdin,
strips at most one trailing newline (`\n` or `\r\n`), and keeps all other UTF-8
bytes verbatim (NUL bytes are rejected):

```sh
REF="$(generate-secret | gw tokenize)"
```

Each value may be up to 64 KiB, and each identity may hold at most 64 stored
secrets at a time (subject to the gateway's total memory budget).

## Use with `gw run`

Pass the reference as the whole value of an environment variable when launching
a program with [gw run](/gw/v1/docs/run):

```sh
DB_PASS="$REF" gw run ./migrate
```

Only the identity that stored the secret can redeem it. No human approval or
redemption budget is required, and a stored secret can be redeemed multiple
times until deleted or expired. Stored secrets share the same pre-launch
redemption batch and environment size limits as [raw grants](/gw/v1/docs/raw).
Set `GW_ALLOW_MISSING=1` to omit variables whose stored secrets are missing or
expired.

## Lifetime and deletion

Stored secrets live only in gateway memory:

- Their lifetime is capped by the workspace identity's certificate and
  enrollment expiry.
- They are lost when the gateway restarts, locks, or an owner ends the
  identity's active access. `gw rm --all` releases grants without touching any
  pending request or deleting stored secrets.
- Delete individual secrets (by `gwref:own/<id>` or bare `<id>`) or all stored
  secrets for this identity when done:

```sh
gw tokenize --delete "$REF"
gw tokenize --delete --all
```

## HTTP API

Direct API clients authenticate with the workspace client certificate:

- `POST /gw/v1/tokenize` with `{"value":"<utf8-secret>"}` stores a secret and returns `{"ref":"gwref:own/<id>","expires_at":"..."}`.
- `DELETE /gw/v1/tokenize/{id}` deletes one stored secret (HTTP 204); `DELETE /gw/v1/tokenize` deletes all stored secrets for this identity (HTTP 204).
- Redeem stored secrets via `POST /gw/v1/raw/redeem` using `{"own":"<id>","max_value_bytes":N}` items (see [raw secrets](/gw/v1/docs/raw)).
