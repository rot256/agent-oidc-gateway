# Tokenized secrets

`gw tokenize` stores an agent-supplied secret in gateway memory and returns a
`gwref:own/<name>-<id>` reference bound to this workspace's enrolled identity.

## Store a secret

Pipe the secret on standard input. `gw tokenize` refuses a terminal on stdin,
strips at most one trailing newline (`\n` or `\r\n`), and keeps all other UTF-8
bytes verbatim (NUL bytes are rejected):

```sh
REF="$(generate-secret | gw tokenize --name db-pass)"
```

`--name` is optional (1 to 40 lowercase ASCII letters, digits, and hyphens;
default `secret`). Each value may be up to 64 KiB, and each identity may hold
at most 64 stored secrets at a time (subject to the gateway's total memory
budget).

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
  identity's active access. `gw release --all` releases grants and pending
  requests without deleting stored secrets.
- Delete individual secrets or all stored secrets for this identity when done:

```sh
gw tokenize --delete "$REF"
gw tokenize --delete --all
```
