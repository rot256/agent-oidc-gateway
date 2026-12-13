# Stored secrets

`gw tokenize` stores a secret you supply in gateway memory and returns its
`gwref:stored/<id>` reference. The reference is the only handle a stored
secret has: there are no names. Every use of a stored secret goes through a
grant on its reference, like any other permission:

- `token:redeem=gwref:stored/<id>` delivers the value to a program started
  with `gw run`.
- `token:delete=gwref:stored/<id>` deletes the secret.

Neither permission implies the other.

## Store a secret

Pipe the secret on standard input. `gw tokenize` refuses a terminal on stdin,
strips at most one trailing newline (`\n` or `\r\n`), and keeps all other UTF-8
bytes verbatim (NUL bytes are rejected):

```sh
REF="$(generate-secret | gw tokenize --description "Staging database password")"
```

Storing a secret gives you a `token:redeem` and a `token:delete` grant on it
at once, without approval. Their terms are the gateway's `tokenize.lifetimes`
(by default an idle timeout of 30 days, restarted by each redemption, within
the gateway-wide maximum lifetime). `gw status` and `gw tokenize --list` show
them.

`--description` is optional: up to 200 bytes of printable characters and
spaces. It is shown to the people who approve access to the secret, labelled
as written by you. It is not a handle, need not be unique, and is never
logged.

Each value may be up to 64 KiB, and an identity may have stored at most 64
secrets that are not yet deleted (subject to the gateway's total memory
budget).

## Use with `gw run`

Pass the reference as the whole value of an environment variable when launching
a program with [gw run](/gw/v1/docs/run):

```sh
DB_PASS="$REF" gw run ./migrate
```

Each redemption needs a live `token:redeem` grant on the reference and restarts
its idle timeout. Without one, `gw run` exits 4 and prints the `gw add` that asks
for it. Stored secrets share the same pre-launch redemption batch and
environment size limits as [raw grants](/gw/v1/docs/raw). Set
`GW_ALLOW_MISSING=1` to omit variables whose stored secrets are missing or not
granted.

## Share a secret, or get access back

Another agent can redeem a stored secret only by presenting its reference with
`gw add` and getting a grant on it. Usually a human approves it; a gateway
whose policy makes `token:redeem` approval-free grants it at once (`gw caps`
lists such rules under `instant`; they are never standing access, since only
a request can name the reference):

```sh
gw add "token:redeem=$REF"
gw wait
DB_PASS="$REF" gw run ./migrate
```

The gateway refuses a request for a reference that names no stored secret
(`stored_missing`) and says nothing else about it. The approval page shows the
agent that stored the secret and its description. An approved grant has the
usual terms: lifetimes from `lifetimes` and the access entry that covers it,
`--lifetime` and `--refresh`, `gw rm`, revoke and reload.

The same applies to the agent that stored the secret once its own grants end
(they expire, it runs `gw rm`, or the human revokes them): it asks again with
`gw add`, under the same policy as anyone else.

## List and delete

```sh
gw tokenize --list
gw tokenize --delete "$REF"
gw tokenize --delete --all
```

`--list` shows the stored secrets you stored or hold a grant on: reference,
who stored it, description, size, when it was stored and last used, and every
live grant on it with when it ends. Values are never shown, and other agents'
grant IDs are left out.

`--delete <ref>` needs a live `token:delete` grant on the reference; without
one it fails with the `gw add` that asks for it. `--delete --all` deletes every
secret you hold a `token:delete` grant on. Deleting a secret ends every grant
on it, for every agent.

## Lifetime

A stored secret belongs to no identity. It stays until it is deleted, by an
agent under a `token:delete` grant or by the human on the gateway's Stored
secrets page, whatever happens to the agent that stored it (its grants or
enrollment ending, being revoked, Revoke All). It lives in gateway memory
only, so it is also lost when the gateway restarts or locks.

`gw rm --all` releases your grants, including your grants on stored secrets;
the secrets stay.

## HTTP API

Direct API clients authenticate with the workspace client certificate:

- `POST /gw/v1/tokenize` with `{"value":"<utf8-secret>","description":"<text>"}` (description optional) stores a secret and returns `{"ref":"gwref:stored/<id>","redeem_grant":"gr_...","delete_grant":"gr_...","grants_expire_at":"..."}` (`grants_expire_at` is omitted for grants that do not expire).
- `GET /gw/v1/tokenize` returns `{"secrets":[...]}`, the stored secrets this identity stored or holds a grant on, without values.
- `DELETE /gw/v1/tokenize/{id}` deletes one stored secret under a `token:delete` grant (HTTP 204; `grant_missing` with the pair to request, or `stored_missing`); `DELETE /gw/v1/tokenize` deletes every secret this identity holds a `token:delete` grant on (HTTP 204).
- Redeem stored secrets via `POST /gw/v1/raw/redeem` using `{"stored":"<id>","max_value_bytes":N}` items (see [raw secrets](/gw/v1/docs/raw)).
