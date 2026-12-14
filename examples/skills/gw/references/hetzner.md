# Hetzner

`gw hcloud` runs the native `hcloud` CLI against the gateway for one project.
`gw run` gives the same access to Terraform and other tools.

## Examples

```sh
gw caps --full                            # hetzner_projects: <project> ...
gw add hcloud:read=<project>              # staging: standing; prod: needs approval
gw wait                                   # only if gw add printed approval_url
GW_HCLOUD_PROJECT=<project> gw hcloud server list
```

Whether read needs approval depends on the project: under the usual policy
reading `staging` is standing access (no `gw add` needed) and `prod` needs
approval; `gw caps --full` lists each project's `standing` pairs. Storage Box and DNS
permissions are granted only where a config rule allows them; otherwise
`gw add` refuses them with `permission_denied`, as the usual policy does:

```sh
gw add hetzner:storage:read=<project>     # refused
```

Where a rule allows it, run `gw wait` if `gw add` printed an `approval_url`,
then:

```sh
GW_HCLOUD_PROJECT=<project> gw hcloud storage-box list
```

Write access. The usual policy allows `hcloud:write` only on `prod`, with
approval; `staging` is read-only there, so `gw add` refuses it:

```sh
gw add hcloud:write=<project>             # prod: needs approval; staging: refused
gw wait
GW_HCLOUD_PROJECT=<project> gw hcloud server create --name dev-1 --type <type> --image <image>
```

Limit write to resources with a label. The label key must be listed in the
project's `scope_label_keys` in `gw caps --full`; otherwise the pair is refused. The
usual policy lists none:

```sh
gw add 'hcloud:write=<project>[env=dev]'  # refused (invalid_pairs)
```

Where the key is listed, once the pair is granted:

```sh
GW_HCLOUD_PROJECT=<project> gw hcloud server create --name dev-1 --type <type> --image <image> --label env=dev
```

DNS for one zone or one record:

```sh
gw add hcloud:dns=<project>/example.com       # refused
gw add hcloud:dns=<project>/example.com/www   # refused
```

Terraform (leave the provider's `token`, `endpoint`, `endpoint_hetzner` unset):

```sh
GW_HCLOUD_PROJECT=<project> gw run terraform plan
```

## Permissions

| Permission | Target | Covers |
| --- | --- | --- |
| `hcloud:read` | `<project>` | Read all Hetzner Cloud resources. |
| `hcloud:write` | `<project>` or `<project>[<label>=<value>]` | Read, create, change, delete, non-dangerous actions (limited to resources with the label). |
| `hcloud:dangerous` | `<project>` or `<project>[<label>=<value>]` | Dangerous actions: root password reset, console, rescue, ISO, rebuild, image creation, backup deletion, protection changes, vSwitch, zone create/delete, zonefile import. Must overlap a `hcloud:write` scope. |
| `hcloud:dns` | `<project>/<zone>` or `<project>/<zone>/<record-name>` | DNS zones and RRsets in that zone or for that record name. |
| `hetzner:storage:read` | `<project>` | Read Storage Boxes, snapshots, subaccounts, folders. |
| `hetzner:storage:write` | `<project>` or `<project>[<label>=<value>]` | Change, delete, non-dangerous actions on Storage Boxes. |
| `hetzner:storage:dangerous` | `<project>` or `<project>[<label>=<value>]` | Create Storage Boxes and subaccounts, password resets, access settings, snapshot rollback, protection changes. |

Quote targets with `[...]` in the shell.

## Reference

- With exactly one project accessible (counting both live grants and standing
  access), `gw hcloud` picks it; otherwise set `GW_HCLOUD_PROJECT=<project>`
  (including when a live grant competes with standing access on another
  project). `gw run` needs `GW_HCLOUD_PROJECT` unless the program is `hcloud`.
- `gw hcloud` uses an empty config and isolated home and clears `HCLOUD_*` and
  `HETZNER_*`; plain `hcloud` keeps your own contexts. Help and version run
  offline.
- `GW_CA_FILE` must be set (gateway CA PEM path, or `system`).
- The bearer is reused across runs and is valid for the gateway's
  `derived_ttl` (default 2 hours) from the last run, or until the grant ends;
  API calls do not extend it, re-running does. It only works from the same
  egress IP.
- Locked, fenced or shutting-down gateways answer 503 with a JSON `locked`,
  `store_fenced` or `shutting_down` code (see [requests](requests.md)). A DNS
  call Hetzner failed without a code of its own carries `upstream_error`.

## Refusals

Policy refusals of a call are JSON in Hetzner's error shape, so `hcloud` prints
the message. A call your grants do not cover at all is `grant_missing` and
names the pair, for example
`write operation requires hcloud:write grant; run: gw add 'hcloud:write=<project>'`
(`hetzner:storage:read`, `hetzner:storage:write` or `hetzner:storage:dangerous` for Storage Box calls,
`hcloud:dns=<project>/<zone>` for a zone named in the path). When policy would
refuse that pair the message ends `gateway policy does not allow it: ask the human`
instead. Other policy refusals are `permission_denied`: a request no grant can
allow (a body field outside the reviewed allowlist, a resource type the gateway
does not support, an operation the gateway refuses) ends with
`gateway policy does not allow it: ask the human`; a resource outside your
grant's scope (another label, another zone named by ID) only says so: use a
resource in scope or `gw add` a pair that covers it. Invalid requests are
`invalid_request`.

Before any call, `gw hcloud` and `gw run` print `no matching Hetzner grant`
with a `gw add` command for each of `hcloud:read` and `hetzner:storage:read`
on the selected project that policy allows, naming the one it refuses. When
it refuses both, the message says so and lists what policy allows on the
project instead (for example
`it allows hcloud:dns=<project>/example.com (run: gw add ...)`); only when
it allows nothing there does it say `gateway policy does not allow a Hetzner
grant on <project>: ask the human`. With no project selected it names the
projects policy allows a grant on (set `GW_HCLOUD_PROJECT` to one of them),
or says there are none. Failures of Hetzner itself
(502) and refusals before a call reaches policy are an HTTP status with a
plain-text message, so `hcloud` retries a 502 as it would retry Hetzner's.

| Status | Message | What to do |
| --- | --- | --- |
| 400 | `invalid hcloud proxy path`, `invalid query string`, `invalid upstream request`, `failed to read request body` | Use `gw hcloud` or the URL `gw run` sets; do not build proxy URLs by hand. |
| 401 | `TLS peer required` | Connect over TLS with `GW_CA_FILE` set. |
| 401 | `invalid token` | The bearer expired or its grant ended. Run the command again. |
| 401, 403 | `token placement rejected` | Send the bearer once, as `Authorization: Bearer`, and nowhere else. |
| 403 | `project mismatch` | The bearer is for another project. Set `GW_HCLOUD_PROJECT`. |
| 403 | `access denied` | No live grant covers the call. `gw add` the permission for the project. |
| 403 | `access denied: the grant ended; check gw status and add it again` (`grant_missing`) | The grant ended during the call. `gw add` it again. |
| 403 | `route not allowed: the gateway does not support this Hetzner API operation` (`permission_denied`) | Not supported through the gateway; no grant or approval changes that. Do it another way or tell the human. |
| 403 | `destination address is not public` | The configured endpoint resolves to a private address. Tell the human. |
| 403 | `write operation requires hcloud:write grant`, `dangerous operation requires hcloud:dangerous grant matching write scope`, `grant does not permit read operations` (each ending `run: gw add ...`) | Run the printed `gw add`. |
| 403 | `DNS operation requires hcloud:dns grant` and other `... requires <permission>` messages | `gw add` the named permission for the same project and scope. |
| 403 | `... is outside grant scope`, `resource does not carry required grant label`, `... under a label-scoped grant`, `... cannot be proven inside grant scope` | The call reaches resources your scope does not cover. Use resources with your label, or request an unscoped grant. |
| 403 | `action is not in the reviewed policy allowlist`, `operation is refused by gateway policy`, `route class is not permitted`, `body field "<field>" is not allowed for this route`, `unsupported ...` | The gateway does not allow this call or field. Ask the human. |
| 400 | `... requires a JSON body`, `invalid JSON request body`, `request body is not allowed for this method`, `invalid DNS record name in body` | Fix the request. |
| 413 | `request body exceeds size limit` | Bodies are limited to 64 MiB. |
| 500 | `upstream configuration error` | Gateway misconfiguration. Tell the human. |
| 502 | `upstream request failed`, `upstream response exceeds size limit`, `upstream returned an invalid zone response`, `unexpected protocol upgrade from upstream`, `upstream ... returned invalid ...`, `failed to verify target resource scope` | Hetzner failed or answered something the gateway cannot check. Retry; tell the human if it repeats. |
