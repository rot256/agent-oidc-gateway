# Hetzner

`gw hcloud` runs the native `hcloud` CLI against the gateway for one project.
`gw run` gives the same access to Terraform and other tools.

## Examples

```sh
gw caps                                   # hetzner_projects: <project> ...
gw add hcloud:read=<project> hetzner:storage:read=<project>
gw wait                                   # if approval is needed
gw hcloud server list
gw hcloud storage-box list
```

Write access, optionally limited to resources with a label:

```sh
gw add 'hcloud:write=<project>[env=dev]'
gw wait
gw hcloud server create --name dev-1 --type <type> --image <image> --label env=dev
```

DNS for one zone or one record:

```sh
gw add hcloud:dns=<project>/example.com
gw add hcloud:dns=<project>/example.com/www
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

- With exactly one project granted, `gw hcloud` picks it; otherwise set
  `GW_HCLOUD_PROJECT=<project>`. `gw run` needs `GW_HCLOUD_PROJECT` unless the
  program is `hcloud`.
- `gw hcloud` uses an empty config and isolated home and clears `HCLOUD_*` and
  `HETZNER_*`; plain `hcloud` keeps your own contexts. Help and version run
  offline.
- `GW_CA_FILE` must be set (gateway CA PEM path, or `system`).
- The bearer is reused across runs and expires after the gateway's idle
  timeout (default 2 hours) or when the grant ends; re-running extends it. It
  only works from the same egress IP.
- A refused call returns an HTTP error (usually 403) with a short message;
  request the matching permission or scope.
