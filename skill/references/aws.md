# AWS

`aws:assume` gives a configured role template. `bx aws` runs the native AWS
CLI with Baxter credentials; `bx run` gives the same credentials to SDKs and
tools such as Terraform.

## Examples

With standing access (an `aws:assume` rule under `standing` in `bx caps`),
just run the command:

```sh
bx caps                                   # standing: aws:assume <template>
bx aws sts get-caller-identity --region us-east-1
BX_AWS_TARGET=<template> bx aws s3 ls s3://example-bucket/   # when several templates are standing
```

A template that is not standing needs a grant first: `bx add` the pair, then
`bx wait` for approval. In the usual policy `<template>` is standing, so it
needs no `bx add`:

```sh
bx add aws:assume=<template>                                          # standing
bx add aws:assume=<template>@arn:aws:s3:::example-bucket/report.csv   # standing
```

When the template says `source_ip_from_agent=true`, credentials are bound to
your public IP. For a grant, `bx add` looks it up at `checkip.amazonaws.com`
(`--source-ip <ip>` overrides). For standing access bx sends it when the
Baxter asks, and again when an AWS command fails with an AWS error after your
address changed, so the next command gets credentials for the new address (the
failed one is not rerun); you never see this. Set `BX_AWS_SOURCE_IP=<ip>` when
AWS sees a different address than `checkip.amazonaws.com` reports.

SDKs, Terraform, kubectl on EKS:

```sh
bx run terraform plan
bx run python3 sync.py
KUBECONFIG="$PWD/kubeconfig" bx aws eks update-kubeconfig --name <cluster> --region us-east-1
KUBECONFIG="$PWD/kubeconfig" bx run kubectl get pods
```

Several grants with different templates or IPs: pick one.

```sh
BX_AWS_TARGET=<template> bx aws s3 ls
BX_AWS_TARGET=<template> BX_AWS_SOURCE_IP=<ip> bx run terraform plan
```

## Reference

| Item | Value |
| --- | --- |
| Permission | `aws:assume` (listed only when templates are configured) |
| Target | `<template>` or `<template>@<exact-resource-arn>` |
| `bx add --source-ip` | `<ip>` or `auto` (default: looks up your public IPv4 at `checkip.amazonaws.com` for templates with `source_ip_from_agent=true`) |
| `bx rm --source-ip <ip>` | Release only the grant bound to that IP |
| `BX_AWS_TARGET` | Select one grant or standing target: `<template>` or `<template>@<arn>` |
| `BX_AWS_SOURCE_IP` | Source IP of the selected grant; for standing access, the address to report instead of looking it up |
| Refusals | `invalid_source_ip`: the template does not allow your address (ask the operator). "could not find your public IP": set `BX_AWS_SOURCE_IP`. |
| Credentials | Scoped for 5 minutes by default, capped by STS and the grant. Fetched on first use. Compatible grants are combined. |

- `bx aws` uses an isolated home and a read-only default profile: your
  `~/.aws` config, credentials and SSO cache are never read or changed.
  `--region`, `--endpoint-url`, `AWS_REGION`, `AWS_DEFAULT_REGION` and
  `AWS_ENDPOINT_URL*` pass through.
- `bx run` strips ambient AWS credentials and points `AWS_CONFIG_FILE` at a
  profile backed by Baxter; it keeps `HOME` (only `bx aws` and `bx run aws`
  isolate it). Do not keep AWS credentials in your home directory.
- Avoid `aws ... login` commands (for example `aws codeartifact login`): they
  write tokens to disk.
- Pass `--source-ip <ip>` when AWS sees a different address than
  `checkip.amazonaws.com` (VPN, IPv6, proxy). Errors listing several targets
  mean you must set `BX_AWS_TARGET`.
- A missing grant prints `no matching AWS grant; run: bx add 'aws:assume=<template>' --source-ip '<ip>'`
  for the selected target and source IP (exit 4); for a template policy
  refuses it says `Baxter policy does not allow ...: ask the human`, and
  names a resource-restricted target policy allows on it if there is one.
  With no target selected and no grant it names the templates policy allows
  (`add aws:assume for one of the templates ...`) and the targets it allows
  only with a resource restriction (`only with a resource restriction: ...`),
  says to ask the human when there are none, or that Baxter has no AWS
  templates configured.
