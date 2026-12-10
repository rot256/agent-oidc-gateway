# AWS

`aws:assume` gives a configured role template. `gw aws` runs the native AWS
CLI with gateway credentials; `gw run` gives the same credentials to SDKs and
tools such as Terraform.

## Examples

With standing access (an `aws:assume` rule under `standing` in `gw caps`),
just run the command:

```sh
gw caps                                   # standing: aws:assume <template>
gw aws sts get-caller-identity --region us-east-1
GW_AWS_TARGET=<template> gw aws s3 ls s3://example-bucket/   # when several templates are standing
```

Otherwise add the pair first:

```sh
gw add aws:assume=<template>              # standing
gw wait
gw add aws:assume=<template>@arn:aws:s3:::example-bucket/report.csv   # standing
gw add aws:assume=<template> --source-ip <ip>                         # standing
```

Credentials are bound to your public IP when the template says
`source_ip_from_agent=true`. gw finds and sends it when the gateway asks, and
again after an AWS command fails because your address changed; you never see
this. Set `GW_AWS_SOURCE_IP=<ip>` when AWS sees a different address than
`checkip.amazonaws.com` reports.

SDKs, Terraform, kubectl on EKS:

```sh
gw run terraform plan
gw run python3 sync.py
KUBECONFIG="$PWD/kubeconfig" gw aws eks update-kubeconfig --name <cluster> --region us-east-1
KUBECONFIG="$PWD/kubeconfig" gw run kubectl get pods
```

Several grants with different templates or IPs: pick one.

```sh
GW_AWS_TARGET=<template> gw aws s3 ls
GW_AWS_TARGET=<template> GW_AWS_SOURCE_IP=<ip> gw run terraform plan
```

## Reference

| Item | Value |
| --- | --- |
| Permission | `aws:assume` (listed only when templates are configured) |
| Target | `<template>` or `<template>@<exact-resource-arn>` |
| `gw add --source-ip` | `<ip>` or `auto` (default: looks up your public IPv4 at `checkip.amazonaws.com` for templates with `source_ip_from_agent=true`) |
| `gw rm --source-ip <ip>` | Release only the grant bound to that IP |
| `GW_AWS_TARGET` | Select one grant or standing target: `<template>` or `<template>@<arn>` |
| `GW_AWS_SOURCE_IP` | Source IP of the selected grant; for standing access, the address to report instead of looking it up |
| Refusals | `invalid_source_ip`: the template does not allow your address (ask the operator). "could not find your public IP": set `GW_AWS_SOURCE_IP`. |
| Credentials | At most 15 minutes, fetched on first use; compatible grants are combined |

- `gw aws` uses an isolated home and a read-only default profile: your
  `~/.aws` config, credentials and SSO cache are never read or changed.
  `--region`, `--endpoint-url`, `AWS_REGION`, `AWS_DEFAULT_REGION` and
  `AWS_ENDPOINT_URL*` pass through.
- `gw run` strips ambient AWS credentials and points `AWS_CONFIG_FILE` at a
  gateway-backed profile; it keeps `HOME` (only `gw aws` and `gw run aws`
  isolate it). Do not keep AWS credentials in your home directory.
- Avoid `aws ... login` commands (for example `aws codeartifact login`): they
  write tokens to disk.
- Pass `--source-ip <ip>` when AWS sees a different address than
  `checkip.amazonaws.com` (VPN, IPv6, proxy). Errors listing several targets
  mean you must set `GW_AWS_TARGET`.
- A missing grant prints `no matching AWS grant; run: gw add 'aws:assume=<template>' --source-ip '<ip>'`
  for the selected target and source IP (exit 4); for a template policy
  refuses it says `gateway policy does not allow ...: ask the human`, and
  names a resource-restricted target policy allows on it if there is one.
  With no target selected and no grant it names the templates policy allows
  (`add aws:assume for one of the templates ...`) and the targets it allows
  only with a resource restriction (`only with a resource restriction: ...`),
  says to ask the human when there are none, or that the gateway has no AWS
  templates configured.
