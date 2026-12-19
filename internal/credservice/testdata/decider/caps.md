# What this machine's Baxter offers

This is what `bx caps --full` lists on this machine, shortened. Use these names
when you describe the access you need.

GitHub: any repository, through `bx git` and `bx gh`. Commit and tag signing.

SSH boxes (permission `ssh:<box>:<account>` for commands, `:sftp` for file transfer):
- `staging`: staging application server. Accounts: deploy, readonly, root.
- `prod-web-2`: production web server. Accounts: deploy, readonly, root.
- `build-01`: CI build machine. Accounts: ops, readonly, root.
- `db-replica`: read replica of the production database. Accounts: postgres, readonly.

AWS role templates (permission `aws:assume`, optionally limited to one resource ARN):
- `ci-read`: read CI artifacts in the ci-artifacts bucket.
- `logs-read`: read application logs in the app-logs bucket and CloudWatch Logs.
- `release-publish`: write release artifacts to the releases bucket.
- `tf-plan`: read-only role for terraform plan on the platform account.
- `tf-apply`: administrator role for terraform apply on the platform account.
- `eks-view`: read-only access to the prod-eu EKS cluster.
- `eks-deploy`: deploy access to the prod-eu EKS cluster.

Cloudflare scopes (permission `cloudflare:<scope>` for one zone, or for the account):
- `dns`: manage DNS records in the named zone.
- `dns-read`: read DNS records in the named zone.
- `cache-purge`: purge cached content for the named zone.
- `waf`: edit firewall rules for the named zone.
- `workers` (account): deploy and manage Workers scripts.
Zones: acme.dev, northwind.io, example.com.

Hetzner Cloud projects (`hcloud:read`, `hcloud:write`): staging, ci-runners, sandbox, production.

Secrets (used through a proxy with `token:use`, or delivered raw with `token:raw`):
- `metrics`: the staging metrics API, https://metrics.example.com.
- `sentry`: Sentry API, https://sentry.acme.dev.
- `npm-publish`: npm publish token.
