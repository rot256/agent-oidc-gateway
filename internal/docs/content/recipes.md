# Recipes

Worked examples with exact permission/target pairs and commands. Facts that differ per deployment (hosts, ports, file paths) come from `capabilities()`: read its `agent` object first. `/work` stands for the **absolute path of your workspace**; replace it with the real path (run `pwd`). Always use absolute paths for files under `.gw/`: git, ssh and the AWS SDK run from other directories (inside a clone, in helper processes) where a relative `.gw/ssh_config` does not exist.

Values from `capabilities().agent` (the operator sets them; any may be missing, in which case ask the owner):

| Field | Used as |
|---|---|
| `https_origin` | `<https_origin>`: base of `/fwd/https/...`, `/hcloud/...`, `/aws/creds/...` |
| `ssh_host`, `ssh_port` | `HostName` and `Port` in `/work/.gw/ssh_config` |
| `known_hosts_path` | `UserKnownHostsFile` in `/work/.gw/ssh_config` |
| `ca_cert_path` | trust anchor for the gateway's TLS certificate (`--cacert`, `AWS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, ...). Never disable certificate verification. |

## One-time workspace setup

```sh
mkdir -p /work/.gw && chmod 700 /work/.gw
# Keep .gw/ (session key, tokens, SSH key) out of Git. If /work is itself a Git
# repository, or you clone into /work, exclude it:
echo '.gw/' >> /work/.git/info/exclude        # only if /work/.git exists
echo '.gw/' >> /work/widgets/.git/info/exclude  # in every clone that contains .gw/
```

After your first `request_access`, save the returned `session_key` (shown once) to `/work/.gw/session` (mode `0600`). Passing it as a tool argument is expected and safe; see `setup` → Session Key for what you must never print.

## Push a branch and open a PR

Example: fix a typo in `acme/widgets`.

1. Request everything in one call (first call: omit `session_key`):

   ```json
   {"pairs": [
     {"permission": "github:read",  "target": "acme/widgets"},
     {"permission": "github:write", "target": "acme/widgets"},
     {"permission": "github:pr",    "target": "acme/widgets"}
   ]}
   ```

   Add `{"permission": "sign:commit", "target": ""}` if you sign commits (see `setup` → Commit Signing). Fetching over SSH needs repo-wide `github:read` because it serves the whole mirror; pairs the owner pre-approved (`approval_free` in `capabilities()`) are returned immediately in `auto_granted_pairs`, and only the rest need the owner.
2. Save `session_key` to `/work/.gw/session`. Note `branch_prefix` in the response, for example `agent/3f9c.../`. If `approve_url` is returned, give it to the owner verbatim and wait: `access_status(session_key, request_id, wait_seconds=900)`. The owner approves or declines all remaining pairs together.
3. Create an SSH key, get a certificate and write the SSH config:

   ```sh
   ssh-keygen -q -t ed25519 -N '' -f /work/.gw/id_ed25519
   ```

   Call `ssh_certificate(session_key, public_key=<contents of /work/.gw/id_ed25519.pub>)` and write the result to `/work/.gw/id_ed25519-cert.pub`. The certificate expires (see `ssh_certificate_lifetime` in `capabilities()`, 60 minutes by default); fetch a new one before it does. Then write `/work/.gw/ssh_config` as shown in `setup` → Direct SSH, with `HostName`, `Port` and `UserKnownHostsFile` taken from `capabilities().agent`.
4. Clone, branch, commit, push. A branch name must start with your `branch_prefix` exactly:

   ```sh
   export GIT_SSH_COMMAND='ssh -F /work/.gw/ssh_config'
   git clone git@gateway.internal:acme/widgets.git /work/widgets
   echo '.gw/' >> /work/widgets/.git/info/exclude
   git -C /work/widgets switch -c agent/3f9c.../fix-typo
   # edit files, then:
   git -C /work/widgets commit -am 'Fix typo in README'
   git -C /work/widgets push origin agent/3f9c.../fix-typo
   ```

   `gateway.internal` is the SSH alias defined by the `Host` line of `/work/.gw/ssh_config`; the real address comes from its `HostName`. To make the SSH command stick for that clone, run `git -C /work/widgets config core.sshCommand 'ssh -F /work/.gw/ssh_config'`.
5. Open the PR with `pr_create(session_key, repo="acme/widgets", title="Fix typo in README", head="agent/3f9c.../fix-typo")`. `base` defaults to the repository's default branch.
6. When done, call `release_access(session_key)`.

## Run a command on a box

Example: `systemctl status widgets` on `box1` as account `agent`.

1. Request `{"permission": "ssh:box1:agent", "target": "box1"}`. The permission name carries the box and account; the target is the bare box name. This one permission covers both `exec` and `sftp`; use `ssh:box1:agent:exec` or `ssh:box1:agent:sftp` to narrow it (target is still `box1`).
2. Wait for approval, then do steps 3 of the PR recipe (key, `ssh_certificate`, `/work/.gw/ssh_config`).
3. Run it. The user name is `<box>+<account>`:

   ```sh
   ssh -T -F /work/.gw/ssh_config box1+agent@gateway.internal systemctl status widgets
   echo "remote exit status: $?"
   ```

   The remote command's exit status is returned unchanged (for example `systemctl status` exits `3` for an inactive unit). Exit status `255` is ssh itself failing (connection, authentication, expired certificate), not the remote command. There is no shell, PTY or port forwarding, so write the command as a single exec string and use `sftp -F /work/.gw/ssh_config box1+agent@gateway.internal` for files.

## Use AWS

Example: read `s3://example-bucket/config/widgets.json` with template `example-role`.

1. Request `{"permission": "aws:assume", "target": "example-role"}` (add `"source_ip"` if `capabilities()` says the template requires it; use `example-role@<exact-arn>` to narrow it).
2. After approval (`access_status` for human approvals, `request_access` for approval-free pairs), take the token whose `aws_target` is `example-role`. It is shown once: write it to `/work/.gw/aws-token` (mode `0600`). Lost it? Call `rotate_token`.
3. Read `aws_templates[].credentials_uri` for the template in `capabilities()`, then:

   ```sh
   export AWS_CONTAINER_CREDENTIALS_FULL_URI=<credentials_uri>   # e.g. https://<https_origin host>/aws/creds/example-role
   export AWS_CONTAINER_AUTHORIZATION_TOKEN="$(cat /work/.gw/aws-token)"
   export AWS_CA_BUNDLE=<ca_cert_path>
   export AWS_REGION=us-east-1
   aws s3 cp s3://example-bucket/config/widgets.json -
   ```

   `CERTIFICATE_VERIFY_FAILED` means the gateway CA is not trusted: set `AWS_CA_BUNDLE` to the gateway CA file (`ca_cert_path`). Never turn verification off. See `aws:<template>` for lifetimes: the grant may last hours, but each set of AWS credentials lasts at most 15 minutes and is re-fetched by the SDK automatically.

## Call an API through the proxy

Example: registered secret `example-api` for `https://api.example.com`.

1. Request `{"permission": "token:use", "target": "example-api@https://api.example.com"}` (`docs(topic="secret:example-api")` shows the exact target).
2. The approval result returns a `gwt_...` token once. Write it to `/work/.gw/example-api-token` (mode `0600`).
3. Call the gateway instead of the API, with the token where the API normally expects its key (usually `Authorization: Bearer`):

   ```sh
   curl --cacert <ca_cert_path> \
     -H "Authorization: Bearer $(cat /work/.gw/example-api-token)" \
     "<https_origin>/fwd/https/api.example.com/v1/models"
   ```

   The gateway swaps in the real key. Do not repeat the token in the URL, the body or another header; such requests are refused. An SDK takes the same two settings: base URL `<https_origin>/fwd/https/api.example.com/v1` and API key `gwt_...`.
