# Recipes

Worked examples with exact permission/target pairs and commands. Facts that differ per deployment (hosts, ports, file paths) come from `capabilities()`: read its `agent` object first. `/work` stands for the **absolute path of your workspace**; replace it with the real path (run `pwd`). Always use absolute paths for files under `.gw/`: git, ssh and the AWS SDK run from other directories (inside a clone, in helper processes) where a relative `.gw/ssh_config` does not exist.

Values from `capabilities().agent` (the operator sets them; any may be missing, in which case ask the owner):

| Field | Used as |
|---|---|
| `https_origin` | `<https_origin>`: base of `/fwd/https/...`, `/hcloud/...`, `/aws/creds/...` |
| `ssh_host`, `ssh_port` | `HostName` and `Port` in `/work/.gw/ssh_config` |
| `known_hosts_path` | `UserKnownHostsFile` in `/work/.gw/ssh_config` |
| `ca_cert_path` | trust anchor for the gateway's TLS certificate (`--cacert`, `credential_process`, ...). Never disable certificate verification. |

These values are restricted to safe characters (letters, digits and `. _ / + @ -` in paths), so they are safe to put in the commands below; still quote them as shown.

## One-time workspace setup

```sh
mkdir -p /work/.gw && chmod 700 /work/.gw
```

Keep `.gw/` (session key, tokens, SSH key) at the workspace root, outside any clone, so it cannot be committed. If a repository does contain it (for example `/work` is itself a repository), exclude it without touching tracked files, after the directory exists. `rev-parse` resolves the right file for ordinary repositories and linked worktrees alike (needs Git 2.31 or newer):

```sh
echo '.gw/' >> "$(git -C /work rev-parse --path-format=absolute --git-path info/exclude)"
```

After your first `request_access`, save the returned `session_key` (shown once) to `/work/.gw/session` (mode `0600`). Passing it as a tool argument is expected and safe; see `setup` → Session Key for what you must never print.

## Push a branch and open a PR

Example: fix a typo in `acme/widgets`.

Branch names must start with your session's `branch_prefix`, which contains the session ID and so exists only after the session does. Operators therefore usually approve write access only for a branch under that prefix (a rule like `github:write acme/*@agent/*`), not for the whole repository. So use two requests:

1. **First request: read.** Fetching over SSH needs repo-wide `github:read` (it serves the whole mirror). Many deployments pre-approve it (`github:read *` under `approval_free` in `capabilities()`), so it is granted at once and you do not wait for anyone:

   ```json
   {"pairs": [{"permission": "github:read", "target": "acme/widgets"}]}
   ```

   Save `session_key` to `/work/.gw/session` and note `branch_prefix` in the response (shaped `agent/<session-id>/`, with the trailing slash). If read needs approval in your deployment, give the owner `approve_url` and wait first.
2. **Second request, same `session_key`: write and PR.** Choose the branch name now and request that exact branch:

   ```sh
   BRANCH_PREFIX='<branch_prefix from step 1>'   # e.g. agent/<session-id>/
   BRANCH="${BRANCH_PREFIX}fix-typo"
   echo "$BRANCH"                                # use this exact string below
   ```

   ```json
   {"session_key": "<session_key>", "pairs": [
     {"permission": "github:write", "target": "acme/widgets@<BRANCH>"},
     {"permission": "github:pr",    "target": "acme/widgets"}
   ]}
   ```

   Add `{"permission": "sign:commit", "target": ""}` if you sign commits (see `setup` → Commit Signing). If your owner allows repo-wide write, you may instead request `github:write acme/widgets` together with the read in the first call. Give the owner `approve_url` verbatim and wait with `access_status(session_key, request_id, wait_seconds=900)`. The owner approves or declines both pairs together.
3. Create an SSH key, get a certificate and write the SSH config:

   ```sh
   ssh-keygen -q -t ed25519 -N '' -f /work/.gw/id_ed25519
   ```

   Call `ssh_certificate(session_key, public_key=<contents of /work/.gw/id_ed25519.pub>)` and write the result to `/work/.gw/id_ed25519-cert.pub`. The certificate expires (see `ssh_certificate_lifetime` in `capabilities(session_key)`, 60 minutes by default); fetch a new one before it does. Then write `/work/.gw/ssh_config` as shown in `setup` → Direct SSH, with `HostName`, `Port` and `UserKnownHostsFile` taken from `capabilities().agent`.
4. If you sign commits, read `commit_identity` and `signing_public_key` from `capabilities()`. The gateway signs a commit only if its author AND committer both equal `commit_identity` exactly. Then clone, configure git, branch, commit, push:

   ```sh
   export GIT_SSH_COMMAND='ssh -F /work/.gw/ssh_config'
   export GW_SSH_CONFIG=/work/.gw/ssh_config    # only needed if you sign commits (the signing helper reads it)
   git clone git@gateway.internal:acme/widgets.git /work/widgets
   # only if you sign commits (see `setup` → Commit Signing for gpg.ssh.program):
   git -C /work/widgets config user.name "<commit_identity.name>"
   git -C /work/widgets config user.email "<commit_identity.email>"
   git -C /work/widgets config user.signingKey "key::<signing_public_key>"
   git -C /work/widgets config gpg.format ssh
   git -C /work/widgets config gpg.ssh.program /path/to/gw-ssh-sign
   git -C /work/widgets config commit.gpgSign true
   git -C /work/widgets switch -c "$BRANCH"
   # edit files, then:
   git -C /work/widgets commit -am 'Fix typo in README'
   git -C /work/widgets push origin "$BRANCH"
   ```

   `gateway.internal` is the SSH alias defined by the `Host` line of `/work/.gw/ssh_config`; the real address comes from its `HostName`. To make the SSH command stick for that clone, run `git -C /work/widgets config core.sshCommand 'ssh -F /work/.gw/ssh_config'`.
5. Open the PR with `pr_create(session_key, repo="acme/widgets", title="Fix typo in README", head=<BRANCH>)` (the full branch name, for example `agent/<session-id>/fix-typo`). `base` defaults to the repository's default branch.
6. When done, call `release_access(session_key)`.

## Run a command on a box

Example: `systemctl status widgets` on `box1` as account `agent`.

1. Request `{"permission": "ssh:box1:agent", "target": "box1"}`. The permission name carries the box and account; the target is the bare box name. This one permission covers both `exec` and `sftp`; use `ssh:box1:agent:exec` or `ssh:box1:agent:sftp` to narrow it (target is still `box1`).
2. Wait for approval, then do step 3 of the PR recipe (key, `ssh_certificate`, `/work/.gw/ssh_config`).
3. Run it. The user name is `<box>+<account>`:

   ```sh
   ssh -T -F /work/.gw/ssh_config box1+agent@gateway.internal systemctl status widgets
   echo "exit status: $?"
   ```

   The remote command's exit status is passed through unchanged (for example `systemctl status` exits `3` for an inactive unit). ssh itself exits `255` on its own errors (connection, authentication, expired certificate), but a remote program can exit `255` too, so read ssh's error message on stderr before concluding the connection failed. There is no shell, PTY or port forwarding, so write the command as a single exec string and use `sftp -F /work/.gw/ssh_config box1+agent@gateway.internal` for files.

## Use AWS

Example: read `s3://example-bucket/config/widgets.json` with template `example-role`. The full reference is `docs(topic="aws:example-role")`.

1. Request `{"permission": "aws:assume", "target": "example-role"}` (add `"source_ip"` if `capabilities()` says the template requires it; use `example-role@<exact-arn>` to narrow it).
2. After approval (`access_status` for human approvals, `request_access` for approval-free pairs), take the token whose `aws_target` equals exactly the target you requested (`example-role`, or `example-role@<exact-arn>`; with a `source_ip`, the entry with that `source_ip`). It is shown once: write it to `/work/.gw/aws-token` (mode `0600`). Lost it? Call `rotate_token` with the same permission and target (and `source_ip`).
3. Make the AWS tools fetch credentials from the gateway and from nothing else, and verify trust. The AWS CLI and SDKs do **not** use `AWS_CA_BUNDLE` when fetching container credentials, and legacy credential files can outrank the container variables, so use a `credential_process` that calls the gateway with `curl --cacert`. It works the same for the AWS CLI, boto3 and the Go SDK. Replace `<credentials_uri>` with `aws_templates[].credentials_uri` for the template, `<ca_cert_path>` with `agent.ca_cert_path` (drop `--cacert` if the gateway's certificate is publicly trusted and the field is absent) and `<region>` with an allowed Region of the template (`capabilities()`). The script needs `bash`, `curl` and `jq`:

   ```sh
   umask 077
   printf 'Authorization: %s\n' "$(cat /work/.gw/aws-token)" > /work/.gw/aws-header
   cat > /work/.gw/aws-creds.sh <<'EOF'
   #!/bin/bash
   set -euo pipefail
   curl -fsS --cacert '<ca_cert_path>' -H @/work/.gw/aws-header '<credentials_uri>' \
     | jq '{Version: 1, AccessKeyId, SecretAccessKey, SessionToken: .Token, Expiration}'
   EOF
   chmod 700 /work/.gw/aws-creds.sh
   printf '[profile gateway]\ncredential_process = /work/.gw/aws-creds.sh\nregion = <region>\n' > /work/.gw/aws-config

   # No other credential source may win: clear them, ignore your own profiles and legacy files.
   unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_SECURITY_TOKEN AWS_ACCESS_KEY AWS_SECRET_KEY \
         AWS_CREDENTIAL_FILE AWS_DEFAULT_PROFILE AWS_WEB_IDENTITY_TOKEN_FILE AWS_ROLE_ARN AWS_ROLE_SESSION_NAME \
         AWS_CONTAINER_CREDENTIALS_RELATIVE_URI AWS_CONTAINER_CREDENTIALS_FULL_URI \
         AWS_CONTAINER_AUTHORIZATION_TOKEN AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE
   export AWS_CONFIG_FILE=/work/.gw/aws-config AWS_SHARED_CREDENTIALS_FILE=/dev/null BOTO_CONFIG=/dev/null
   export AWS_PROFILE=gateway AWS_REGION=<region> AWS_DEFAULT_REGION=<region> AWS_EC2_METADATA_DISABLED=true

   aws sts get-caller-identity          # the ARN must be assumed-role/<role>/grant-...; anything else means another credential source won
   aws s3 cp s3://example-bucket/config/widgets.json -
   ```

   `CERTIFICATE_VERIFY_FAILED`, `x509: certificate signed by unknown authority` or curl error 60 means the CA is not trusted: fix `--cacert`. Never turn verification off. The grant may last hours, but each set of AWS credentials lasts at most 15 minutes and is re-fetched automatically through the credential process.

## Call an API through the proxy

Example: registered secret `example-api` for `https://api.example.com`.

1. Request `{"permission": "token:use", "target": "example-api@https://api.example.com"}` (`docs(topic="secret:example-api")` shows the exact target).
2. The approval result returns a `gwt_...` token once. Write it into a header file with your file-writing tool, not on a command line: `/work/.gw/example-api-header` (mode `0600`), one line `Authorization: Bearer gwt_...`. Use the header the API normally expects its key in (usually `Authorization: Bearer`).
3. Call the gateway instead of the API, reading the header from the file so the token never appears in the process list:

   ```sh
   curl --cacert '<ca_cert_path>' -H @/work/.gw/example-api-header \
     '<https_origin>/fwd/https/api.example.com/v1/models'
   ```

   The gateway swaps in the real key. Do not repeat the token in the URL, the body or another header; such requests are refused. An SDK takes the same two settings: base URL `<https_origin>/fwd/https/api.example.com/v1` and API key `gwt_...` (read it from the file into the environment of that process only).
