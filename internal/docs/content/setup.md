# Setup

## Connection Facts and Absolute Paths

`capabilities()` returns an `agent` object with the connection facts the operator configured for this deployment (never secrets): `https_origin` (the HTTPS origin of the agent listener), `ssh_host` and `ssh_port` (the direct SSH listener), `known_hosts_path` (pins the SSH host key) and `ca_cert_path` (the CA certificate that signs the gateway's TLS certificate). Any of them may be absent when the operator did not set it; ask the owner then. In these docs `<https_origin>`, `<ssh_host>`, `<ssh_port>`, `<known_hosts_path>` and `<ca_cert_path>` stand for those values, and `/work` stands for the absolute path of your workspace.

Use **absolute paths** for every file you reference from SSH or git configuration, `GIT_SSH_COMMAND`, `core.sshCommand` and environment variables (`/work/.gw/ssh_config`, not `.gw/ssh_config`). They are read from other working directories, such as inside a clone or by a helper process, where relative paths do not resolve. TLS clients must trust the gateway CA via `<ca_cert_path>`; never disable certificate verification.

## Session Key

Your first `request_access` call creates a session and returns a `session_key` prefixed with `gws_`. It is shown once and never echoed again, so save it immediately to `/work/.gw/session` (mode `0600`) and keep `.gw/` out of Git (see below).

The secrecy rule: **passing the key as the `session_key` argument of an MCP tool call is expected and safe** (it travels only to the gateway, over TLS, and you must send it with every session-bound call). What you must never do is let it leak anywhere else: do not print it to shell output or logs, do not put it in command lines, commits, files tracked by Git, issue or pull request text, or messages to other people, and do not paste it into a different tool. Anyone who holds the key can act with your grants. If it may have leaked, call `release_access(session_key)` and start a new session.

## Where to Keep Secrets and How to Keep Them Out of Git

Keep everything you receive or generate for the session in one directory, `/work/.gw/` (mode `0700`): `session` (the session key), the SSH key and certificate, `ssh_config`, and each `gwt_...` token (for example `/work/.gw/aws-token`, mode `0600`). Tokens are shown once; if you lose one, `rotate_token` returns a replacement. Never commit these files or put them in a PR.

Keep `.gw/` at the workspace root, outside every clone, so it cannot be committed. If a repository does contain it (for example the workspace itself is a repository), exclude it without touching tracked files, once the directory exists. This resolves the right file for ordinary repositories and for linked worktrees (whose `.git` is a file), and needs Git 2.31 or newer: `echo '.gw/' >> "$(git -C /path/to/repo rev-parse --path-format=absolute --git-path info/exclude)"`.

## Transport

- MCP requests connect over TLS 1.3 with `X25519MLKEM768` to the gateway's agent listener.
- Direct SSH connections use SSH with `mlkem768x25519-sha256` and short-lived OpenSSH user certificates bound to the session.

## Direct SSH and Box Bastion

1. Generate an ephemeral Ed25519 key pair in your workspace: `ssh-keygen -q -t ed25519 -N '' -f /work/.gw/id_ed25519`.
2. Request access for `ssh:<box>:<account>` (target `<box>`; or `:exec` / `:sftp` variants with the same target) and wait until approved. The certificate only authenticates your session; every operation still needs its own grant.
3. Call `ssh_certificate(session_key, public_key)` with the contents of `/work/.gw/id_ed25519.pub` and write the returned certificate to `/work/.gw/id_ed25519-cert.pub`.
4. Write `/work/.gw/ssh_config` with `IdentityFile`, `CertificateFile`, `UserKnownHostsFile` (pinning the gateway's Ed25519 host key), and `mlkem768x25519-sha256`. `Host gateway.internal` is only a local alias used in every example; `HostName` and `Port` come from `capabilities().agent` (`ssh_host`, `ssh_port`) and `UserKnownHostsFile` from `known_hosts_path`:

```sshconfig
Host gateway.internal
  HostName <ssh_host>
  Port <ssh_port>
  KexAlgorithms mlkem768x25519-sha256
  IdentityFile /work/.gw/id_ed25519
  CertificateFile /work/.gw/id_ed25519-cert.pub
  IdentitiesOnly yes
  UserKnownHostsFile <known_hosts_path>
  StrictHostKeyChecking yes
```

The SSH target format is the same everywhere: the permission is `ssh:<box>:<account>` (it already covers both `exec` and `sftp`; `ssh:<box>:<account>:exec` or `:sftp` narrow it), the `request_access` target is the bare `<box>`, and the SSH user name is `<box>+<account>`. Connect with:

```sh
ssh -T -F /work/.gw/ssh_config box1+agent@gateway.internal uname -a
sftp -F /work/.gw/ssh_config box1+agent@gateway.internal
```

`ssh` returns the remote command's exit status unchanged (`systemctl status` on an inactive unit exits 3, `false` exits 1). ssh itself exits 255 on its own errors, but a remote program can exit 255 as well, so read ssh's error message on stderr before concluding that the connection failed. Only `exec` and the `sftp` subsystem are permitted; interactive shells, PTYs, port forwarding, agent forwarding, X11, and environment variables are refused.

Certificate lifetime: a certificate from `ssh_certificate` is valid from issuance for your session's idle timeout, 60 minutes by default (`capabilities(session_key).ssh_certificate_lifetime`). The timeout is fixed when the session is created, so a later change of the operator's configuration affects only new sessions; `valid_before` in the response is the exact deadline. SSH connections close when the certificate expires, even if the session remains live, so obtain a fresh certificate before reconnecting. Issuing a certificate does not extend any grant.

## Tokenized API Secrets

1. Call `capabilities()` to see registered secret names and their allowed `https://host[:port]` destinations.
2. Request `token:use` with target `<secret>@https://host[:port]` via `request_access`.
3. After approval, `access_status` (or `request_access` for immediate grants) returns one `gwt_...` token per approved pair, shown once.
4. Save each token to a file under `/work/.gw/` (mode `0600`), for example `/work/.gw/example-api-token`. Point your HTTP client or SDK at the gateway's forwarding path and pass the `gwt_` token in the secret's configured position. Trust the gateway CA with `<ca_cert_path>` (for `curl`, `--cacert`; for Node, `NODE_EXTRA_CA_CERTS`; for Python, `REQUESTS_CA_BUNDLE` or `SSL_CERT_FILE`):

```sh
EXAMPLE_API_BASE_URL=<https_origin>/fwd/https/api.example.com/v1
EXAMPLE_API_KEY="$(cat /work/.gw/example-api-token)"
```

Each token works only for its exact approved destination while its grant and session remain live. Place the token only in its declared header; requests that echo the token in another header, the URL, or the request body are refused. The forwarding and Hetzner proxies strip byte-range request headers and reject partial upstream responses.

### Kubernetes (`kubectl`)

Secrets registered with `upgrade: true` allow only WebSocket upgrades through `/fwd/https/<host:port>`. Kubernetes clients that need an upgrade must support WebSocket streaming. The gateway refuses SPDY and other upgrade protocols. It scrubs known credential forms in upstream WebSocket messages, including across continuation frames.

Point a kubeconfig at the gateway forwarding URL with the `gwt_` token as the user bearer token (and the gateway CA, `<ca_cert_path>`, so `kubectl` trusts the gateway certificate):

```yaml
apiVersion: v1
kind: Config
clusters:
  - name: proxied
    cluster:
      server: <https_origin>/fwd/https/<host:port>
      certificate-authority: <ca_cert_path>
contexts:
  - name: proxied
    context:
      cluster: proxied
      user: agent
current-context: proxied
users:
  - name: agent
    user:
      token: gwt_...
```

The gateway verifies the upstream cluster certificate against its configured CA, injects the real bearer token, and closes active upgraded connections when the grant is revoked or expires, or the session ends.

## Hetzner Cloud (`hcloud` CLI and Terraform)

1. Call `capabilities()` to see configured Hetzner projects and their descriptions.
2. Request the minimum `hcloud:*` permissions you need via `request_access` (for example `hcloud:read staging` or `hcloud:write staging[env=dev]` if the project declares `env` in `scope_label_keys`).
3. After approval, `access_status` (or `request_access` for immediate grants) returns one `gwt_...` token per project in that grant, shown once.
4. Point the `hcloud` CLI or Terraform at the gateway's policy-aware endpoint:

### `hcloud` CLI

```sh
export HCLOUD_ENDPOINT="<https_origin>/hcloud/<project>/v1"
export HCLOUD_HETZNER_ENDPOINT="<https_origin>/hetzner/<project>/v1"
export HCLOUD_TOKEN="gwt_..."
hcloud server list
hcloud storage-box list
```

### Terraform (`hetznercloud/hcloud` provider)

```hcl
provider "hcloud" {
  endpoint     = "<https_origin>/hcloud/<project>/v1"
  endpoint_hetzner = "<https_origin>/hetzner/<project>/v1"
  token        = var.hcloud_token # gwt_...
}
```

Or pass `HCLOUD_ENDPOINT` and `HCLOUD_TOKEN` in the environment with an empty `provider "hcloud" {}` block.

Requests must send the `gwt_` token only in `Authorization: Bearer gwt_...` and never echo it in another header, the URL, or the body. The gateway validates response JSON and scrubs credentials after decoding. Unknown routes, out-of-scope resources, label-stripping updates, and ungranted dangerous actions are refused by the gateway.

## Commit Signing

Commit signing uses `sign@gateway.internal` over the same direct SSH listener and session certificate. It requires a live `sign:commit` grant (separate from repository access) and a configured signing key on the gateway.

1. Call `capabilities()` (no session key needed) to obtain the gateway's `signing_public_key` (an Ed25519, ECDSA, or RSA public key; use the returned key type and data as-is) and `commit_identity` (`name` and `email`). Both are absent when the operator has not configured commit signing; then you cannot sign, so ask the owner.
2. Request `sign:commit` (with empty target `""`) via `request_access` and wait until approved.
3. Obtain a current SSH session certificate via `ssh_certificate` and configure `.gw/ssh_config` as shown above.
4. Set `user.name` and `user.email` to `commit_identity.name` and `commit_identity.email` from `capabilities()` (the operator's `github.identity`), byte for byte. The author AND the committer of every commit must match it, or the gateway refuses to sign. Make sure `GIT_AUTHOR_NAME`, `GIT_AUTHOR_EMAIL`, `GIT_COMMITTER_NAME` and `GIT_COMMITTER_EMAIL` are unset (they override `user.name` and `user.email`) and do not use `--author`. Only unsigned UTF-8 commit payloads are accepted, not tags or commits containing embedded merge tags.

   If you already made commits with another identity, git asks the gateway to sign each replayed commit before any later step can change its author, so a plain `rebase --exec 'git commit --amend --reset-author'` with signing on stops at the first commit. For the latest commit alone run `git commit --amend --no-edit --reset-author -S`. For several local commits on **linear history**, first rewrite them unsigned, then sign them in a second pass (`<base>` is the commit before the first one to fix):

   ```sh
   if test -n "$(git rev-list --merges <base>..HEAD)"; then
     echo "merge commits in range: do not use this recipe"
   else
     old=$(git rev-parse HEAD)
     git -c commit.gpgSign=false rebase --exec 'git -c commit.gpgSign=false commit --amend --no-edit --reset-author' <base>
     git rebase --force-rebase -S <base>
     git diff "$old" HEAD    # must print nothing: the content is unchanged
   fi
   ```

   Do not use this when the range contains merge commits: rebasing drops changes made while resolving a merge, and `--rebase-merges` does not preserve them either. To keep the content of such a range, squash it with `git reset --soft <base> && git commit -S -m '<message>'`; then `git diff "$old" HEAD` is empty as well.

5. Configure git to sign commits with SSH using a wrapper script as `gpg.ssh.program`:

```sh
git config user.name "<commit_identity.name>"
git config user.email "<commit_identity.email>"
git config gpg.format ssh
git config user.signingKey "key::<signing_public_key>"
git config gpg.ssh.program /path/to/gw-ssh-sign
git config commit.gpgSign true
```

When signing, git invokes `gpg.ssh.program` with `-Y sign -n git -f <key> [-U] <file>` and expects an armored SSHSIG signature at `<file>.sig`. Verification calls (`-Y verify`, `-Y find-principals`) are passed through to `ssh-keygen`.

Example `gw-ssh-sign` wrapper script (also provided at `scripts/gw-ssh-sign`):

```sh
#!/bin/sh
set -eu

op=""
ns=""
payload=""
expect=""
end_opts=0

for arg in "$@"; do
  if [ "$end_opts" -eq 1 ]; then
    if [ -n "$payload" ]; then
      echo "gw-ssh-sign: expected a single payload file" >&2
      exit 1
    fi
    payload="$arg"
    continue
  fi
  if [ -n "$expect" ]; then
    case "$expect" in
      Y) op="$arg" ;;
      n) ns="$arg" ;;
    esac
    expect=""
    continue
  fi
  case "$arg" in
    --) end_opts=1 ;;
    -Y) expect="Y" ;;
    -Y*) op="${arg#-Y}" ;;
    -n) expect="n" ;;
    -n*) ns="${arg#-n}" ;;
    -f|-h|-O|-s|-I|-r) expect="skip" ;;
    -U|-q|-v|-*) ;;
    *)
      if [ -n "$payload" ]; then
        echo "gw-ssh-sign: expected a single payload file" >&2
        exit 1
      fi
      payload="$arg"
      ;;
  esac
done

if [ -n "$expect" ]; then
  echo "gw-ssh-sign: missing option argument" >&2
  exit 1
fi

if [ "$op" != "sign" ]; then
  exec ssh-keygen "$@"
fi

if [ "$ns" != "git" ] || [ -z "$payload" ]; then
  echo "gw-ssh-sign: expected -Y sign -n git <file>" >&2
  exit 1
fi

tmp="${payload}.sig.$$"
trap 'rm -f "$tmp"' EXIT INT TERM
if [ -n "${GIT_SSH_COMMAND:-}" ]; then
  sh -c "$GIT_SSH_COMMAND"' -T sign@gateway.internal sign' < "$payload" > "$tmp"
else
  ssh -T -F "${GW_SSH_CONFIG:-.gw/ssh_config}" sign@gateway.internal sign < "$payload" > "$tmp"
fi
mv "$tmp" "$payload.sig"
trap - EXIT INT TERM
```

`sign@gateway.internal` accepts only an `exec` channel running `sign`, reads the payload on stdin (up to 1 MiB), and writes an armored SSHSIG signature (`namespace: git`) to stdout with exit status 0. Any other command, shell, PTY, subsystem, or forwarding is refused.

## Git Transport

When Git-over-SSH is configured, use the same session certificate and SSH config with `GIT_SSH_COMMAND='ssh -F /work/.gw/ssh_config'` (an absolute path; to make it permanent for a clone, `git -C /work/widgets config core.sshCommand 'ssh -F /work/.gw/ssh_config'`) and a remote like `git@gateway.internal:acme/widgets.git` (`gateway.internal` is the `Host` alias from the SSH config above). Request repo-wide `github:read` for fetch because it serves the entire mirror. For push, request `github:write` for the repo or for each exact branch you plan to update. Use the exact GitHub repository spelling. See `recipes` for a complete push-and-PR walkthrough.

Pushes may update only your session's branch prefix. It is returned as `branch_prefix` (for example `agent/3f9c.../`, with the trailing slash) by `request_access` and by `capabilities(session_key)`. Name every branch you push, and every `head` you pass to `pr_create`, as `<branch_prefix><name>`, for example `agent/3f9c.../fix-typo`. This does not conflict with the rule against passing session or grant IDs as tool arguments: you never pass the ID by itself, you just use the prefix string the gateway gave you. Create branches from the verified upstream default branch, and respect the repository's protected paths on every introduced commit. An operator can also block changes to `.github` and opt in to non-fast-forward pushes within your prefix. Deleting refs is refused.
