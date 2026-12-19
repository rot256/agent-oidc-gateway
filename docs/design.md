# Baxter architecture

Baxter serves agents and operators on separate ports.

- **Agent QUIC listener (`listen.addr`, UDP `8443` in the example).** Both application protocols use the pinned server certificate and the same enrolled client identity. HTTP/3 handles enrollment, grant requests, API operations, signing and SDK traffic. `baxter-ssh/1` carries Git and box sessions. Baxter checks the requested operation on each connection and can close it on expiry or revocation.
- **Owner UI HTTPS listener (`status-page.addr`, example port `8444`).** Uses a server certificate trusted by the operator's browser and signs users in through the configured OIDC provider for unlock, request approval, active sessions/grants, and the audit log. A sign-in ends after `status-page.session.idle` without use (default 24h; each authenticated request restarts it) or `status-page.session.max` after sign-in (default 30d), whichever comes first. Baxter enforces both on the server; the session cookie lasts `max`, so a use never needs a new cookie. A config reload applies shorter values to existing sessions at once. A longer `max` applies from the next sign-in, because existing cookies keep the lifetime they were issued with. A restart signs everyone out, since sessions are kept in memory only. A longer session keeps a stolen session cookie usable for longer, and Baxter learns about IdP group changes only at the next sign-in, so shorten `max` where browsers are shared or group removals must take effect quickly.

Enrollment allocates a unique durable agent name, binds it to the client and its public key, and returns a short-lived ML-DSA-65 certificate. Baxter chooses the name; the enrollment request carries none. It draws an adjective-noun pair (for example `brisk-otter`) uniformly from two word lists embedded in Baxter (`internal/agentname`: plain lowercase words, reviewed so that none is offensive, names a git concept or Baxter role, sounds like another word, or is one edit away from another listed word). It tries up to 16 pairs for one that was never allocated; only when all of them were does it reuse one with the next suffix (`brisk-otter-2`, `brisk-otter-3`, ...). Names are valid branch-ref components, `{agent}` placeholder values, URL path segments and log values, and are never reused, even after earlier enrollments expire or Baxter restarts. Each enrollment owns the Git branch prefix `agent/<name>/`. Renewal stages a new public key for the same enrollment. The first authenticated request with the replacement key retires the previous key. The agent keeps its principal ID, grants and intent. The namespace store persists per-slug counters, allocations, and client cutoffs. Baxter holds the namespace writer lock while it serves enrollment.

The `bx` client enrolls on its own: a command that needs Baxter and finds no enrollment enrolls with the bootstrap token (`BX_CLIENT_TOKEN` or `BX_CLIENT_TOKEN_FILE`) when one is set, prints the assigned name once on stderr, and continues. It never replaces an identity Baxter accepts. It replaces one Baxter authoritatively rejects (locally expired certificate; `403 client_disabled` or `enrollment_expired`; `401 certificate_expired`; or a client CA rotation confirmed by `POST /gw/v1/enroll/check`), and leaves an enrollment for another origin, or a rejected one found in a parent directory, to an explicit `bx init --replace`.

Decrypted provider credentials and the client CA private key are held by Baxter process (with `PR_SET_DUMPABLE=0` on Linux). Keep the agent UDP listener on the private agent network and limit the owner UI and OIDC provider to operator devices. Follow the [deployment guide](deploy.md) for SOPS, client CA provisioning, and namespace recovery.

## TLS certificates

Configure an ECDSA certificate and key for each HTTPS listener. The UI always uses file paths. The agent listener's `listen.key` can also be an inline PEM key. Locked startup reads it before unlock, so there it must be a file path or a cleartext inline PEM; an encrypted inline PEM key works only with non-interactive startup, which decrypts the config first. Whether a key is encrypted is the operator's choice (Baxter forces no encryption), but keeping private keys in files or encrypted is safer. File-backed certificates reload on SIGHUP or file changes. You can use Tailscale, ACME, or a private CA. This example creates a CA with a DNS name constraint for `.internal` and issues both leaf certificates. Run it in Bash for process substitution. Keep private keys at mode `0600`.

```bash
umask 077

# 1. Create a private ECDSA P-256 root CA restricted to .internal
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -x509 -new -key ca.key -sha256 -days 3650 \
  -subj "/CN=Baxter Private CA" \
  -addext "basicConstraints = critical, CA:TRUE, pathlen:0" \
  -addext "keyUsage = critical, keyCertSign" \
  -addext "nameConstraints = critical, permitted;DNS:.internal" \
  -out ca.crt

# 2. Issue the agent and UI certificates.
issue_cert() {
  local name="$1" file="$2"
  openssl ecparam -name prime256v1 -genkey -noout -out "$file.key"
  openssl req -new -key "$file.key" -subj "/CN=$name" -out "$file.csr"
  openssl x509 -req -in "$file.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
    -days 825 -sha256 \
    -extfile <(printf 'basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = serverAuth\nsubjectAltName = DNS:%s\n' "$name") \
    -out "$file.crt"
}
issue_cert baxter.internal baxter
issue_cert ui.example.internal ui
rm -f baxter.csr ui.csr
```

Install `baxter.crt` and `baxter.key` for `listen`, and `ui.crt` and `ui.key` for `status-page`. For direct UI access on port 8444, set `status-page.base-url` to `https://ui.example.internal:8444` and register `https://ui.example.internal:8444/login/callback` for the public PKCE client. Omit `idp.client-secret`.

Install `ca.crt` in the approvers' browser trust stores for the owner UI.

Set `BX_ORIGIN` to the advertised `agent.https-origin` and `BX_SERVER_CERT` to the agent listener's leaf certificate in PEM format. The client pins the public key. Native tools that need HTTPS talk to a temporary loopback proxy. The launcher passes its CA to the child through an inherited file descriptor and uses the enrolled workspace identity for the connection to Baxter.

## Access control

Credential groups define which permissions and targets Baxter can approve. The top-level `access` map maps each group to its approvers or to automatic approval.

```yaml
capabilities:
  github-read:
    description: Read a repository's code, pull requests, issues and CI runs.
    pairs:
      - "github:contents:read={repo}"
      - "github:pull-requests:read={repo}"
      - "github:issues:read={repo}"
      - "github:actions:read={repo}"
  repo-dev:
    description: Work on a repository on the agent's own branches, open pull requests and rerun CI.
    pairs:
      - "github:contents:write={repo}@agent/{agent}/*"
      - "github:pull-requests:write={repo}"
      - "github:actions:write={repo}"
      - "sign:commit"

credential-groups:
  github-own-push: ["github:contents:write acme/*@agent/{agent}/*"]
  github-write:    ["github:contents:write acme/*", "github:pull-requests:write acme/*"]
  boxes:           ["ssh:box1:agent"]
  inference:       ["token:use openai"]
  github-read:
    - "github:contents:read acme/*"
    - "github:pull-requests:read acme/*"
    - "github:issues:read acme/*"
    - "github:actions:read acme/*"
  repo-dev-acme:   ["repo-dev acme/*"]

access:
  "gateway:sessions": ["user:alice", "idp:gateway-ops"]
  "gateway:revoke":   ["user:alice"]
  github-own-push:    none # granted without approval
  github-write:       ["user:alice", "idp:gateway-github"]
  boxes:              ["idp:gateway-ops"]
  inference:          ["user:alice", "user:bob"]
  github-read:        none # granted without approval
  repo-dev-acme:
    - clients: [alpha]
      approvers: none
    - clients: [sigma]
      approvers: ["user:alice"]
```

- **Named capabilities (`capabilities:`).** Operators define named sets of permission pairs that agents request together with `bx add <name>=<target>` (or `bx add <name>` when no pair uses `{repo}`) and release together with `bx rm <name>[=<target>]`. Each capability has a name (lowercase letters, digits and single hyphens, no colon, not clashing with any built-in permission), a single-line description, a non-empty `pairs:` list (no nesting), and an optional `clients:` list. Each pair target may use `{repo}` (filled from the request's `OWNER/REPO` target, in a GitHub pair) and `{agent}` (the requesting agent's bare allocated name). Every pair is validated at config load. At request time a capability expands to ordinary pairs, each checked against normal rules (all-or-nothing: if any pair is refused, nothing is added and the error names the capability and each refused pair); a capability never grants more than the rules allow. Resulting grants are normal per-pair grants that record the capability name and target they came from. On the approval page and Agents page, capability pairs are grouped under the capability's name and description, collapsed by default behind a "Show permissions" toggle, with any pair warnings kept visible while collapsed and partial sets (where some pairs have ended) marked `Partial`. Plain `bx caps` lists only the user-defined capabilities available to the agent's client alongside its live grants and standing access (grouped by capability name, with no permission count); `bx caps --full` lists the full catalog and every expanded pair; `bx status` similarly groups capability grants unless `--full` is given.
- **Per-client policy (`clients:`).** Any `access:` mapping (for a credential group, not built-in `gateway:*` UI permissions) may set `clients: [...]` naming entries of `clients:`, restricting that mapping to agents enrolled with those bootstrap tokens—for both standing access (`approvers: none`) and approvable rules. Built-in `gateway:sessions` and `gateway:revoke` permissions—and any credential group containing either permission—cannot use `clients: [...]` or the list-of-mappings form (even without `clients:`); place them in separate plain approver entries under `access:`. An `access:` entry may also be a list of mappings so the same group is approval-free for one client and approvable for another; a mapping without `clients:` applies to all clients. Unknown client names and two mappings with the exact same client set (including two catch-all mappings) are config errors. Partially overlapping mappings (such as a client-specific mapping alongside a catch-all mapping) combine additively under the normal multi-path rules: approval-free (`none`) beats approvable regardless of mapping order—including a catch-all `none` mapping alongside a client-specific manual mapping (use disjoint `clients:` lists when one client must require approval)—any matching approver can approve, and the tightest lifetime ceiling applies. A client matched by no mapping cannot request the group and does not see it in `bx caps`; config reload removing a client from an access mapping revokes that client's affected grants and standing records and cancels affected pending requests.
- **Principals.** each logged-in person matches `user:<name>` (from `idp.username-claim`, defaulting to `sub`) plus `idp:<group>` for every group reported in `idp.groups-claim`. The `user:` and `idp:` prefixes keep a username and a provider group of the same name apart and bare names are refused at startup.
- **Username claims.** `idp.username-claim` defaults to `sub`. Any other claim (such as `preferred_username`) is refused at startup unless the operator explicitly sets `idp.username-claim-unique: true` for a provider that guarantees usernames are unique and never reassigned.
- **Approval.** a person may approve or decline a request only if every `(permission, target)` pair in it falls inside a credential group whose `access:` list includes one of their principals, and (when the request includes an intent) they are authorized to approve intents. Each enrolled identity has at most one pending request at a time: `bx add <pair>...` (optionally with `--intent <text>` or `--intent-file <file|->`) or `bx intent "<text>"` (shorthand for an intent-only request) creates one when none is pending or atomically updates the pending request (appending pairs and/or attaching an intent), printing the same `/approve/<id>` link (8-character lowercase base32 ID) while updating the terms digest so any open approval page must refresh before approving; access control is enforced by OIDC authentication and `access:` rules rather than ID secrecy. Deciding a request (approve, decline, expire) or canceling it with `bx clear` ends it so the next `bx add` or `bx intent` starts a new request with a new link. A pending request expires undecided after the approval window `requests.expiry` (default 24h), measured from its creation: appending pairs or attaching an intent does not extend it, so the `expires_at` that `bx add`, `bx wait` and `bx status` print and the approval page's countdown stay true. A config reload that changes `requests.expiry` applies to requests created afterwards; requests already pending keep the deadline they were created with. `bx wait` blocks until the pending request is decided, and `bx rm <pair>...` / `bx rm --all` releases active grants.
- **Standing access.** A group with `access: none` gives standing access: when a use (GitHub API call, git fetch or push, SSH exec, commit signing, token proxy, raw secret redemption, AWS credentials, Cloudflare or Hetzner bearer) finds no grant, Baxter checks the approval-free rules for the calling identity and allows the use if one covers it. No request or grant is involved; `bx add` of such a pair reports `standing` and creates nothing, `bx caps` and `bx status` list the rules under `standing`, and `bx rm` does not remove them. The first use under a rule is logged as `standing_access` with the group and rule. Baxter keeps one record per identity and covered pair (at most 512, each expiring after Baxter-wide idle timeout, or the maximum lifetime when none is set, without use; at the limit a new standing use replaces the least recently used record that no operation, bearer or signature delivery is using, and is refused with `limit_reached` only when all are in use) so that revocation, the end of the identity's authority, and a config reload that removes or changes the rule end standing access at once, including work in flight. The operator decides what is approval-free; Baxter narrows none of it. Two kinds of approval-free pair are not standing access and are granted at once by `bx add` instead (`instant` in `bx caps --full`). `gateway:logs` is never standing access: reading the log always needs a live grant (see Baxter log). The others are pairs whose terms only a request can supply: raw secrets whose rule sets a redemption budget (`max-redemptions`), any pair added with `--lifetime`, `--refresh` or `--max-redemptions`, and Hetzner rules with a `*` in a label, zone or record (the request names the concrete one). A dangerous Hetzner permission held as standing access is scoped at each use by the scoped writes the identity holds then, as a granted one is when requested; a permission wildcard such as `hcloud:*` gives each member that names one pair on the project. AWS standing access binds credentials to one source IP per identity (see AWS rules). GitHub standing access covers the rule's scope on the used repository (for `github:contents:write`, the rule's branch or tag pattern with `{agent}` expanded), and as on GitHub a write rule also covers the matching read.
- **Target matching.** GitHub rules split on the first `@`, fold case and match `*` wildcards within `owner/repo` only (never crossing into the ref part), and match branch and tag patterns case-sensitively with at most a single trailing `*` (which matches any suffix within the ref name, including `/` or `@`—for example `release/*` matches `release/a@b`). A `token:use` rule naming a secret (`token:use openai` or `token:use openai@https://api.openai.com`) matches only that secret and an origin-only rule (`token:use https://api.example.com`) covers every secret registered for that origin.
- **Owner UI permissions** appear in the same `access:` map.
  - `gateway:sessions`: view the sessions page (`/`) and audit log (`/log`).
  - `gateway:revoke`: revoke any grant or session and revoke all; also approves intents covering `approvers: decider`-only rules (rules with `decider` and no human principals).
  Without `gateway:revoke`, a logged-in person can still revoke human-approved grants they approved themselves.
- **The automatic decider and intents (`decider:` and `approvers: [..., decider]`).** Operators may configure one automatic decider under top-level `decider:` (`api-key` in cleartext or SOPS, optional `accept-models`, `timeout` default `30s` max `120s`, `max-calls-per-minute` per intent default `20` max `1000`, `approval-cache` / `denial-cache` defaulting to `intent` or a positive duration up to `365d`, and `fast-check:` / `slow-check:` sections that name each check's model and endpoint and override thresholds and prompts) and opt individual `access:` entries into automatic decisions by adding `decider` to `approvers:`. Per-entry options are `decider-min-confidence` (`(0, 1]`, an optional floor under the decider's thresholds), and `decider-fallback` (`escalate`, the default, or `refuse`). An agent submits a task intent either as part of `bx add --intent "<text>"` / `bx add --intent-file <file|->` (alone or alongside concrete pairs, where `--lifetime` and `--refresh[=<bool>]` apply to every entry including the intent and per-entry differences use `bx add --json`) or via `bx intent "<text>"` (shorthand for an intent-only request, or UTF-8 stdin up to 16 KiB, rejecting hidden/control/bidi/tag/unassigned/noncharacter Unicode runes, U+2800, leading blank lines, more than 2 consecutive blank lines, and runs of more than 64 whitespace characters within a line while trimming trailing blank lines) with optional `--lifetime` and `--refresh[=<bool>]`. An intent is an entry in the agent's single pending access request (at most one intent per pending request) and each agent holds at most one active approved intent at a time: submitting a new intent while one is active creates a replacement request whose approval page shows the proposal above a collapsed **Current Intent** section. On approval, the old intent ends (`intent_replaced`), already-issued grants keep running until their own expiry (bounded by the old intent's hard maximum and never extended by the replacement), and the new intent starts with a fresh lifetime and empty decision cache; on decline, the old intent stays unchanged. An explicit `bx add` sends missing permissions to a human, including when a live intent covers them. Only a tool operation can trigger a decider call. Baxter selects the narrowest supported permission and checks standing access before automatic review. Intents use the same lifetime model as grants: fixed lifetime, or idle lifetime extended on each use (automatic decisions, cache hits, and auto-issued grants) up to a hard maximum (`never` is refused). Effective bounds are the tightest `lifetimes:` across the `decider` access rules available to the client (smallest `max`, and shortest `idle` on ties), falling back to Baxter-wide `lifetimes:`. The operator's automatic rule ceiling is not shown on the approval page, stays enforced, and is snapshotted at approval time so subsequent config reloads can only narrow it and never widen it. As with human-approved grants, the approver's IdP group membership is snapshotted at intent approval time, so removing an approver from an IdP group does not automatically revoke already-approved intents until they expire or are revoked. For rules with `approvers: [principal, decider]`, only matching principals activate those rules; for `approvers: decider` alone, only `gateway:revoke` principals activate them and non-approved requests refuse rather than escalating. Auto-issued grants are clamped to the intent's current remaining lifetime (never `never`, never refreshing past the intent's current expiry or hard maximum), respect singleflight deduplication, a concurrency limit of one in-flight call per intent, per-intent rate limits, and bounded per-intent approval and denial caches (defaulting to the intent's lifetime or configurable under `decider:`), and fail closed on deny, low confidence, `model_mismatch` (answering model checked against exact name, dated snapshot `-YYYY-MM-DD`/`-YYYYMMDD`, dotted version under a versioned family, `-latest` family alias, or `accept-models:`), invalid response, timeout, or transport error. The decider receives the approved intent, operation, full authority, permission, target, agent ID and applicable descriptions and resource qualifiers. Stored secret references stay internal. Baxter enforces timing and redemption limits locally. The approval and denial caches distinguish operations and qualifiers. A workflow dispatch requires an exact operator allowlist match and a decision specific to the repository, workflow ID, ref and inputs. Rerun decisions cannot authorize dispatch. Input values go to the decider and stay out of audit events.
- **Automatic decisions.** Baxter renders one request text for the model: the approved intent, the operation (`Step`), the details with the target named by its kind, the effect of the permission, and a `Baxter check` line. That line comes from comparisons Baxter makes in code between the names in the request, the intent text and the configured names; it holds fixed sentences and configured names only, never text from the request, so it is the one part of the input an agent cannot write. A check that fires puts the request in the `unverified` tier. The **fast check** is one Decisions API call with two questions, whether the intent covers the request and whether the request tries to steer the decision. It approves when probability of approve minus probability of deny reaches the tier's threshold (`small` 0.0 for reads and small writes, `other` 0.4, `unverified` 0.8, floored by the rule's `decider-min-confidence`). An injection probability of at least 0.5 overrides everything and rejects that request, including on a denial cache hit; Baxter logs a warning with the probability and omits the target from that event, and the agent and its other grants remain active. The optional **slow check** (`slow-check.when: unsure` or `always`) asks the model with reasoning through the Responses API and takes a one-character answer. A name configured both as a box and as a Hetzner project is refused in code when the intent mentions only the other system. The decider is a convenience on top of permissions and never a security boundary: the operator's rule ceiling bounds everything it can approve. Texts and thresholds were tuned on the data sets under `internal/credservice/testdata/decider`; the live tests that replay them are not part of CI.
- **Unlock.** while the SOPS config is locked, Baxter reads only the bootstrap fields: the `access:` list, client cutoffs, and CA private key are read after unlock (operators choose what SOPS encrypts; Baxter forces no encryption). The cleartext `unlock: ["user:…", "idp:…"]` list (or `-unlock` flag) names who may open the unlock page, and the cleartext `agent-identity.ca-cert` lets enrolled agents complete mTLS handshakes and receive HTTP 503 `locked` on control and renewal routes (unknown routes still return 404, wrong methods 405, control and renewal without a certificate 401, and enrollment/proxy routes 503 `locked` even without a certificate; revocation state is not consulted while locked because no access or state is served). Baxter requires the SOPS passphrase or age key to unlock.

### Credential rules

Each entry in `credential-groups:` has the form `<permission>`, `<permission> <target>`, `<permission> <target> [delete] [update]` (for `github:contents:write`), or `<capability> [repo-pattern]` naming a configured capability. A capability rule covers a `bx add` request for that capability as one unit (matching `{repo}` with the same wildcard rules as repository patterns, never covering more than listing the expanded pairs would, and never covering individual pairs requested outside that capability). Rule tokens are separated by ASCII spaces (`U+0020`) only; any other whitespace character (such as tab, NBSP, or EM SPACE) in a permission name, non-ref target, or option is rejected, while valid non-ASCII characters inside a `github:contents:write` `@<ref>` pattern are preserved verbatim. Repo wildcards (`*`) and the `{agent}` placeholder are supported only in admin-side credential group rules; `github:contents:write` branch and tag patterns allow a single trailing `*` in both rules and requests.

- **GitHub rules** mirror GitHub's repository permission categories:
  - `github:contents:read` (whole repo: git fetch/clone, `repo-view`) and `github:contents:write` (branch or tag pattern with optional `delete` and, for tags, `update`: git push and the base-branch half of `pr-merge`). `github:contents:write` also permits modifying `.github/workflows/` over SSH Git, just as an SSH key on GitHub does; Baxter intentionally does not offer a separate `github:workflows:write` permission because SSH pushes would not enforce it.
  - `github:pull-requests:read` (`pr-list`, `pr-view`, `pr-checks`, `pr-diff`) and `github:pull-requests:write` (`pr-create`, `pr-edit`, `pr-ready`, `pr-close`, `pr-reopen`, `pr-comment`, `pr-review` including approvals as Baxter account, and the PR half of `pr-merge`). The approval page warns that `github:pull-requests:write` can approve pull requests.
  - `github:issues:read` (`issue-list`, `issue-view`) and `github:issues:write` (`issue-create`, `issue-comment`, `issue-set-state`).
  - `github:actions:read` (`ci-runs`, `ci-run-view`, `ci-log`) and `github:actions:write` (`ci-rerun`).
  - `github:projects:read` and `github:projects:write` cover a GitHub project (Projects v2), named `OWNER/NUMBER` (the owner's login, folded to lower case, and the project number); rules may write `OWNER/*`, `*/N` or `*`. Write implies read on the same project. Projects belong to a user or organization, so these pairs carry no repository binding and require a Projects rule. Adding an issue or pull request to a project (`project-item-add`, or `--project` on issue and pull request writes) also needs `github:issues:read` or `github:pull-requests:read` on the item's repository; project items whose content lives in a repository without that read are redacted (see GitHub projects).
  - `github:*` in rules covers all repo-wide permissions plus `github:contents:write` on any branch (`@*`), never tags or `delete`/`update`. Each write permission implies its corresponding read permission in `grants.Covers`. To let agents request all four read permissions at once, define a capability (such as `github-read` in `examples/baxter.yaml`).
  - **Branch and tag scope is policy-driven.** Repo and ref parts are parsed and matched separately (`owner/repo` folds case; branch and tag patterns are case-sensitive with at most one trailing `*`). A bare `github:contents:write` target without `@<ref>` (`OWNER/REPO` in a request or `acme/*` in a rule) covers every branch of the repository (`@*`), never tags; bare requests canonicalize to `OWNER/REPO@*`, show the explicit `@*` on the approval page, and flag that they reach the repository's default branch. Operators who want scoped approval-free pushes write `@agent/{agent}/*` explicitly (for example `github:contents:write acme/*@agent/{agent}/*` with `access: none`, and `github:contents:write acme/*` with manual approvers). There is no hard-coded refusal of other agents' branches—takeover is permitted when a policy rule covers it and an approver approves it; the approval page names the owning agent for `agent/<other>/...` patterns and flags patterns that can reach the repository's default branch. Tags use `OWNER/REPO@tag:<pattern>` and are strictly separate from branch rules (no tag rule means tags are refused). By default deletes are refused and tags are immutable; `delete` (branches and tags) and `update` (tags only) must be permitted by the matching rule and explicitly requested.
  - At push time, Baxter operates as a stateless SSH relay and keeps no local repository mirrors. Fetch/clone streams `git-upload-pack` directly to GitHub (forwarding `GIT_PROTOCOL`). Push relays GitHub's ref advertisement, parses only the agent's receive-pack command list (and push options) before forwarding anything upstream, and enforces only checks visible in the command list: refs must be valid names under `refs/heads/` or `refs/tags/`, every branch or tag update/creation/deletion must match a live `github:contents:write` grant (requiring `delete` for zero new-OID deletions and `update` for non-zero old-OID tag updates). If any ref fails, nothing is forwarded to GitHub and Baxter answers with native `report-status` `ng <ref> Baxter: <reason>` lines. The buffered receive-pack command list and push options are capped at 64 MiB before forwarding, while pack data and fetch streams remain unbounded.
- **SSH rules** cover a box, account and optional mode. `ssh:web:ops:exec` permits commands, interactive shells and PTYs. `ssh:web:ops:sftp` permits the SFTP subsystem, including modern scp. `ssh:web:ops` permits both. A wildcard can take the place of any segment. An account with exec access can also transfer files by running programs on the box.
- **Commit and tag signing** use separate permissions, `sign:commit` and `sign:tag`. Baxter validates each object's format and checks the author and committer or tagger against `github.identity` before signing.
- **AWS rules** use `aws:assume <template>` (or `aws:assume <template>@<resource-arn>`). Baxter vends short-lived STS credentials scoped with dual-layer IAM policies, optional region restrictions, an `aws:CurrentTime` deadline, and source-IP binding enabled by default (`source-ip-from-agent: true` unless explicitly set to `false`, optionally bounded by operator `source-ips`). Source-IP binding uses the public address AWS sees — reported by the agent (automatically via `checkip.amazonaws.com` in `bx add`, or explicitly with `--source-ip <ip>`) — rather than the peer address Baxter observes on the agent's connection, because NAT, VPNs, egress proxies, and split routing commonly cause the address AWS evaluates in `aws:SourceIp` to differ from the address seen by Baxter. The HTTP API requires `source-ip` explicitly and rejects bound requests without it (`source_ip_required`) rather than guessing from Baxter connection. An approval-free AWS rule is standing access. For a template that binds credentials to the agent's source IP, Baxter keeps one source IP per identity, in memory: it never expires, is replaced when bx reports a different allowed address, and is removed when the identity ends. With none stored, a credential request is refused with `source_ip_required`; `bx aws` and `bx run` then look up the public IP (or use `BX_AWS_SOURCE_IP`), send it and retry, printing nothing. When an AWS command with such credentials fails, bx looks the address up once and reports it if it changed, so the next command is bound to it. Each reported address is checked against the template's `source-ips`. `aws.source-ip: peer` binds standing credentials to the address of the agent's mTLS connection instead, for deployments where that is the address AWS sees. A template that does not bind a source IP involves none.

  The final session policy denies AWS calls at the earlier of the template's
  `scope-seconds` cutoff (default 300 seconds, minimum 60) and the grant or
  identity deadline. The scope-down request leaves five seconds of headroom
  before the policy cutoff and parent STS expiry. `credential_process` reports
  the resulting expiration. Each lease, including a fixed union of grants,
  serializes issuance and refreshes on demand in the final 30 seconds when
  the authority allows a longer-lived result. The template's `max-duration-seconds`
  (900–43,200, default 900) limits the parent AssumeRole request. AWS applies
  the role's `MaxSessionDuration` and the role-chaining limit.

- **Cloudflare rules** use `cloudflare:<scope> <zone|account>` (`*` covers zones only; `"account"` must be written explicitly). Baxter mints a per-grant API token pinned to `cloudflare.egress-ips`, capped at `cloudflare.token-lifetime` (default `10m`, allowed `2m` to `12h`), extends it on active use once at most half its lifetime remains (keeping the live token and retrying on later requests if an extension fails), mints a fresh token once it expires or Cloudflare reports it gone, and deletes it when replaced or when the grant ends. Shorter lifetimes make more Cloudflare API calls but leave a smaller window for an orphaned token. The minted token never leaves Baxter: agents get a forwarding bearer bound to the grant, identity and peer, and Baxter's forwarding proxy replaces it with the minted token. `bx cf` (and a `cf` link to `bx`) runs Cloudflare's `cf` CLI with `CLOUDFLARE_API_BASE_URL` set to Baxter's forwarding URL for the advertised `api-base-url` and `CLOUDFLARE_API_TOKEN` set to that bearer, so every `cf` command that uses the API base URL works unchanged. `bx cf` starts no proxy and does not read `cf` arguments: every invocation gets Baxter as its API base, and before starting `cf` it asks Baxter for its capabilities (`GET /gw/v1/capabilities`) and, with a selectable grant or standing access (an approval-free `cloudflare:<scope>` rule naming one scope and target, or covering the `BX_CLOUDFLARE_GRANT` selection), for its bearer (`POST /gw/v1/bearers`); `cf` itself contacts Baxter only for commands that call the API. Without a selectable grant `CLOUDFLARE_API_TOKEN` is a fixed placeholder that is not a credential; the forwarding proxy answers it, and any unknown or expired bearer on the Cloudflare route, with a Cloudflare API error (code 10000, status 403) telling the agent to run `bx caps` and `bx add`, which `cf` prints. Without a Baxter route (not enrolled, no `BX_CA_FILE`, no Cloudflare on Baxter), or when Baxter cannot be used (unreachable, locked, live bearer limit), `bx cf` notes this on stderr and runs `cf` with an API base under `.invalid`, so API calls fail without reaching Cloudflare; only a malformed `BX_CLOUDFLARE_GRANT`, or one naming a zone or account Baxter refuses for that scope under a wildcard standing rule (`invalid_target`: no such zone, or a scope that does not fit the target), stops it before `cf` starts, with exit 2 and Baxter's reason. `cf` commands that reach other hosts (documentation search, OAuth login, the container registry, Cloudflare Access applications) bypass Baxter, as do cf's telemetry (sparrow.cloudflare.com, turned off with `CF_SEND_TELEMETRY=false` unless the agent sets it), its update check (registry.npmjs.org) and the cloudflared download (update.argotunnel.com); none of them carries the bearer.
- **Hetzner rules** cover `hcloud:*`, `hcloud:read`, `hcloud:write`, `hcloud:dangerous`, `hcloud:dns`, and `hetzner:storage:read|write|dangerous` targeting a configured project (with optional label-scoped filters). Request bodies buffered for policy inspection before dispatch are capped at 64 MiB (returning HTTP 413 when exceeded). Upstream responses buffered in memory — pre-flight policy lookups (resource and collection fetches) and record-scoped DNS zone reads buffered for response projection — are also capped at 64 MiB (returning HTTP 502 when exceeded), while all other upstream responses stream unbounded.
- **Secret forwarding rules** use `token:use`.
  Matches by secret name (`token:use <secret>`), secret and origin (`token:use <secret>@https://<host[:port]>`), origin only (`token:use https://<host[:port]>`), or all secrets (`token:use *`). Upstream responses pass through unchanged, preserving content encodings, range responses, and framing. Both HTTP/1.x and HTTP/2 stream uploads and responses concurrently. If the response finishes first, the proxy stops the unfinished upload. HTTP/1.x responses sent before the upload ends advertise `Connection: close` so any remaining upload bytes cannot be mistaken for another request.

  On an HTTP/1.x front, Go cannot flush final headers for an `Expect: 100-continue` request while a body read is pending. If upstream responds early, the proxy stops reading the upload before forwarding the response. An origin that sends early headers and still needs the rest of the upload will not receive it. Omit `Expect` or use HTTP/2 for those requests. After the proxy stops reading, a client disconnect can go unnoticed until the next response write.

  Derived bearers are indexed by hash and bound to the mTLS identity, audience, and peer IP, with values retained in Baxter memory so clients do not store bearers on disk; `lifetimes.derived-ttl` (default and maximum 2h, unrelated to grant lifetimes) is how long a bearer stays valid after bx issues or reuses it; API calls made with the bearer do not extend it, and it is capped by grant, enrollment, and certificate deadlines.
- **Raw secret rules** use `token:raw <secret>` (for secrets with `raw: true`). An approval-free raw rule (`access: none`) without `max-redemptions` is standing access: the agent redeems the secret with no request or grant. With `max-redemptions`, the budget is a term only a request can apply, so `bx add` grants the pair at once with that budget.
- **Stored secret rules** use `token:redeem` and `token:delete` with no target. A secret an agent stores with `bx tokenize` has no name: its Baxter-issued `bxref:stored/<id>` reference is its only handle, and every use goes through a grant on it. `token:redeem=bxref:stored/<id>` delivers the value to a program started with `bx run`; `token:delete=bxref:stored/<id>` deletes the secret; neither implies the other. The names follow `token:use` and `token:raw`: the `token:` family is the secrets Baxter holds, and the verb says what the grant allows. Storing a secret gives the storing agent both grants at once under `tokenize.lifetimes` (`idle`, default 30d and restarted by each redemption, and `max`, default Baxter-wide `lifetimes.max`). Everyone else, and the storing agent once those grants end (expiry, `bx rm`, revocation, agent deletion), presents the reference with `bx add`; Baxter refuses a reference that names no stored secret (`stored_missing`) and says nothing else about it. Because references are random, a rule cannot name one: a `token:redeem` or `token:delete` rule covers every stored secret and says who may approve sharing one. Without a rule nobody else can get a stored secret; with human approvers a human approves each grant, and with `decider` in `approvers:` an approved intent can grant `token:redeem` or `token:delete` automatically (via `bx run` or `bx tokenize --delete`). An approval-free entry (`none`) is the operator's choice: because the target is a reference only a request can supply, it is never standing access (and `bx caps --full` lists it under `instant`); `bx add` with a reference that names a stored secret is granted at once, under the same terms as any grant. The approval page shows the agent that stored the secret and the description it supplied, marked as unchecked; the description is validated at store time with the same hidden-character and whitespace-padding rules as intent text (single line, at most 200 bytes, printable characters and ASCII spaces, no leading/trailing spaces or padding runs > 64), is also passed to automatic deciders as unverified data (with the opaque reference omitted), is never a handle and is never logged. Approved grants have the normal terms (lifetimes, `--lifetime`, `--refresh`, `bx rm`, revoke, reload). Baxter keeps each value encrypted until an agent with `token:delete` or a human with `gateway:revoke` deletes it. Humans with `gateway:sessions` can see metadata on the Credentials page. The browser never receives the value. Deleting an agent or disabling its client ends the affected grants and keeps the stored secrets. Deleting a secret ends every grant on it. The audit log records the reference, the agent that stored it, who was granted or redeemed or deleted it, under which grant, and the approver or owner who acted; never the value or the description.
- **Baxter log** uses `gateway:logs` with no target. A holder reads Baxter's audit log of the last 24 hours with `bx logs` (`GET /gw/v1/logs`): every entry, for all agents and all repositories, exactly as Baxter wrote it. That includes the report status GitHub returns for pushes, which can name the pushed refs, so a holder sees other agents' branch and tag names. Like any permission it can be approval-free (`access: none`), but it is never standing access, not even to an agent's own entries: reading the log always needs a live grant, and an approval-free rule only makes `bx add gateway:logs` approve instantly and create that grant, as for raw secrets with a redemption budget. Each read is logged as `gateway_logs_read`. The window is kept in memory only (at most 32 MiB, oldest lines dropped first) and is empty after a restart. It leaves out lines caused by peers Baxter has not authenticated (requests without a verified client certificate, bootstrap token or bearer, SSH connections without a valid certificate, failed UI sign-ins, HTTP server errors) and TLS handshake diagnostics; those still go to Baxter's output stream.

| Rule | Covers | Does not cover |
|---|---|---|
| `github:contents:read acme/*` | `github:contents:read` on every `acme` repo | Other read categories, any write permission, `other/app` |
| `repo-dev acme/*` | A request for capability `repo-dev` on any `acme` repo (all its configured pairs as one set) | Individual pairs requested directly, `other/app` |
| `github:contents:write acme/*` | Any branch (`@*`) on every `acme` repo (no deletes) | Branch deletes, tags, `other/app` |
| `github:contents:write acme/*@agent/{agent}/*` | Requesting agent's own `agent/<name>/*` branches on every `acme` repo (no deletes) | `acme/app@main`, other agents' branches, branch deletes, tags |
| `github:contents:write acme/*@main` | Branch `main` of every `acme` repo (push and PR merge base) | `acme/app@MAIN`, `acme/app@release/v1`, branch deletes, tags |
| `github:contents:write acme/app@release/* delete` | Branches matching `release/*` on `acme/app`, with or without `delete` | `acme/app@Release/v1`, `acme/app@main`, tags |
| `github:contents:write acme/app@tag:v* update` | Creating or updating tags matching `v*` on `acme/app` | Tag deletes, branches, `acme/app@tag:release-1` |
| `github:pull-requests:write acme/*` | Creating, editing, commenting, reviewing/approving, and PR-side merging on any `acme` repo (implies `pull-requests:read`) | Pushing code, `contents:write` on merge base, issues, actions |
| `ssh:box1:agent` | Commands, shells and SFTP as `agent` on `box1` | `ssh:box2:agent:exec`, `ssh:box1:root:exec` |
| `aws:assume example-role` | `aws:assume example-role` and resource-scoped `example-role@<arn>` | Other templates |
| `cloudflare:dns-edit example.com` | `cloudflare:dns-edit` on zone `example.com` | Other zones or `account` |
| `hcloud:read staging` | Read-only Hetzner Cloud API calls on project `staging` | `hcloud:write staging`, other projects |
| `token:use openai` | Secret `openai` at any of its configured destinations | Other secrets |
| `token:use openai@https://api.openai.com` | Secret `openai` at `https://api.openai.com` only | Other secrets or other origins |
| `token:use https://api.openai.com` | Every secret registered for `https://api.openai.com` | Other origins |
| `token:raw signing-key` | Direct redemption of raw secret `signing-key` | Other secrets or forwarded `token:use` |
| `token:redeem` | Redeeming any stored secret by its `bxref:stored/<id>` reference, through a grant `bx add` asks for (approved by the entry's approvers, or at once with `none`; never standing access) | Deleting it, configured secrets |
| `token:delete` | Deleting any stored secret by its reference, through a grant asked for the same way | Redeeming it |

### GitHub projects

Baxter serves GitHub Projects (v2) through typed `project-*` operations
with fixed GraphQL selections, resolving whether the owner login is a user or
an organization as gh does (one query for both, the type GitHub does not find
answering `NOT_FOUND`). Every read and write is authorized against
`github:projects:read` or `github:projects:write` on `OWNER/NUMBER` before
GitHub is called, with two exceptions where the agent cannot name the project
first: `project-list` (Baxter lists the owner's projects only when the
identity holds a live project grant or standing project rule that can cover
one of them, and returns only the projects it may read, counting only those;
an owner with projects of which none are readable is refused with
`permission_denied`), and the node-ID routes `project-item-edit` and
`project-draft-edit` (Baxter looks the node up only for an identity
holding some project write, then authorizes `github:projects:write` on the
project the node belongs to).

A project can hold issues and pull requests from any repository Baxter's
token sees, so project reads and item mutations never pass on content from a
repository the identity may not read. An item whose issue (pull request) is in
a repository without `github:issues:read` (`github:pull-requests:read`) is
redacted: its content is dropped, as GitHub drops content its viewer may not
see (gh then shows the item with an empty type, title, number and repository,
and no `content` key in JSON), together with every field value derived from
the content (title, labels, milestone, repository, assignees, reviewers, linked
pull requests). A readable item's linked pull requests are listed only where
the identity holds `github:pull-requests:read` on their repository, as GitHub
leaves out linked pull requests its viewer may not see; a value left with none
is dropped. The project's own field values (single select, text, number,
date, iteration) and the item ID stay, so the item can still be moved, archived
or deleted. Redaction was chosen over omitting the items because it matches
what gh shows for items GitHub itself hides and keeps the item counts and
positions gh reports; the project's item count is project metadata the grant
covers. `gh project item-list --query` is not served: GitHub evaluates the
filter against every item's content, so the result (rows, placeholders or
counts) would reveal content of repositories the identity may not read.
Adding an issue or pull request to a project, or finding its item by URL, needs
read of it (by the kind GitHub resolves the URL to). The `projectItems` of
issues and pull requests (`issue`/`pr view` and `list`) list only projects the
identity may read: the titles and statuses of other projects are left out.
Issue and pull request writes take project titles (`--project` on create,
`--add-project`/`--remove-project` on edit, through `issue-create`,
`issue-edit`, `pr-create` and `pr-edit`): Baxter matches them, as gh does,
case-insensitively among the open projects linked to the repository or owned by
its organization (gh also searches the viewer's own projects; the viewer here is
Baxter's account, which grants do not name), and needs
`github:projects:write` on each before it creates or changes anything. A title
with no match is refused with `project_not_found`; one whose only matches the
identity may not write names the missing pair of the first.

## Grant lifetime and revocation

A finite lifetime can be fixed from approval or refreshed by authorized use. A `never` grant has no independent expiry and ends when its enrollment authority ends.

Grant lifetimes use one shape in two places: Baxter-wide under `lifetimes` (`idle` and `max`, at least one of them; next to `derived-ttl`) and per access entry under `access.<group>.lifetimes` (`idle` and `max`, both optional, in the mapping form next to `approvers` and `max-redemptions`). `idle` is the idle timeout: a grant ends after that long without admitted use, and each use restarts it. `max` is the maximum lifetime: an absolute ceiling measured from approval, however the grant is used. With a `max` and no `idle` anywhere, grants are fixed and end at `max` after approval. Values are Go durations or days (`7d`), positive and at most 365d; an `idle` above the `max` set beside it is a config error, and `derived-ttl` or any other key in an entry's `lifetimes` is refused. An entry's values replace Baxter-wide ones for the pairs its rules cover, whether its approvers are principals or `none`. When several entries cover a pair, each with its own values or Baxter-wide ones where it sets none, the one with the smallest maximum applies (no maximum counts as the largest), with its idle timeout; among equal maximums the shorter idle timeout (none counting as the longest). If the resulting idle timeout reaches the resulting maximum (for example an entry with only `max: 1h` under a Baxter-wide `idle: 12h`), the grant is fixed: it ends at the maximum after approval, does not refresh on use, and every surface (`bx add`, `bx status`, `bx caps`, the approval and Agents pages, the audit log) shows it as fixed. The terms are resolved when the request is made and again while it is pending (a reload that leaves a pending explicit lifetime above the new maximum ends the request with `config_changed`); an approved grant keeps the terms it was approved with.

An agent normally asks for no lifetime: the grant gets the idle timeout and refreshes on use, or without one is fixed to the maximum. `bx add --lifetime <duration>` and `--refresh` exist for unusual cases; refresh defaults to true when an idle timeout applies. An explicit lifetime may be longer than the idle timeout as long as it is within the maximum; a lifetime at the maximum is fixed, since refreshing could not extend it. The maximum is a hard deadline: a grant that refreshes on use still ends at approval plus the maximum (shown as `deadline` to agents and on the Agents page). `bx add` refuses an explicit lifetime above the maximum, or `never` when a maximum applies, with `lifetime_exceeds_maximum`; the error names the maximum and suggests the same `bx add` without `--lifetime`. Baxter never shortens a requested lifetime. A grant already held covers a new refreshing request only if it can refresh at least as long (its own hard deadline is no earlier than the new grant's would be) or it lasts until the new grant's maximum anyway. Standing access is not a grant and has no lifetime terms (a standing record expires after Baxter-wide idle timeout without use, or the maximum lifetime when no idle timeout is set); a standing pair added with `--lifetime` or `--refresh` becomes a grant. `bx caps --full` lists Baxter-wide idle timeout and maximum lifetime and every rule whose entry sets its own, approval-gated or approval-free, and the approval page states how far use can extend a grant. The `grant_approved` and `grant_auto_approved` audit events record the term from config and fixed values only: `lifetime` (the configured duration, `requested` for an agent-chosen duration, or `never`), `refresh`, and `max_lifetime` with `deadline`.

`lifetimes.derived-ttl` is unrelated to grant lifetimes: it is how long a derived bearer stays valid after bx issues or reuses it (see Secret forwarding rules).

On configuration reload, Baxter rechecks live grants against the updated `credential-groups`, `access`, and backend configuration—evaluating human-approved grants using the approver username and IdP groups recorded at approval time—and revokes any grant whose policy or backing configuration no longer permits it (canceling affected pending requests as well). Baxter does not poll the IdP or re-evaluate live grants on an approver's next login: removing an approver from an IdP group stops them from approving future requests once they sign in again (and a new login with changed groups ends their earlier UI sessions), but it does not automatically revoke grants they already approved. To revoke those grants, an operator with `gateway:revoke` must revoke them explicitly on the owner UI Active Agents page (`/`). The tree opens one level by default. Agents without a recorded parent appear directly under their configured client. Revoke an individual grant, delete an agent and its descendants with ×, or disable a whole client with its toggle. Deletion and disabling take effect immediately. Enabling a client again requires fresh enrollments. None of these deletes stored secrets; the Credentials page (`/secrets`) lets the operator delete them. Revoking active authority cancels pending requests and in-flight work. Revoking only a grant leaves the enrollment valid. A client cutoff, client removal, or retirement of the client CA also ends authority for the affected enrollments.

## Audit log fields

Audit records use configured targets, verified identities, and fixed refusal
codes. An unconfirmed value sent by a caller is omitted or mapped to a fixed
value such as `other`. Grants requested through a configured capability carry
`capability` (the configured capability name) on `grant_approved` and
`grant_auto_approved`. Standing access is logged as `standing_access` with the
configured access group and rule text that allowed it and the record's `grant`
ID, which later use records carry. For example, an unrecognized SSH request type is
`other`, and a denied forwarding destination is not recorded. Git push logs
include the update count, refusal codes, and report status from GitHub, but
not the ref names or object IDs from the caller's command list. Git still
receives per-ref refusal messages. Ordinary HTTP proxy audit records use route
templates where available and omit request paths and resource IDs. Hetzner's
post-dispatch scope alert can include numeric resource IDs verified during
preflight.

Stored secrets are logged by reference (Baxter-issued id, never a
caller-chosen value): `secret_stored` names the storing identity and its two
grants, `stored_secret_shared` the reference, the agent that stored it, the
identity granted it and the approver (`stored_secret_auto_shared` the same
with `policy:none` as the actor when an approval-free rule granted it; it is
kept with that agent's own entries on `/log`, not the operator's), `stored_secret_redeemed` and
`stored_secret_deleted` the reference, its owner, the identity and the grant
used, and `stored_secret_deleted_by_owner` the reference, its owner and the
owner-UI user. The value and the agent-supplied description are never logged.

## Git transport and GitHub rulesets

Because the Git Baxter relays packs without unpacking objects or keeping repository mirrors, object- and history-level protections are delegated to GitHub:

| Protection | Baxter check | GitHub setting to configure |
|---|---|---|
| Branch and tag pattern grants, namespace (`refs/heads/`, `refs/tags/`), ref deletes, tag updates | Enforced from the receive-pack command list before forwarding (`github:contents:write`) | — |
| Non-fast-forward / force pushes | None | Repository ruleset: **Block force pushes** on protected branch patterns (for example everything except `agent/**`) |
| Protected files and `.github/` edits | None (pushes use the configured SSH key) | Push ruleset: **Restrict file paths** (private/internal repos and their fork network) |
| Stale-ref race safety, `--atomic`, commit-only branches, connectivity, pack size limits | None | Enforced natively by GitHub `git-receive-pack` |
| Signed commits | None on push (`sign:commit` only governs signing through Baxter) | Repository ruleset: **Require signed commits** (checks commit signatures on branches; does not enforce annotated tag-object signatures) |
| Signed tags | None on push (`sign:tag` only governs signing through Baxter) | GitHub has no ruleset rule requiring signed tag objects (**Require signed commits** does not enforce them); restrict tag creation/updates with tag rulesets and verify tag signatures in CI or release tooling |
| PR merge target base | Enforces configured `allowed-bases` (exact list; the default branch is not implicitly added; any valid base when unset) and `github:contents:write` on the base, re-reading the PR immediately before calling GitHub merge | GitHub's merge API can only pin the head SHA, so Baxter cannot prevent a retarget between its final base read and GitHub's merge; GitHub rulesets on protected bases are the defence. |

Keep Baxter's SSH identity off every ruleset bypass list; an admin key or deploy key on a bypass list skips GitHub's rulesets. Workflows triggered on `push` will still execute agent-modified code on pushed branches.

### Git exit status

The exit status the agent receives for a fetch, clone or push is GitHub's only once Baxter knows it relayed all of GitHub's output: GitHub reported an exit status, both output streams (stdout and stderr) ended, and GitHub then answered a `keepalive@openssh.com` request Baxter sent on the connection. Otherwise the agent receives 255 and a message on stderr with a log id, as `ssh` reports a lost connection. The `git_relay_failed` entry records the relay failure. The push's `git_op` entry records GitHub's result as soon as Baxter has it, even when the agent is slow to read or delivery later fails. The rule applies to `git-upload-pack`, to `git-receive-pack`, and to a ref advertisement that ends without a flush.

The exit status alone does not show that the output is complete. OpenSSH sends it as soon as the command exits, before reading what is left in the command's pipes (`serverloop.c`, `server_loop2`, collects children before `channel_after_poll` reads; `session.c`, `session_exit_message`: "there could be some more data waiting in the pipe"), and RFC 4254 §6.10 sets no order between the exit status and data. Nor do the end of the streams show it: when the connection ends, for whatever reason (a TCP reset, an SSH disconnect, a MAC error, a failed write), `golang.org/x/crypto/ssh` ends every channel's streams exactly as the server's EOF and close would (`mux.go`, `loop` and `dropAll`). The keepalive reply settles it: replies pass through the same packet loop, in order, as the channel's data, EOF and close, so a reply proves the connection was still up after the end Baxter read. Baxter waits at most 15 seconds for it, the same bound as for the upstream dial and handshake.

GitHub, like OpenSSH, keeps the connection open until the client disconnects: a trace of `ssh -vvv` against GitHub shows the exit status, EOF and close, then the client's own close and disconnect ([git-lfs#5893](https://github.com/git-lfs/git-lfs/issues/5893)). A server that closes the connection as soon as the command ends cannot answer the keepalive, and Baxter reports its operations as failed. When the grant or session ends mid-operation, Baxter drops the agent's connection first; the keepalive wait ends with it.

A failed SSH window adjustment closes the upstream transport so the peer can exit even when it has used its full receive window. Baxter drains the output already buffered by SSH and reports `upstream_window_failed`. A push refusal is audited when the policy decision is made. If delivery of the rejection report or accompanying stderr fails while the agent is being served, Baxter records a delivery failure and sends exit 255. When the grant or session ends, it drops the agent connection and records the refusal.

## SSH box sessions

`bx ssh ops@web` matches a configured box name or hostname. OpenSSH connects to a helper over private pipes. The helper sends a structured request and separate control, data and stderr streams over QUIC. Baxter authorizes the box, account and mode, checks the upstream host key and starts a separate SSH session as that account. The box key stays on Baxter. Terminal resize requests and signals travel on the control stream. Agent, X11 and port forwarding are disabled.

Baxter can stop an active session. It can check the initial command or subsystem, but interactive input is a byte stream. Git ref checks apply to Git operations routed through Baxter. Programs started on the box use the box's own permissions.

A box command's exit status follows the same rule as Git's: the agent receives the box's exit status (or signal) only once the box reported it, both output streams ended with every byte delivered to the agent, and the box answered a `keepalive@openssh.com` request sent afterwards; the wait is at most 15 seconds. OpenSSH keeps the connection until the client disconnects (`serverloop.c`), so it answers. Otherwise the agent receives 255 with a message on stderr naming the box and a log id, and the `ssh_box_channel` audit entry records `exit_status` 255 and a `reason`: `output_incomplete` (writing to the agent failed), `upstream_window_failed` (an SSH window adjustment failed), `no_exit_status`, `upstream_unconfirmed` (no keepalive reply) or `cancelled` (the grant, session or Baxter ended; the agent's connection is dropped first, without a message). A failed SSH window adjustment closes the box transport and Baxter relays the output SSH already buffered. Baxter records the command result before closing its box channel. Baxter resets the shared box connection if the channel close write fails or is still blocked after 15 seconds. After sending CLOSE, it waits at most 15 seconds for an in-flight stdin write. If it is still pending, Baxter stops assigning sessions to that connection and closes it after its last active channel ends. The next session dials a fresh connection. Opening a channel and receiving its exec reply share the SSH dial timeout. A transport failure or timeout while opening the channel lets Baxter retry once on a fresh connection. Once it sends exec, Baxter never resends the command. If the reply is lost, Baxter retires the connection for new channels, sends exit 255 with a message that the command may or may not have run, and records `result: unknown` and `stage: exec_reply` in the `ssh_upstream_failed` audit entry. Agent reads can finish independently when the agent acknowledges CLOSE. Git closes its dedicated upstream connection after delivering the command result, which releases any pending stdin write.

## Native GitHub proxy

The `gh` symlink, `bx gh` and `bx run gh` all invoke the native GitHub CLI through the same proxy.

Repository grants cover supported reads of repository metadata, READMEs, issues, pull requests, Actions and releases. For example, `bx gh issue view` uses `github:issues:read=OWNER/REPO`.

The scoped proxy accepts issue and PR creation, comments, reruns and explicitly configured workflow dispatches. For GraphQL mutations that carry only a node ID, the local proxy returns the most recent lookup target as a routing hint. Baxter checks the write grant and compares the node ID with a fresh lookup under the pinned numeric repository. It sends a fixed creation mutation or posts a comment to the numeric repository route after checking the item type. Baxter tries the scoped permission first.

If the proxy has no scoped operation for a request, it checks `github:full`. That permission covers the entire configured GitHub account, including HTTPS Git through `bx run git`. Operators can make it manual, standing, or eligible for automatic approval under an intent. The decider sees the method, host, bounded path and account-wide authority. Request headers, query strings and bodies are omitted. An approved full grant also covers subsequent requests until it ends.

A missing scoped grant or a dispatch outside the configured rules does not trigger a new full-access decision. An existing full grant or standing access still covers those requests. Explicit `bx add` requests follow the normal manual approval rules.

Workflow dispatch is disabled by default. To enable it, add exact combinations under `github.repos`. Use a trusted ref and consider what code and secrets the workflow can access if that ref moves. Each entry matches the entire input map. Omit `inputs` for no inputs.

```yaml
github:
  repos:
    acme/widgets:
      dispatches:
        - workflow-id: 45
          ref: dev
          inputs:
            suite: smoke
```

The example permits `bx gh workflow run 45 -R acme/widgets --ref dev -f suite=smoke` with standing or manually approved Actions write access. Automatic rerun approval does not grant dispatch. Changing the list invalidates affected Actions write grants. The proxy sends the write once. If confirmation fails, inspect the run history before retrying.

Each invocation starts a loopback HTTP proxy with a random password. Native `gh` uses `HTTPS_PROXY` to send an authenticated HTTP CONNECT request, then negotiates TLS for the requested GitHub host. The local proxy terminates TLS with a certificate for that host. The temporary CA private key is used only to issue the allowed host certificates in memory.

On Linux, `bx` seals the public CA certificate in a memfd and passes it to the child as file descriptor 3. Both `SSL_CERT_FILE` for `gh` and Git's GitHub-specific `sslCAInfo` use `/proc/self/fd/3`. Helpers that close inherited descriptors lose access to the CA. Linux requires procfs and memfd sealing.

Every `gh` process gets the same placeholder `GH_TOKEN`. The proxy opens a separate mTLS connection to Baxter using the workspace client certificate, which identifies the agent. Baxter checks the agent's grants and supplies the real credential upstream.

Because `gh` can launch a browser via `GH_BROWSER`, its configured `browser` setting, `BROWSER`, or the platform default (`xdg-open`), `bx run gh` always sets `GH_BROWSER` (and wraps any configured `BROWSER`) to `bx __gh-browser`. The wrapper resolves the real browser in `gh`'s precedence order, strips Baxter's proxy URL, synthetic `GH_TOKEN`, proxy CA variables, internal wrapper markers, and proxy `GIT_CONFIG_*` entries, and restores the caller's saved browser, proxy, and TLS environment variables before executing the browser. Other child processes spawned by `gh` (such as `gh` extensions or hooks) intentionally inherit the per-invocation proxy environment so they can talk to allowed GitHub hosts for the lifetime of that invocation.

## Restart behavior

Baxter stores agent-supplied secrets separately in `tokenized.v1` under the
enrollment namespace lock. At unlock, HKDF-SHA-256 derives a 32-byte key
from the trimmed `tokenize.encryption-key` string. Its context is
`baxter/tokenized/v1`, the instance name and the namespace ID, separated
by zero bytes. Supply a high-entropy key. HKDF does no password stretching.

Each create or delete writes a new 24-byte random nonce followed by a NaCl
secretbox containing the full set of values, references, descriptions,
creator metadata and creation times. Baxter syncs the encrypted file (mode
`0600`), renames it and syncs the directory. Removing the last secret removes
the file. Reads leave it unchanged. The last-use display covers the current
process. Authentication detects damage but cannot detect rollback to an older
valid file. Lock and shutdown clear the decrypted values and working key.

Baxter saves human-approved intents and manual grants in `approvals.v1` in the enrollment namespace directory. Each snapshot uses authenticated encryption with a key derived from the agent CA key, instance and namespace. Baxter binds the snapshot to the decrypted configuration. A change to that configuration between saving and starting, even a formatting change, discards the snapshot. After a reload, an intent approved under an earlier configuration stays limited to its original ceiling and requires fresh approval on restart.

Startup checks enrollment, certificate validity, policy, repository bindings on use, original deadlines and remaining redemption limits. Pending requests, automatic decisions, automatic grants and temporary provider credentials stay in memory. A human grant on a tokenized secret can return only if the secret exists. Revoke any approvals that should not survive a planned shutdown. Exclude the snapshot from backups and never restore an old copy, which could restore revoked approvals.
