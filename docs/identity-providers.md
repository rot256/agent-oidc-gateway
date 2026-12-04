# Identity provider requirements

The gateway uses an OpenID Connect provider for two things: logging people into the owner UI, and confirming each approval with a fresh sign-in.
It is not tied to one provider. It does not weaken a check because a provider lacks a feature: if a required feature is missing, the gateway refuses to start, or refuses the approval.

There are two modes, set by `idp.mode`.

- `login`: the provider only proves who is approving and that they just signed in. The gateway holds the grant: its lifetime, refresh window, renewal and revocation.
- `authorization-server`: in addition, the provider issues the grant itself, as an access token carrying the approved permissions for the gateway's API. The gateway checks that token on every call. Revoking the client at the provider then ends the grant too.

## Required in both modes

| Feature | Standard | Why | Checked |
|---|---|---|---|
| Discovery document | OIDC Discovery 1.0 | endpoints and signing keys come from the provider, not from code | at startup |
| Authorization code flow with PKCE `S256` | RFC 6749, RFC 7636 | no implicit flow; a stolen code is useless without the verifier | at startup: `code_challenge_methods_supported` must list `S256` |
| Signed ID tokens with an asymmetric algorithm (RS256, ES256, ES384 or EdDSA), keys from `jwks_uri` | OIDC Core | the gateway verifies every ID token itself | every login; `none` and HMAC algorithms are refused |
| `nonce`, `iss`, `aud`, `exp`, `iat` in the ID token | OIDC Core | binds the token to this login and this gateway | every login |
| `max_age=0` honoured, and `auth_time` in the ID token | OIDC Core §3.1.2.1 | every approval needs a fresh sign-in, not an existing browser session | every approval: `auth_time` must be present, within the configured `idp.max_auth_age` window (default 60 s), and no earlier than the moment the gateway sent this request (allowing a few seconds of clock skew); anything else is refused. Also send `prompt=login` when supported: some providers compare `max_age` at one-second granularity, so a request in the same second as the last sign-in would not force a new one. |
| A stable, non-reassignable `sub` | OIDC Core | approver lists name subjects | configuration |

## Optional in both modes

| Feature | Needed for | If missing |
|---|---|---|
| A groups claim (`idp.groups_claim`, default `groups`, and optional `idp.groups_scope`) | approvers given as groups | name approvers by `sub` instead |
| `amr` or `acr` claims | requiring a phishing-resistant method, such as a passkey, through `idp.require_amr` (all listed methods must appear in `amr`) or `idp.require_acr` (sent as `acr_values`; token's `acr` must match one) | the method of sign-in rests on the provider's own policy; configure it to allow passkeys only |
| `prompt=login` | a re-authentication hint on top of `max_age=0` | `max_age=0` and the `auth_time` check still apply |

## Additionally required in `authorization-server` mode

| Feature | Standard | Why | Checked |
|---|---|---|---|
| A confidential client (`client_secret`) | RFC 6749 | only the gateway can redeem codes and introspect | configuration |
| Admin-defined scopes for the gateway API, listed on the consent screen | provider configuration | the permissions you approve are the provider's own record | every approval and introspection: the token's `scope` must equal what was requested |
| `prompt=consent` honoured on every request | OIDC Core | the consent screen appears every time, with no remembered consent | provider configuration |
| Access tokens whose audience is the gateway API only | RFC 8707, or a fixed audience configured at the provider | a token for another API is useless here, and the reverse | every introspection: `aud` must equal the configured API |
| Token introspection with client authentication, reporting `active`, `scope`, `aud`, `sub`, `client_id`, `exp`, and reflecting revocation | RFC 7662 | every call is checked against the provider | at startup: `introspection_endpoint`; on every call |
| Refresh tokens with rotation and a configurable lifetime | RFC 6749, OAuth 2.0 Security BCP | the 12-hour step and the refresh window | on refresh |
| A way to revoke a person's grants for the client | provider feature | the provider-side kill switch | operational |

## Recommended in `authorization-server` mode

| Feature | Standard | Why |
|---|---|---|
| Pushed authorization requests, required for the client | RFC 9126 | nobody can build an authorize URL for this client without `prompt=consent`. The gateway's own flow is already protected by `state`, PKCE and the approve page, so this is defence in depth. The gateway uses PAR whenever the discovery document advertises `pushed_authorization_request_endpoint`. |

## Not used

Device authorization, dynamic client registration, client ID metadata documents, token exchange, and any provider-specific API.

## Known providers

Checked against vendor documentation and, where the docs are silent, vendor source (December 2026).

| | Pocket ID | Keycloak 26.8 | Okta (Identity Engine) | Google |
|---|---|---|---|---|
| `login` mode | yes | yes | yes, on the free org authorization server | **no**: it cannot force a fresh sign-in (below) |
| `authorization-server` mode | yes | yes. A fixed audience comes from an Audience mapper; RFC 8707 resource indicators are experimental. Consent is all-or-nothing, so narrowing means decline and ask again. | yes, with a custom authorization server, which needs the paid API Access Management add-on. A per-client "require PAR" setting is not documented. | no: no custom APIs, introspection or PAR |
| Groups claim | `groups` scope | Group Membership mapper (claim name configurable) | ID-token groups claim (filter or expression) | none (Workspace groups are not in the ID token) |
| Fresh sign-in | `max_age=0`, `auth_time`; set `RequiresReauthentication` on the client for a passkey each time | `max_age=0` plus `prompt=login`, `auth_time` from the `basic` scope | `max_age=0`, `prompt=login`, `auth_time` always present | not possible: `max_age` and `prompt=login` are not supported, and Google documents that it does not support reauthentication requests. `auth_time` is opt-in, for verified apps only, and reflects the last Google sign-in on the device. |
