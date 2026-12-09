# Identity provider requirements

The gateway uses an OpenID Connect provider only to sign people into the owner UI.
It is not tied to one provider. It does not weaken a check because a provider lacks a feature: if a required feature is missing, the gateway refuses to start or refuses the login.

An approval is an allowed, logged-in person pressing Approve; the gateway holds grants itself.

## Required

| Feature | Standard | Why | Checked |
|---|---|---|---|
| Discovery document | OIDC Discovery 1.0 | endpoints and signing keys come from the provider, not from code | at startup and every login |
| Authorization code flow with PKCE `S256` | RFC 6749, RFC 7636 | no implicit flow; a stolen code is useless without the verifier | at startup and every login: `code_challenge_methods_supported` must list `S256` |
| Signed ID tokens with an asymmetric algorithm (`RS256`, `ES256`, `ES384`, or `EdDSA`), keys from `jwks_uri` | OIDC Core | the gateway verifies every ID token itself | every login; `none` and HMAC algorithms are refused |
| `nonce`, `iss`, `aud`, `exp`, `iat` in the ID token | OIDC Core | binds the token to this login and this gateway | every login |
| A stable, non-reassignable subject (`sub`) or configured unique username claim | OIDC Core | approver lists identify users | configuration |

## Optional

| Feature | Needed for | If missing |
|---|---|---|
| A groups claim (name configurable via `idp.groups_claim`) | approvers given as groups | name approvers by user instead |

## Not used

Pushed authorization requests (PAR), token introspection, refresh tokens at the provider, custom API permissions, device authorization, dynamic client registration, client ID metadata documents, token exchange, and any provider-specific API.

## Known providers

Checked against vendor documentation and, where the docs are silent, vendor source (December 2026).

| | Pocket ID | Keycloak 26.8 | Okta (Identity Engine) | Google |
|---|---|---|---|---|
| Works | yes | yes | yes, on the free org authorization server | yes (no groups claim) |
| Groups claim | `groups` scope | Group Membership mapper (claim name configurable) | ID-token groups claim (filter or expression) | none (Workspace groups are not in the ID token) |
