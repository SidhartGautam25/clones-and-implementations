# twelfth

## Glossary

This chapter is a quick vocabulary reference for the rest of the architecture docs.

## issuer

The system that authenticates the user and issues tokens.

In this repo:

- `mini-keycloak`

In a real setup:

- Keycloak
- Auth0
- Okta
- another OIDC provider

Why it matters:

- the issuer is the external authority that says who the user is

## relying party

The application that relies on the issuer’s identity proof.

In this repo:

- `apps/web`

Why it matters:

- the relying party is the app the user actually wants to use
- it does not issue identity tokens itself
- it consumes identity and creates app auth state

## ID token

A token mainly meant to describe the authenticated user and the authentication event.

It commonly contains claims such as:

- `sub`
- `iss`
- `aud`
- `exp`
- `nonce`

Why it matters:

- it tells the client application who the user is
- it must be validated, not blindly trusted

In this repo:

- `mini-keycloak` issues it
- `mini-auth-oidc` validates it

## access token

A token used to access protected resources, such as a userinfo endpoint or an API.

Why it matters:

- it represents access granted to the client
- it is usually shorter-lived than a refresh token

In this repo:

- `mini-keycloak` issues it
- `mini-auth-oidc` uses it for userinfo and related provider operations

## refresh token

A token that can be exchanged for new access tokens without making the user log in again.

Why it matters:

- it supports longer-lived sessions
- it reduces the need to send the user through login again and again

In this repo:

- `mini-keycloak` issues and rotates it
- `mini-auth` may use it through provider refresh logic

## state

A value created before the authorization redirect and checked again on callback.

Why it matters:

- it protects the redirect flow from mixups and CSRF-like issues
- it helps ensure the callback belongs to the request that started the flow

In this repo:

- generated on the client/auth side
- validated on callback

## nonce

A value created before authentication and later matched against the ID token.

Why it matters:

- it ties the ID token back to the original auth request
- it helps prevent replay/mixup issues around ID tokens

In this repo:

- included in the auth request
- enforced by issuer policy when configured
- validated by `mini-auth-oidc`

## PKCE

Short for Proof Key for Code Exchange.

It adds:

- `code_verifier`
- `code_challenge`

to the authorization code flow.

Why it matters:

- it protects the authorization code flow, especially for public clients
- it makes stolen authorization codes much less useful

In this repo:

- the client side generates and sends PKCE values
- the issuer validates them

## session strategy

The way the app keeps local session state.

Common strategies in this repo:

- JWT session
- database session

Why it matters:

- it changes how local session state is stored and refreshed
- it affects whether session lookup is cookie-only or adapter-backed

In this repo:

- configured in `mini-auth`

## adapter

A persistence layer contract used by the auth framework.

Why it matters:

- it lets the auth system store users, sessions, and linked accounts outside pure memory
- it separates auth logic from storage implementation

In this repo:

- `mini-auth` defines the adapter contract
- file and memory adapters implement it

## client

The application registered with the issuer.

Examples of client properties:

- `clientId`
- `clientSecret`
- redirect URIs
- logout redirect URIs
- PKCE/nonce policy

Why it matters:

- the issuer needs to know which application is asking for authentication
- policy can be enforced per client

In this repo:

- clients are defined in `realm.json` and issuer state

## realm

A logical space inside the issuer that groups users, clients, and policies.

Why it matters:

- realms separate identity domains and configuration
- a provider can expose different realms with different users and rules

In this repo:

- `demo` is the main example realm

## discovery

The process of reading issuer metadata from the standard OIDC discovery document.

Why it matters:

- the client can learn endpoints and supported capabilities dynamically
- it reduces hardcoded endpoint assumptions

In this repo:

- `mini-auth-oidc` uses discovery
- `mini-keycloak` exposes discovery metadata

## introspection

A server-to-server endpoint that tells whether a token is active and what it represents.

Why it matters:

- the client can ask the issuer whether a token is still valid
- it is useful when local state and external token state may drift

In this repo:

- `mini-keycloak` exposes introspection
- `mini-auth-oidc` and `mini-auth` can use it for external token checks

## revocation

An endpoint or action that invalidates an issued token.

Why it matters:

- signout and admin actions often need more than just deleting a local cookie
- upstream tokens may need to be invalidated too

In this repo:

- `mini-keycloak` exposes revocation
- `mini-auth` can call it through provider behavior

## local application session

The session the app itself uses after external login is complete.

Why it matters:

- this is what `auth()` and `useSession()` read
- it is the main auth contract the app uses during normal page rendering

In this repo:

- created by `mini-auth`
- consumed by `apps/web`

## Why this glossary matters

Auth systems are hard mostly because they reuse many similar-sounding terms.

This glossary exists so the rest of the docs can stay clearer and faster to read.

