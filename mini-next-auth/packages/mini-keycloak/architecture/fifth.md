# fifth

## How `mini-keycloak` interacts with external pieces

## Interaction with `apps/web`

`apps/web` does not directly read issuer internals.

It talks to `mini-keycloak` over HTTP through OIDC endpoints.

That interaction is important because it mirrors the real-world boundary between:

- application
- external identity provider

## Interaction with `mini-auth-oidc`

This is the most direct relationship.

`mini-auth-oidc` consumes what `mini-keycloak` exposes:

- discovery
- authorization endpoint
- token endpoint
- userinfo
- JWKS
- revocation
- introspection
- logout endpoint

Why this is important:

- the client package and the issuer package can evolve as separate systems
- their contract is the HTTP/OIDC boundary

## Interaction with `realm.json`

Issuer-side config file:

- [`config/mini-keycloak/realm.json`](../../../config/mini-keycloak/realm.json)

This config is used to bootstrap/import issuer state.

It is not a frontend config file.

It is not consumed directly by `apps/web`.

Next chapter: [sixth](./sixth.md)

