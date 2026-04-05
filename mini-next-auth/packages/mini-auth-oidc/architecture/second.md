# second

## Source layout

Files:

- [`src/index.ts`](../src/index.ts)
- [`src/providers.ts`](../src/providers.ts)
- [`src/id-token.ts`](../src/id-token.ts)

## `src/index.ts`

This is the package entrypoint.

It exports:

- `OIDCProvider`
- `KeycloakProvider`
- `validateIdToken`

## `src/providers.ts`

This is the main file of the package.

It handles:

- provider config
- issuer discovery
- endpoint resolution
- token request building
- token/userinfo/introspection/revocation behavior
- Keycloak-specific wrapper behavior

This is where protocol-aware provider instances are built.

## `src/id-token.ts`

This file validates ID tokens.

It handles:

- JWT decoding
- issuer check
- audience check
- nonce check
- expiry check
- JWKS fetch
- RS256 signature verification

Why this matters:

- ID tokens cannot just be trusted because they arrived
- the client side must validate them before turning them into app auth state

Next chapter: [third](./third.md)

