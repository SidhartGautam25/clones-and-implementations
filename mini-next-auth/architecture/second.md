# second

## Package roles

This repo has three core packages, and each one has a different job.

## `packages/mini-auth`

This is the app-side auth framework.

Its job is close to NextAuth/Auth.js:

- expose `MiniAuth(...)`
- expose `auth`, `handlers`, `signIn`, `signOut`
- manage app sessions
- run callbacks
- talk to adapters
- protect routes with middleware
- expose client helpers like `useSession`

It does not authenticate users by itself when using external providers.
Instead, it delegates external identity work to providers.

## `packages/mini-auth-oidc`

This is the OIDC client / protocol layer.

Its job is:

- build authorization URLs
- exchange authorization codes for tokens
- validate OIDC tokens
- fetch userinfo
- support revocation, introspection, refresh, logout URL generation
- translate issuer behavior into something `mini-auth` can consume

This is not the application session framework and not the identity provider.
It is the protocol glue between them.

## `packages/mini-keycloak`

This is the identity provider / authorization server.

Its job is close to Keycloak at a smaller scale:

- expose issuer endpoints
- authenticate users
- issue authorization codes
- issue access tokens, refresh tokens, and ID tokens
- publish discovery metadata
- publish JWKS
- enforce client policies like PKCE and nonce
- support revocation, introspection, logout
- provide admin pages and realm import/export

## `apps/web`

This is the relying-party application.

Its job is:

- configure `mini-auth`
- register providers
- render login/dashboard pages
- consume the local app session
- redirect the user into the external issuer flow when needed

## Why this split is useful

Once you understand this split, most of the repo becomes easier:

- `apps/web` is the consumer
- `mini-auth` is the app auth framework
- `mini-auth-oidc` is the protocol adapter
- `mini-keycloak` is the issuer

Next chapter: [third](./third.md)
