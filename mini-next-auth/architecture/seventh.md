# seventh

## What `mini-keycloak` is doing

This package is the issuer side.

Files:

- [`packages/mini-keycloak/src/cli.ts`](../packages/mini-keycloak/src/cli.ts)
- [`packages/mini-keycloak/src/http.ts`](../packages/mini-keycloak/src/http.ts)
- [`packages/mini-keycloak/src/server.ts`](../packages/mini-keycloak/src/server.ts)
- [`packages/mini-keycloak/src/store.ts`](../packages/mini-keycloak/src/store.ts)
- [`packages/mini-keycloak/src/realm-file.ts`](../packages/mini-keycloak/src/realm-file.ts)
- [`packages/mini-keycloak/src/types.ts`](../packages/mini-keycloak/src/types.ts)

## File roles

### `cli.ts`

Starts the standalone issuer service.

### `http.ts`

Bridges Node HTTP requests into the issuer logic and exposes routes such as:

- `/admin`
- `/realms/:realm/login`
- `/realms/:realm/.well-known/openid-configuration`
- `/realms/:realm/protocol/openid-connect/auth`
- `/realms/:realm/protocol/openid-connect/token`

### `server.ts`

This is the real heart of the issuer.

It contains:

- login logic
- authorization logic
- token issuance
- logout
- revocation
- introspection
- admin CRUD
- event logging

### `store.ts`

Persistent issuer runtime state.

This holds:

- realms
- clients
- users
- authorization codes
- access tokens
- refresh tokens
- audit events

### `realm-file.ts`

Reads and writes `realm.json`-style config.

## Why this package is separate

Because a real identity provider is not the same thing as your app.

In a real deployment:

- your app runs separately
- Keycloak runs separately
- your app talks to Keycloak over HTTP

That is now how this repo works too.

`apps/web` talks to the `mini-keycloak` service over HTTP instead of embedding issuer routes inside the app.

Next chapter: [eighth](./eighth.md)
