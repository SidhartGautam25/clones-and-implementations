# third

## The most important functions and flows

## `createMiniKeycloak(config)`

File:

- [`src/server.ts`](../src/server.ts)

This builds the issuer behavior itself.

It returns methods such as:

- `authorize`
- `token`
- `userInfo`
- `discovery`
- `logout`
- `revoke`
- `introspect`
- admin handlers

This is the core of the package.

## `createMiniKeycloakService(...)`

File:

- [`src/http.ts`](../src/http.ts)

This wraps issuer behavior in an actual HTTP service.

Why it matters:

- it makes the issuer run as a separate process
- it makes `apps/web` talk to it over HTTP like a real external IdP

## `createMiniKeycloakStore(...)`

File:

- [`src/store.ts`](../src/store.ts)

This owns persisted issuer runtime state such as:

- realms
- users
- clients
- authorization codes
- access tokens
- refresh tokens
- audit events

## `loadRealmConfigFromFile(...)`

File:

- [`src/realm-file.ts`](../src/realm-file.ts)

This imports `realm.json`-style configuration into issuer runtime structures.

Next chapter: [fourth](./fourth.md)

