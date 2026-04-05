# ninth

## Configuration and persistence

This repo has two kinds of state:

- configuration
- runtime persisted data

## `realm.json`

File:

- [`config/mini-keycloak/realm.json`](../config/mini-keycloak/realm.json)

This is issuer bootstrap/import-export config.

It defines things such as:

- realm name
- clients
- redirect URIs
- post-logout redirect URIs
- PKCE/nonce requirements
- allowed scopes
- demo users and passwords

## What `realm.json` is not

It is not directly read by the frontend app.

It is not directly read by `mini-auth`.

It is not directly read by `mini-auth-oidc`.

It is read by `mini-keycloak`.

So the flow is:

1. `mini-keycloak` imports `realm.json`
2. issuer state is built from it
3. the app later talks to the issuer over HTTP

## Runtime persistence

The repo also uses persistent data files during development.

Examples:

- app-side auth persistence for `mini-auth`
- issuer-side persistence for `mini-keycloak`

Why this exists:

- without persistence, every restart would lose users, sessions, token state, and admin changes
- persistence makes the system behave more like a real auth server and real auth framework

## Admin and import/export

`mini-keycloak` supports:

- importing from `realm.json`
- exporting current realm config
- saving current runtime state back into `realm.json`

That is intentionally similar to real Keycloak workflows.

## Why this separation matters

Real systems also separate:

- bootstrap/import config
- runtime state
- admin-driven changes

This repo mirrors that idea in a smaller form.

Next chapter: [tenth](./tenth.md)
