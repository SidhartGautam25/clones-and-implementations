# second

## Source layout

The important source lives in:

- [`src/index.ts`](../src/index.ts)
- [`src/shared`](../src/shared)
- [`src/server`](../src/server)
- [`src/providers`](../src/providers)
- [`src/client`](../src/client)
- [`src/adapters`](../src/adapters)

## `src/index.ts`

This is the package entrypoint.

It re-exports the public API.

Why it matters:

- this is the package contract
- if you want to know what the outside world sees, start here

## `src/shared/`

Files:

- [`types.ts`](../src/shared/types.ts)
- [`cookie.ts`](../src/shared/cookie.ts)
- [`jwt.ts`](../src/shared/jwt.ts)

These are package-wide building blocks.

They exist because:

- types are referenced almost everywhere
- cookie helpers are shared across flows
- JWT helpers are shared across auth/session logic

## `src/server/`

Files:

- [`core.ts`](../src/server/core.ts)
- [`handlers.ts`](../src/server/handlers.ts)
- [`middleware.ts`](../src/server/middleware.ts)
- [`session-store.ts`](../src/server/session-store.ts)

This is the real engine of `mini-auth`.

## `src/providers/`

Files:

- [`credentials.ts`](../src/providers/credentials.ts)
- [`oauth.ts`](../src/providers/oauth.ts)

This is where provider-facing behavior lives.

## `src/client/`

Files:

- [`client-helpers.ts`](../src/client/client-helpers.ts)
- [`use-session.ts`](../src/client/use-session.ts)

This is the browser/React surface.

## `src/adapters/`

Files:

- [`memory.ts`](../src/adapters/memory.ts)
- [`file.ts`](../src/adapters/file.ts)

This is how users, sessions, and linked accounts can be persisted.

Next chapter: [third](./third.md)

