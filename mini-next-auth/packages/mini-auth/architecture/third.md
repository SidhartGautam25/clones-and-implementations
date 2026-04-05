# third

## The most important functions

## `MiniAuth(config)`

File:

- [`src/server/core.ts`](../src/server/core.ts)

This is the top-level constructor.

It wires together:

- `createHandlers`
- `createMiddleware`
- `createClientHelpers`
- `resolveSession`

It returns the main public surface:

- `auth`
- `handlers`
- `middleware`
- `signIn`
- `signOut`

This is the main composition point of the package.

## `resolveSession(...)`

File:

- [`src/server/session-store.ts`](../src/server/session-store.ts)

This is the package’s core decision engine.

It answers:

- is there a session cookie?
- is it a JWT session or a database session?
- is the token valid?
- should it be rotated?
- should it be refreshed?
- is it invalidated?
- what final session object should the app get?

If you want the deepest understanding of `mini-auth`, this is the file to study closely.

## `createHandlers(...)`

File:

- [`src/server/handlers.ts`](../src/server/handlers.ts)

This builds the `/api/auth/...` behavior.

It handles:

- sign-in
- sign-out
- session
- callback

This file is where auth route behavior becomes concrete HTTP behavior.

## `createMiddleware(...)`

File:

- [`src/server/middleware.ts`](../src/server/middleware.ts)

This enforces route protection before the page renders.

It matters because:

- some authorization decisions belong at the edge/request layer
- protected pages should not need to repeat basic auth checks

Next chapter: [fourth](./fourth.md)

