# third

## `mini-auth` structure

The `mini-auth` source is now organized by purpose.

Read [`packages/mini-auth/src/README.md`](../packages/mini-auth/src/README.md) first if you want the shortest local guide.

## Folders

### `shared/`

Files:

- [`shared/types.ts`](../packages/mini-auth/src/shared/types.ts)
- [`shared/cookie.ts`](../packages/mini-auth/src/shared/cookie.ts)
- [`shared/jwt.ts`](../packages/mini-auth/src/shared/jwt.ts)

Why this folder exists:

- these are primitives used across the package
- they do not belong only to server, only to client, or only to providers

### `server/`

Files:

- [`server/core.ts`](../packages/mini-auth/src/server/core.ts)
- [`server/handlers.ts`](../packages/mini-auth/src/server/handlers.ts)
- [`server/middleware.ts`](../packages/mini-auth/src/server/middleware.ts)
- [`server/session-store.ts`](../packages/mini-auth/src/server/session-store.ts)

Why this folder exists:

- this is the core server-side auth flow
- this is where `MiniAuth(...)` becomes usable auth behavior

### `providers/`

Files:

- [`providers/credentials.ts`](../packages/mini-auth/src/providers/credentials.ts)
- [`providers/oauth.ts`](../packages/mini-auth/src/providers/oauth.ts)

Why this folder exists:

- providers are special integration boundaries
- credentials flow and OAuth/OIDC flow are not the same kind of code as session storage or client hooks

### `client/`

Files:

- [`client/client-helpers.ts`](../packages/mini-auth/src/client/client-helpers.ts)
- [`client/use-session.ts`](../packages/mini-auth/src/client/use-session.ts)

Why this folder exists:

- browser-facing APIs belong together
- this is the code a Next app or React component uses directly

### `adapters/`

Files:

- [`adapters/memory.ts`](../packages/mini-auth/src/adapters/memory.ts)
- [`adapters/file.ts`](../packages/mini-auth/src/adapters/file.ts)

Why this folder exists:

- persistence is a separate concern
- adapters are how auth state gets stored outside pure in-memory logic

## The most important file to start from

Start with [`server/core.ts`](../packages/mini-auth/src/server/core.ts).

That file shows the package’s public server-side shape:

- `auth`
- `handlers`
- `middleware`
- `signIn`
- `signOut`

That is the clearest single entry point into `mini-auth`.

Next chapter: [fourth](./fourth.md)
