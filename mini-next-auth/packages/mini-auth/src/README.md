# mini-auth source map

- `index.ts`
  Public package entrypoint.

- `shared/`
  Shared primitives used across the package.
  Types, cookies, and JWT helpers live here.

- `server/`
  Server-side auth flow.
  Start here if you want to understand `MiniAuth()`, handlers, middleware, and session resolution.

- `providers/`
  Provider-specific building blocks.
  Credentials provider and OAuth/OIDC flow helpers live here.

- `client/`
  Browser-facing APIs such as `signIn`, `signOut`, `useSession`, and `SessionProvider`.

- `adapters/`
  Persistence adapters for sessions, users, and linked accounts.

- `next-server-stub.d.ts`
  Local Next typing stub so the standalone package can compile cleanly.
