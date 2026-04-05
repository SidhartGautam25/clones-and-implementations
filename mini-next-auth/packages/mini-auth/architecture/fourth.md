# fourth

## How the internal pieces work together

The normal server-side flow looks like this:

1. `apps/web` calls `MiniAuth(config)`
2. `mini-auth` builds handlers, middleware, and helpers
3. the app calls `auth()` or hits an auth route
4. `resolveSessionState()` in `session-store.ts` evaluates the current auth state
5. handlers and middleware use that result to decide what to do next

## Example: server-side page render

When a server component calls `auth()`:

- `auth()` gathers cookie/origin context
- `resolveSession()` calls `resolveSessionState()`
- `resolveSessionState()` reads the cookie
- it resolves JWT or database session strategy
- it may refresh tokens or rotate session state
- it returns a normalized session for the app

## Example: credentials sign-in

When a browser posts credentials:

- `handlers.ts` finds the credentials provider
- the provider returns a user or `null`
- callbacks like `signIn` may run
- `createSessionForUser()` creates the local session
- a session cookie is set

## Example: OIDC sign-in

When a browser starts OIDC sign-in:

- `handlers.ts` delegates to provider-aware logic
- `providers/oauth.ts` helps create the authorization request
- after callback, `providers/oauth.ts` finishes the callback
- `session-store.ts` creates the local session and links accounts

This separation matters a lot:

- route handling stays in `handlers.ts`
- session logic stays in `session-store.ts`
- provider mechanics stay in `providers/`

Next chapter: [fifth](./fifth.md)

