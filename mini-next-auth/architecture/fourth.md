# fourth

## How `mini-auth` works in the app

The app config lives in:

- [`apps/web/lib/auth.ts`](../apps/web/lib/auth.ts)

This file is the app-facing auth setup.

## What happens in `apps/web/lib/auth.ts`

At a high level it does three things:

1. creates the auth system with `MiniAuth(...)`
2. registers providers
3. configures callbacks/pages/session behavior

This mirrors real Auth.js usage:

- the app owns config
- the library owns the behavior

## What `MiniAuth(...)` returns

`MiniAuth(...)` returns the things the app needs:

- `auth`
- `handlers`
- `signIn`
- `signOut`
- `middleware`

Why this matters:

- `auth()` is used by server-side app code
- `handlers` power `/api/auth/...`
- `signIn` and `signOut` are browser-facing helpers
- `middleware` protects app routes

## Where those pieces are used

### Server-side session access

Examples:

- [`apps/web/app/layout.tsx`](../apps/web/app/layout.tsx)
- [`apps/web/app/dashboard/page.tsx`](../apps/web/app/dashboard/page.tsx)
- [`apps/web/app/test-session/page.tsx`](../apps/web/app/test-session/page.tsx)

These use `auth()` to read the current app session.

### Client-side login/logout

Example:

- [`apps/web/app/login/login-form.tsx`](../apps/web/app/login/login-form.tsx)

This is where browser-side sign-in starts.

### Route protection

Example:

- [`apps/web/middleware.ts`](../apps/web/middleware.ts)

This hooks the app into `mini-auth` middleware.

## Why local app sessions exist at all

Even if the user logs in through Keycloak, the app still wants its own local session.

Why:

- the app needs a consistent auth API
- the app may combine multiple providers later
- the app wants callbacks, adapters, and route authorization logic locally
- the app should not need to introspect an external provider token on every page render

So the external identity is turned into a local application session.

Next chapter: [fifth](./fifth.md)
