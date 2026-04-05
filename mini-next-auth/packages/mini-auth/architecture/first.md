# first

## What `mini-auth` is

`mini-auth` is the app-side auth framework in this repo.

Its job is very close to what Auth.js / NextAuth does on the relying-party side:

- expose a top-level auth factory
- manage application sessions
- expose auth route handlers
- expose server-side session access
- expose client-side auth helpers
- run auth callbacks
- talk to persistence adapters

It is not the identity provider.

It does not own the issuer login UI.

It does not issue OIDC tokens for other apps.

## What `mini-auth` wants to achieve

The package wants to give the application a clean auth surface:

- `MiniAuth(...)`
- `auth()`
- `handlers`
- `signIn()`
- `signOut()`
- middleware
- `useSession()`

That surface should work whether the underlying login source is:

- local credentials
- an OIDC provider like Keycloak

## Why this package exists separately

The app should configure auth, not implement it from scratch.

So `apps/web` owns:

- business-level auth config
- provider registration
- callbacks/pages/session choices

while `mini-auth` owns:

- the reusable auth mechanics

Next chapter: [second](./second.md)

