# first

## What this repo is trying to teach

This repo is not only a Next app.

It is a small auth ecosystem with four parts:

- `apps/web`
- `packages/mini-auth`
- `packages/mini-auth-oidc`
- `packages/mini-keycloak`

The goal is to understand the full picture behind a real setup such as:

- Next.js app
- NextAuth/Auth.js on the app side
- Keycloak on the identity provider side

## Why there are multiple packages

In real systems, different responsibilities belong to different layers.

If everything lives in one place, it becomes hard to understand:

- what the app is responsible for
- what the auth library is responsible for
- what the identity provider is responsible for
- what the OIDC protocol layer is responsible for

So this repo separates those concerns on purpose.

## The top-level mental model

Think of the flow like this:

1. The user opens `apps/web`.
2. `mini-auth` decides whether the user already has an application session.
3. If not, the app can start an external login with a provider such as Keycloak.
4. `mini-auth-oidc` helps build the OIDC/OAuth protocol requests.
5. `mini-keycloak` authenticates the user and issues tokens.
6. `mini-auth` consumes that external identity and creates a local app session.
7. The app uses that local session to protect pages such as `/dashboard`.

## Why this matters

This split is the key to understanding the real world.

- Your app is not an identity provider.
- Your app auth library is not Keycloak.
- Your provider integration layer is not the same thing as app session management.

Those distinctions are exactly what this repo is trying to make visible.

## What to read next

Next chapter: [second](./second.md)

That chapter explains what each package does at a job level.
