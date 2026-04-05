# fifth

## The internal workflow of `mini-auth`

The most important server files are:

- [`server/core.ts`](../packages/mini-auth/src/server/core.ts)
- [`server/handlers.ts`](../packages/mini-auth/src/server/handlers.ts)
- [`server/session-store.ts`](../packages/mini-auth/src/server/session-store.ts)
- [`server/middleware.ts`](../packages/mini-auth/src/server/middleware.ts)

## `server/core.ts`

This is the top-level constructor.

It wires together:

- handlers
- middleware
- client helpers
- session resolution

This file is mostly orchestration.

## `server/handlers.ts`

This is the auth route behavior.

It handles actions such as:

- `session`
- `signin`
- `signout`
- `callback`

Why this file exists:

- the app needs a consistent `/api/auth/...` server surface
- external login callback handling belongs here
- session cookie changes belong here

## `server/session-store.ts`

This file is the most important logic file in `mini-auth`.

It handles:

- building tokens
- building sessions
- adapter interaction
- account linking
- refresh handling
- database vs JWT session behavior
- session invalidation and rotation

Why this file exists:

- auth systems are really session systems
- the app needs one place where all the “what is the current auth state?” logic lives

## `server/middleware.ts`

This protects routes such as `/dashboard`.

Why it exists:

- route protection should happen before a protected page renders
- authorization decisions should be reusable

## Why these pieces are separate

If all of this lived in one file, it would be hard to understand what layer you are looking at.

Separation here gives a clean story:

- `core`: wiring
- `handlers`: route actions
- `session-store`: auth state engine
- `middleware`: route enforcement

Next chapter: [sixth](./sixth.md)
