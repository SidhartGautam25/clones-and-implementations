# fifth

## How `mini-auth` interacts with external packages

## Interaction with `apps/web`

The app consumes `mini-auth` through config.

Main file:

- [`apps/web/lib/auth.ts`](../../../apps/web/lib/auth.ts)

Why this interaction matters:

- the app owns business-level decisions
- the library owns reusable auth behavior

Examples of what the app provides:

- secret
- providers
- callbacks
- pages
- session strategy
- adapter

## Interaction with `mini-auth-oidc`

`mini-auth` does not implement full OIDC provider behavior by itself.

Instead:

- `mini-auth` defines the provider contract in [`src/shared/types.ts`](../src/shared/types.ts)
- `mini-auth-oidc` implements that contract
- `mini-auth` consumes the provider through [`src/providers/oauth.ts`](../src/providers/oauth.ts)

Why this interaction matters:

- it keeps app session logic separate from protocol logic
- it allows `mini-auth` to stay provider-agnostic

## Interaction with adapters

Files:

- [`src/adapters/file.ts`](../src/adapters/file.ts)
- [`src/adapters/memory.ts`](../src/adapters/memory.ts)

`mini-auth` uses adapters for:

- users
- linked accounts
- sessions

Why adapters matter:

- they allow the framework to support multiple persistence strategies
- they make JWT and database session strategies possible

Next chapter: [sixth](./sixth.md)

