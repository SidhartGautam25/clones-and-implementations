# sixth

## How to study `mini-auth`

Best reading order:

1. [`src/index.ts`](../src/index.ts)
2. [`src/server/core.ts`](../src/server/core.ts)
3. [`src/server/handlers.ts`](../src/server/handlers.ts)
4. [`src/server/session-store.ts`](../src/server/session-store.ts)
5. [`src/providers/oauth.ts`](../src/providers/oauth.ts)
6. [`src/client/use-session.ts`](../src/client/use-session.ts)
7. [`src/adapters/file.ts`](../src/adapters/file.ts)

## The most important architectural idea

`mini-auth` is trying to turn many possible auth sources into one stable app-level contract.

That contract is:

- local application session
- predictable route behavior
- predictable client behavior
- predictable callback and adapter behavior

That is why the package exists.

## If you only remember one sentence

`mini-auth` is the layer that converts provider identity into application auth.

