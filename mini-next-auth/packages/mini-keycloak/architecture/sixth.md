# sixth

## How to study `mini-keycloak`

Best reading order:

1. [`src/index.ts`](../src/index.ts)
2. [`src/http.ts`](../src/http.ts)
3. [`src/server.ts`](../src/server.ts)
4. [`src/store.ts`](../src/store.ts)
5. [`src/realm-file.ts`](../src/realm-file.ts)
6. [`src/cli.ts`](../src/cli.ts)

## The most important architectural idea

`mini-keycloak` is not just a protocol mock anymore.

It is trying to behave like a small standalone authorization server with:

- issuer endpoints
- runtime persistence
- realm config import/export
- admin operations
- audit visibility

## If you only remember one sentence

`mini-keycloak` is the external authority that proves user identity and issues tokens, while the app turns that identity into local application auth.

