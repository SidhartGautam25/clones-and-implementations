# tenth

## How to read this codebase well

If you read it in the wrong order, it feels much more confusing than it really is.

## Best reading order

### 1. App entry

Start here:

- [`apps/web/lib/auth.ts`](../apps/web/lib/auth.ts)

Why:

- this shows how the app consumes the whole system
- it reveals providers, callbacks, pages, adapter, and session strategy

### 2. `mini-auth` public and server core

Read:

- [`packages/mini-auth/src/index.ts`](../packages/mini-auth/src/index.ts)
- [`packages/mini-auth/src/server/core.ts`](../packages/mini-auth/src/server/core.ts)
- [`packages/mini-auth/src/server/handlers.ts`](../packages/mini-auth/src/server/handlers.ts)
- [`packages/mini-auth/src/server/session-store.ts`](../packages/mini-auth/src/server/session-store.ts)

Why:

- this teaches the local app auth workflow

### 3. `mini-auth-oidc`

Read:

- [`packages/mini-auth-oidc/src/providers.ts`](../packages/mini-auth-oidc/src/providers.ts)
- [`packages/mini-auth-oidc/src/id-token.ts`](../packages/mini-auth-oidc/src/id-token.ts)

Why:

- this teaches the protocol layer

### 4. `mini-keycloak`

Read:

- [`packages/mini-keycloak/src/http.ts`](../packages/mini-keycloak/src/http.ts)
- [`packages/mini-keycloak/src/server.ts`](../packages/mini-keycloak/src/server.ts)
- [`packages/mini-keycloak/src/store.ts`](../packages/mini-keycloak/src/store.ts)
- [`packages/mini-keycloak/src/realm-file.ts`](../packages/mini-keycloak/src/realm-file.ts)

Why:

- this teaches the issuer side

## What you should understand after these chapters

If you go through this folder in order, you should come away understanding:

- why the repo has multiple packages
- what each package is responsible for
- why local app sessions still exist even with external login
- how OIDC/OAuth fits between the app and the issuer
- why Keycloak-like concerns belong on the issuer side
- how state, PKCE, nonce, logout, revocation, introspection, and refresh fit together
- how config and persistence support the workflow

## Final mental model

The cleanest summary of the whole codebase is this:

- `apps/web` is the application
- `mini-auth` is the application auth framework
- `mini-auth-oidc` is the provider protocol client layer
- `mini-keycloak` is the identity provider

And the main workflow is:

1. app asks for auth
2. auth framework starts provider flow
3. protocol layer talks OIDC
4. issuer authenticates and issues tokens
5. auth framework turns that into a local app session
6. app uses that local session to authorize access

That is the complete picture this repo is trying to teach.
