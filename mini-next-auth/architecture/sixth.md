# sixth

## What `mini-auth-oidc` represents

This package is easy to misunderstand.

It is not:

- the app auth framework
- the issuer
- the login UI

It is the protocol layer.

Files:

- [`packages/mini-auth-oidc/src/providers.ts`](../packages/mini-auth-oidc/src/providers.ts)
- [`packages/mini-auth-oidc/src/id-token.ts`](../packages/mini-auth-oidc/src/id-token.ts)
- [`packages/mini-auth-oidc/src/index.ts`](../packages/mini-auth-oidc/src/index.ts)

## Its job

It knows how to talk to OIDC providers.

That includes:

- discovery
- building authorization URLs
- token exchange
- userinfo
- ID token validation
- JWKS usage
- introspection
- revocation
- refresh behavior
- logout URL creation

## Why this deserves its own package

Because OIDC concerns are different from app session concerns.

Examples:

- `mini-auth` cares about local user/session state
- `mini-auth-oidc` cares about OIDC protocol rules
- `mini-keycloak` cares about issuing tokens and authenticating users

Keeping those roles separate makes the architecture much more realistic.

## Where it is used

It is used through provider registration in:

- [`apps/web/lib/auth.ts`](../apps/web/lib/auth.ts)

And it plugs into `mini-auth` via:

- [`packages/mini-auth/src/providers/oauth.ts`](../packages/mini-auth/src/providers/oauth.ts)

## Why this matters in the real world

In real Auth.js, a provider integration layer exists between:

- the app auth framework
- the external provider

This package is the repo’s explicit version of that idea.

Next chapter: [seventh](./seventh.md)
