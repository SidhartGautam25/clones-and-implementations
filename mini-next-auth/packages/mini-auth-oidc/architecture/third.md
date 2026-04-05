# third

## Main workflow inside `mini-auth-oidc`

The package usually works like this:

1. app config registers an OIDC/Keycloak provider
2. `mini-auth` asks the provider for an authorization URL
3. the browser is sent to the issuer
4. after callback, the provider exchanges the code for tokens
5. the provider validates tokens
6. the provider fetches userinfo
7. the provider maps that external identity into a `User`

## Important internal functions

Inside [`src/providers.ts`](../src/providers.ts), the important roles are:

- discovery reading
- endpoint resolution
- token endpoint auth-method selection
- token response normalization
- userinfo request handling
- optional revocation and introspection wiring

## Why Keycloak support lives here

`KeycloakProvider(...)` is just a specialized OIDC provider factory.

Why:

- Keycloak is still an OIDC provider
- most of the heavy lifting is generic OIDC logic
- only some behavior/config defaults are Keycloak-shaped

That is why this package exports both:

- `OIDCProvider`
- `KeycloakProvider`

Next chapter: [fourth](./fourth.md)

