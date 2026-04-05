# fourth

## How `mini-auth-oidc` interacts with the rest of the repo

## Interaction with `mini-auth`

`mini-auth-oidc` imports provider-related types from `mini-auth`.

That means:

- `mini-auth` defines the provider contract
- `mini-auth-oidc` fulfills that contract

This interaction is important because `mini-auth` stays generic while `mini-auth-oidc` handles protocol depth.

## Interaction with `mini-keycloak`

`mini-auth-oidc` talks to `mini-keycloak` over HTTP like a real OIDC client talks to a real issuer.

It uses issuer features such as:

- discovery
- authorization endpoint
- token endpoint
- userinfo endpoint
- JWKS
- revocation
- introspection
- end-session endpoint

This is the cleanest boundary in the whole repo:

- `mini-auth-oidc` is client-side protocol behavior
- `mini-keycloak` is server-side issuer behavior

## If you only remember one sentence

`mini-auth-oidc` is the layer that speaks OIDC so `mini-auth` does not have to.

