# first

## What `mini-keycloak` is

`mini-keycloak` is the identity provider / authorization server in this repo.

Its job is similar to Keycloak at a smaller scale.

It is responsible for:

- authenticating issuer users
- issuing authorization codes
- issuing access tokens, refresh tokens, and ID tokens
- exposing discovery metadata
- exposing JWKS
- exposing revocation and introspection endpoints
- enforcing issuer-side client policies
- giving admin/import/export controls

It is not the app auth framework.

It is not the app session manager.

It is the external system the app authenticates against.

Next chapter: [second](./second.md)

