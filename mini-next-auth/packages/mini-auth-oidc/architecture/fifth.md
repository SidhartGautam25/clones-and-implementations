# fifth

## OIDC client flow diagram

This diagram shows what `mini-auth-oidc` is doing between the app auth layer and the issuer.

```text
apps/web
    |
    | provider config in lib/auth.ts
    v
mini-auth
    |
    | signIn("keycloak")
    v
mini-auth-oidc provider instance
    |
    | 1. discover issuer metadata
    |    - authorization endpoint
    |    - token endpoint
    |    - userinfo endpoint
    |    - jwks_uri
    |    - revocation/introspection/logout endpoints
    |
    | 2. create authorization URL
    |    - client_id
    |    - redirect_uri
    |    - scope
    |    - state
    |    - nonce
    |    - code_challenge
    |
    v
Issuer / mini-keycloak
    |
    | 3. user authenticates there
    | 4. issuer redirects back with code
    v
mini-auth callback handling
    |
    | 5. mini-auth-oidc exchanges code for tokens
    |    POST token endpoint
    |
    | 6. validate ID token
    |    - issuer
    |    - audience
    |    - expiry
    |    - nonce
    |    - signature via JWKS
    |
    | 7. fetch userinfo
    |
    | 8. map profile -> mini-auth User
    v
mini-auth
    |
    | 9. create local session + linked account
    v
apps/web
```

## What this diagram is trying to show

`mini-auth-oidc` is the protocol specialist.

It is the layer that knows:

- how to speak to an issuer
- how to interpret discovery
- how to exchange codes
- how to validate tokens
- how to normalize issuer identity for `mini-auth`

## Why this is important

Without this layer, `mini-auth` would need to understand too much OIDC detail directly.

This package keeps the protocol complexity contained.

