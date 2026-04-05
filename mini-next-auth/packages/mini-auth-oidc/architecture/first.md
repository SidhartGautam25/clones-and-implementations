# first

## What `mini-auth-oidc` is

`mini-auth-oidc` is the OIDC client / protocol integration layer.

It is not:

- the application auth framework
- the identity provider

It sits between them.

Its job is to make external OIDC providers usable from `mini-auth`.

## Why this package exists

OIDC protocol work is different from application session work.

Examples:

- discovery
- token exchange
- ID token validation
- userinfo
- revocation
- introspection
- logout URL generation

If all of that lived inside `mini-auth`, the package would mix app auth concerns with protocol concerns.

This package keeps that boundary explicit.

Next chapter: [second](./second.md)

