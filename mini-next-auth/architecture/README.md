# Architecture Guide

Read these chapters in order.

1. [first](./first.md)
2. [second](./second.md)
3. [third](./third.md)
4. [fourth](./fourth.md)
5. [fifth](./fifth.md)
6. [sixth](./sixth.md)
7. [seventh](./seventh.md)
8. [eighth](./eighth.md)
9. [ninth](./ninth.md)
10. [tenth](./tenth.md)
11. [eleventh](./eleventh.md)
12. [twelfth](./twelfth.md)

The goal of this folder is simple:

- explain what each package is
- explain why it exists
- explain how the full login flow moves through the system
- explain what is app-side, what is protocol-side, and what is issuer-side
- explain how config, persistence, and admin actions fit into the whole

This repo is easiest to understand if you keep three roles in your head:

- `mini-auth`: app auth framework, similar in job to NextAuth/Auth.js
- `mini-auth-oidc`: protocol bridge, similar to the OIDC/OAuth provider integration layer
- `mini-keycloak`: identity provider / authorization server, similar in job to Keycloak

Then there is one demo app:

- `apps/web`: the relying-party application that consumes `mini-auth`
