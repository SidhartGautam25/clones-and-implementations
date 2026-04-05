# seventh

## Issuer endpoint + admin workflow diagram

This diagram shows the two major sides of `mini-keycloak`:

- issuer protocol endpoints
- issuer admin/product controls

```text
                    +----------------------+
                    |   realm.json import  |
                    +----------+-----------+
                               |
                               v
                     realm-file.ts / store.ts
                               |
                               v
                        persistent issuer state
       ------------------------------------------------------------
       | realms | clients | users | codes | access | refresh | events |
       ------------------------------------------------------------
                 |                                |
                 |                                |
                 v                                v
         +---------------+                 +---------------+
         | protocol side |                 |   admin side  |
         +-------+-------+                 +-------+-------+
                 |                                 |
                 |                                 |
     +-----------+-----------+          +----------+------------------+
     |                       |          |                             |
     v                       v          v                             v
/realms/:realm/auth     /token      /admin                      /admin/events
 PKCE/nonce checks      code->token  CRUD users/clients         audit visibility
 session cookie check   refresh      password reset             import/export
 auth code issue        revoke       enable/disable             session revoke
 redirect to login      introspect   secret regen               token revoke
             \             /                      \                 /
              \           /                        \               /
               \         /                          \             /
                v       v                            v           v
                    server.ts business logic
                              |
                              v
                          http.ts routes
                              |
                              v
                    standalone HTTP service
```

## What this diagram is trying to show

`mini-keycloak` is doing two jobs that share the same underlying state:

1. acting as an OIDC issuer
2. acting as an admin-managed auth product

That is why:

- protocol endpoints
- runtime persistence
- realm import/export
- admin pages
- audit events

all live in the same package.

## Why this is important

Real Keycloak is not only a protocol server.

It is also a product with:

- realm configuration
- user management
- client management
- session/token operations
- admin visibility

This package is trying to show both sides together.

