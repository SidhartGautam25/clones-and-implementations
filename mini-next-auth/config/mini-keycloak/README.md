`realm.json` is the standalone issuer configuration for `mini-keycloak`.

It plays the same role as a realm import in a real Keycloak setup:

- realm name
- clients
- redirect URIs
- logout redirect URIs
- demo users
- password credentials

Run the standalone issuer with this file, then point `apps/web` at the issuer base URL using `NEXT_PUBLIC_MINI_KEYCLOAK_BASE_URL`.
