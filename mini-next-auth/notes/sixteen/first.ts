// what we achieved in this step
/*

-> mini-auth now ships a package-level, DB-shaped adapter via memory.ts, 
and it’s exported from index.ts
-> the app now uses MemoryAdapter() directly from mini-auth in auth.ts
-> mini-auth got a request-context hook in types.ts and core.ts, so 
   server-side auth can derive the current origin from request headers 
   instead of depending on old stored absolute redirect URLs
-> refresh logic now uses the current request origin when available and 
   normalizes Auth.js-style expires_at correctly in session-store.ts
-> provider account persistence is closer to Auth.js Account now in types.ts 
   and oauth.ts: type, access_token, refresh_token, id_token, token_type, 
   expires_at, session_state
-> mini-keycloak now has realm and client registries in types.ts and 
   server.ts, instead of relying on one hardcoded client config
-> mini-keycloak now exposes revocation and introspection endpoints, 
   plus discovery metadata for them, in server.ts
-> the app route surface was expanded for those endpoints under 
   apps/web/app/api/mock-oidc and the realm-shaped aliases under 
   apps/web/app/api/mock-oidc/realms/demo
-> the demo issuer config is now registry-driven in keycloak.ts





*/


// What is still missing
/*

-> revocation/introspection exist on the issuer, but mini-auth-oidc is not 
   consuming them yet
-> the adapter is package-level and DB-shaped, but still in-memory
-> realm routing is registry-driven, but still backed by app route aliases 
   rather than a full standalone server
-> no persistent issuer-side user store, admin console, or client-management 
   API yet



*/


/*


Now we are going to do things in 6 more steps

In 6 steps , we are going to do

step 1 -> Deepen OIDC Client Correctness

-> what are the things we will add in this step
-> better use of introspection/revocation metadata
-> stronger error normalization
-> stricter discovery validation
-> issuer capability checks
-> better token-response parsing
-> better fallback behavior when some endpoints are missing

step 2 -> Complete Account Model

-> Account, Session, User, maybe VerificationToken shapes closer to Auth.js
-> provider account linking rules
-> better separation of local user vs external account
-> clearer adapter contract for account/session persistence

step 3 -> Make Sessions More Real

In mini-auth

What to add:

-> proper database session strategy end-to-end
-> session rotation/update logic
-> session invalidation behavior
-> better handling for expired upstream tokens vs local session
-> maybe update() semantics closer to Auth.js

step 4 -> 

n mini-keycloak

What to add:

-> persistent issuer-side storage
-> persistent users, clients, realms, auth codes, tokens
-> client registry CRUD-like internals
-> realm registry as real data
-> better token records and token expiry cleanup
-> more formal validation of redirect URIs, scopes, clients, secrets

Step 5: Add Important OIDC/Keycloak Features

Mostly mini-keycloak, some mini-auth-oidc

What to add:

-> client_secret_basic
-> optional confidential clients
-> refresh token policies/rotation rules
-> session_state
-> maybe prompt, max_age, acr, claims basics
-> token revocation behavior with better semantics
-> maybe ID token claims closer to real providers


Step 6: Add UX/Admin/Product Layers
Mostly mini-keycloak, some app/demo work

What to add:

-> login page on issuer side
-> client registration UI or config loader
-> realm/user management view
-> multiple test users
-> account selection/logout behavior
-> better error pages and consent-like flow if wanted


So ,step 18 -> step 1
    step 19 -> step 2
    step 20 -> step 3
    step 21 -> step 4
    step 22 -> step 5
    step 23 -> step 6









*/