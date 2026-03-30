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