// What chnaged in this version
/*

-> mini-auth-oidc already had issuer-based discovery, and your app is now 
   using it directly through issuer in auth.ts.
-> Added account persistence wiring that works even with JWT sessions in 
   session-store.ts.
-> Added a demo in-memory adapter in auth-adapter.ts and connected it in 
   auth.ts.
-> Fixed refreshed-token cookie rewriting in handlers.ts.
-> Upgraded mini-keycloak so its token endpoint now issues refresh_token 
   and supports the refresh-token grant in server.ts.




*/