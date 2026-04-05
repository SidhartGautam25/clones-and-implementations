/*

-> Added per-user password reset/change flow in server.ts with a new admin 
   action routed in http.ts at POST /admin/users/password.
-> Split the admin into focused detail pages:
        -> realm page in server.ts via GET /admin/realms/:realm
        -> user page in server.ts via GET /admin/realms/:realm/users/:userSub
        -> client page in server.ts via GET /admin/realms/:realm/clients/:clientId
        -> audit log page in server.ts via GET /admin/events
-> Added persistent audit/event logging:
        -> new audit event type in types.ts
        -> persisted in store.ts
        -> logged for admin actions plus login/authorize/token/logout/revoke 
           flows in server.ts
        -> import/export/save admin actions also log through http.ts
-> Normalized persisted store loading in store.ts so older 
  .data/mini-keycloak.json files without auditEvents still load cleanly.








*/