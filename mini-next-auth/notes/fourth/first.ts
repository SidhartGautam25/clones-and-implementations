/*


-> MiniAuth now accepts callbacks in types.ts
-> Added AuthToken plus callback types for jwt, session, and authorized
-> Login now runs the jwt callback before signing the token in handlers.ts
-> auth() and /api/auth/session now run the session callback before 
   returning session data in core.ts and handlers.ts
-> Middleware now runs authorized after resolving the session in middleware.ts
-> Your app config in auth.ts now uses all three callbacks:
       -> jwt adds role to the token
       -> session exposes that role on the returned session
       -> authorized allows access only when a user exists


*/