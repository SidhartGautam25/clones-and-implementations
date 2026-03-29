//what we have implemented in sixth step
/*


-> useSession() now returns status plus data , and still keeps session/loading 
aliases for convenience in useSession.ts

-> Custom pages config support via types.ts and session-store.ts
-> A signIn callback hook, enforced during login in handlers.ts
-> Adapter-ready session storage design with session.strategy, adapter,
   session records, and a shared resolver layer in session-store.ts

-> Middleware now uses configurable auth pages and the centralized session 
   resolver in middleware.ts

-> Your app config now declares pages, session, and callbacks.signIn 
   in auth.ts


-> The important architectural change is that auth resolution is no longer 
   hardwired to “cookie contains JWT”. It now goes through a shared 
   session-store layer, so JWT is the default strategy, but a database-backed
   adapter path is already shaped into the package.



// What are the diffrences from next-auth
/*

NextAuth usually exposes something like:
export const { handlers, auth, signIn, signOut } = NextAuth({...})
Our MiniAuth() returns a similar shape, but our app still wraps auth() in 
auth.ts for Next cookie reading. 
So the final app DX is close, but the core package API is not as seamless as
real NextAuth in Next apps.



NextAuth’s handlers are usually shaped around route-handler exports for 
both GET and POST in a unified auth route. 
Ours is still more custom with login, session, logout.


NextAuth’s useSession() usually returns { data, status, update }. 
Ours now returns that shape mostly, but also keeps extra aliases like session,
loading, refresh, signOut.

NextAuth’s signIn() and signOut() accept richer options and behavior. 
Ours is still a simplified version.

NextAuth has a SessionProvider for React context. 
Our do not yet have that.

NextAuth supports many provider types and adapters with a more mature contract. 
Ours currently has the architecture for it, but not the breadth.


So in short , we still have these diffrences

1. No SessionProvider
2. No unified auth route style like NextAuth’s handler setup
3. handlers.login/session/logout instead of a more NextAuth-style auth action 
   model
4. signIn() / signOut() options are much simpler
5. auth() still needs app-layer wrapping for best Next integration
6. adapter/provider contracts are only partial right now
7. no unstable_update, events, account/profile objects, OAuth provider shapes, 
   etc.





*/











*/