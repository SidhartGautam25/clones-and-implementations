/*

What we changed in this step

-> added session lifecycle config with updateAge in types.ts
-> added database-session lifecycle support with updatedAt and updateSession
   in types.ts
-> updated both adapters to persist and rotate database sessions:
        - file.ts
        - memory.ts
-> JWT creation now respects configured session max age in jwt.ts
-> session resolution now handles:
        - JWT rotation when session age exceeds updateAge
        - database session rotation when stale
        - invalidation when upstream external accounts are no longer active
        - refreshed vs rotated vs invalidated session state
          in session-store.ts

-> session endpoint now:
        - clears invalid cookies
        - reissues JWT cookies when rotated/refreshed
        - refreshes database-session cookie lifetime when rotated
        - in handlers.ts

So Step 3 now achieves the core things we wanted:

 -> JWT/database session behavior is much closer in lifecycle
 -> sessions can rotate over time instead of being static
 -> upstream revoked/invalid external identity can invalidate the local session
 -> cookie/session renewal logic is more realistic




*/