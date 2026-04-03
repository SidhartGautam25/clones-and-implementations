/*

we have completed step 2 

-> local user identity and external provider account identity are now more 
   clearly separated
-> adapter behavior is much closer to how Auth.js thinks about persistence
-> account linking/update flows are more realistic
-> the system is better prepared for multiple providers per user later




What changed:

-> mini-auth now has a more explicit account model in types.ts:
        -> Account
        -> AdapterAccount
        -> richer adapter methods like getUser, getAccount, getAccountsByUserId,
           updateAccount, unlinkAccount, deleteUser

-> mini-auth now uses account records more intentionally in session-store.ts:
        -> user resolution prefers linked account data
        -> account linkage is now effectively upsert-like instead of 
           “blindly link if present”
        -> refreshed token data updates a real account model, not just an ad 
           hoc object


*/