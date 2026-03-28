// what we have done in first part 
/*

A central auth factory like NextAuth() with reusable auth utilities

handlers and middleware are like next-auth


 */



// What need to be done 
/*


-> signIn() is missing as a first class helper
-> no callback like jwt , session, authorized, signIn




*/

// So we need to 
/*

1. Add signIn() to the package so the login form uses 
   signIn("credentials", { email, password, redirectTo: "/dashboard" }).

2. Make MiniAuth() return signIn and signOut alongside auth, handlers, and 
   middleware.

3. Improve auth() so it works naturally in server components without manually
   constructing a Request.

4. Verify JWTs inside middleware, not just cookie presence.

5. Replace hardcoded credential logic with a provider-style config, 
   starting with a Credentials provider.

6. Add callbacks: jwt, session, and authorized first.
7. Standardize useSession() to return { data, status } or 
   { session, status } instead of loading.

8. Add a SessionProvider

*/