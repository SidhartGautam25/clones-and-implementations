// What we did in third part
/*

1. Added a CredentialsProvider(...) helper in providers.ts
2. Extended config types in types.ts so MiniAuth accepts providers
3. Updated handlers.ts to resolve the provider and call authorize(credentials)
4. Updated core.ts so handlers receive configured providers
5. Changed client signIn() in useSession.ts to provider-based
   usage: signIn("credentials", { ... })
6. Wired the app to use CredentialsProvider with your user list in auth.ts
7. Updated the login form in login-form.tsx




Now the auth setup looks more like 

MiniAuth({
  secret: "super-secret",
  providers: [
    CredentialsProvider({
      async authorize(credentials) {
        // validate user
      },
    }),
  ],
})


and the client login looks like 

await signIn("credentials", {
  email,
  password,
  redirectTo: "/dashboard",
});


*/

// What we will do now 
/*

implement callback -> jwt , session , and authorized

*/