// In this step we have implemented 
/*

 full demo external-provider path:

signIn("keycloak")
redirect to mock OIDC auth endpoint
callback to mini-auth
state/pkce handling
token exchange
userinfo fetch
user mapping
mini-auth session creation
redirect to /dashboard

*/

/*

added:

a demo Keycloak/OIDC provider registration in auth.ts
a mock OIDC issuer inside the app:
   auth route
   token route
   userinfo route
   backing in-memory store in mock-oidc.ts
a “Sign in with Keycloak (demo)” button in login-form.tsx


*/