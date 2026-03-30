// in this step we will implement one more package -> mini-auth-oidc
// which is implementation or somewhat clone of keyclock

// In this step , now mini-auth now has a real OAuth callback flow 
// skeleton in auth.ts

/*

Our mini-auth now support 
-> redirect initiation
-> state cookie creation
-> pkce verifier creation
-> callback route handling
-> state validation
-> pkce verifier lookup
-> token exchange via provider
-> user profile fetch via provider
-> mapping external profile to internal user
-> finial mini-auth session creation

*/

/*

-> mini-auth-oidc now supplies standard-ish OIDC/Keycloak provider behavior 
   in providers.ts

-> the OIDC provider contract now looks much closer to a real external-provider interface:
        -> authorization endpoint
        -> token endpoint
        -> userinfo endpoint
        -> optional client secret
        -> default state + pkce
        -> overridable profile-to-user mapping


*/

/*

What is still missing 


-> refresh token/session refresh behavior
-> nonce support for OIDC ID token validation
-> stronger transient cookie security options
-> callback error normalization
-> account/token persistence in adapter/session layer
-> proper ID token validation and issuer/audience checks




*/