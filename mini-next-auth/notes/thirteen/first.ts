// in this version , first we separated the next-auth and next-auth-oidc job 
// before , the provider server lived inside the app. now the client side
// are separated into diffrent packages

// In the next version , we will make next-auth-oidc support oidc discovery
// directly from issuer

// then make auth.ts use discovery-driven provider config
// then add account/token persistence and refresh token handling 