/*
Now we will make keyclock a totally diffrent service

So now the architecture is much closer to your real setup:

apps/web = client app
mini-auth = NextAuth-like auth layer
mini-auth-oidc = OIDC client/protocol layer
mini-keycloak = separate issuer service
config/mini-keycloak/realm.json = your realm-style config

*/