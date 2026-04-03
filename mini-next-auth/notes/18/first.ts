/*

what we did in this step 

mini-auth account model completion
What we do:
-> explicit Account / AdapterAccount
-> clearer user vs external account persistence
-> better adapter account APIs
-> more Auth.js-like storage model

mini-auth session lifecycle completion
What we do:
-> stronger JWT/database parity
-> rotation/update semantics
-> invalidation rules
-> better upstream-token vs local-session handling


mini-keycloak persistent issuer
What we do:
-> persistent realms/clients/users/tokens/codes
-> cleaner registry-backed issuer state
-> token lifecycle cleanup


richer OIDC/Keycloak behavior
What we do:
-> confidential clients
-> more auth methods
-> stronger refresh/logout/policy handling
-> more realistic claims/session behavior


product/admin layer
What we do:
-> issuer login UI
-> multi-user flows
-> realm/client management
-> better UX/error handling


So step 1 (discussed in step 16 r 17 ) is completed now
Step 1 improvements in providers.ts:

-> capability checks for discovery metadata
-> normalized OAuth/OIDC endpoint errors
-> token endpoint auth-method selection
-> support for client_secret_basic vs client_secret_post
-> stronger token response validation
-> userinfo subject vs id_token subject consistency check

Also we started step 2

-> introduced explicit Account / AdapterAccount model in types.ts
-> marked built external accounts as oidc in oauth.ts
-> added adapter account lookup support in file.ts



























*/