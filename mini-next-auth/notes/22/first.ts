/*

in this step we improved mini-keyclock

-> supports public clients and confidential clients with client_secret_basic
   / client_secret_post
-> validates client auth consistently for token, revocation, and introspection
   endpoints
-> issues session-aware tokens with session_state, sid, and auth_time
-> advertises richer discovery metadata, including supported client auth 
   methods, claims, and prompt values
-> revokes issuer-side tokens for the whole session on RP-initiated logout 
   via id_token_hint
-> hardens auth requests with response_type=code, openid scope, and prompt 
   validation

also updated keycloak.ts so our realm registry now demonstrates both:

-> the existing public demo client
-> a confidential client using client_secret_basic





*/