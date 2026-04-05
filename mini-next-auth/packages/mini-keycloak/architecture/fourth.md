# fourth

## How the internal issuer workflow works

## Authorization flow

1. browser reaches the authorization endpoint
2. issuer validates:
   - client
   - redirect URI
   - scopes
   - PKCE requirements
   - nonce requirements
3. if there is no issuer session, the user is redirected to issuer login
4. after login, the issuer creates an authorization code
5. the browser is redirected back to the client callback

## Token flow

1. client posts to the token endpoint
2. issuer validates:
   - grant type
   - client authentication
   - authorization code or refresh token
   - redirect URI
   - PKCE verifier
3. issuer issues:
   - access token
   - refresh token
   - ID token

## Logout/revocation/introspection flow

The issuer also owns:

- RP-initiated logout
- token revocation
- token introspection

That matters because these are issuer responsibilities, not application responsibilities.

## Admin flow

The admin side can:

- create/update/delete users
- create/update/delete clients
- enable/disable users and clients
- regenerate client secrets
- reset passwords
- revoke sessions and tokens
- import/export/save realm config
- view audit events

Next chapter: [fifth](./fifth.md)

