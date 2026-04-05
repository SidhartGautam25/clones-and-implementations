# eighth

## The end-to-end login flow

This is the most important chapter for understanding the whole system.

## Credentials flow

This is the simpler local flow.

1. User opens the login page:
   - [`apps/web/app/login/page.tsx`](../apps/web/app/login/page.tsx)
   - [`apps/web/app/login/login-form.tsx`](../apps/web/app/login/login-form.tsx)
2. The browser calls the local auth route:
   - handled by `mini-auth`
3. `mini-auth` validates credentials provider logic
4. `mini-auth` creates a local application session
5. The user reaches `/dashboard`

Why this exists:

- it gives a simple baseline flow
- it lets you compare local credentials auth with external OIDC auth

## Keycloak/OIDC flow

This is the more realistic external identity flow.

1. The app starts external sign-in through `signIn("keycloak")`
2. `mini-auth` and `mini-auth-oidc` create an authorization request
3. The browser is redirected to `mini-keycloak`
4. `mini-keycloak` authenticates the user on the issuer login page
5. `mini-keycloak` returns an authorization code to the app callback
6. `mini-auth` finishes the callback flow
7. `mini-auth-oidc` exchanges the code for tokens and validates the ID token
8. `mini-auth` maps the external user/account into local app auth state
9. `mini-auth` creates the local session cookie
10. The app sends the user to `/dashboard`

## Why state, PKCE, and nonce exist

These protect different parts of the flow.

- `state`
  protects the browser redirect flow from mixups and CSRF-like issues

- `pkce`
  protects authorization code exchange, especially for public clients

- `nonce`
  protects ID token usage by linking the ID token back to the original auth request

## Where those checks are enforced

Client/app side:

- `mini-auth`
- `mini-auth-oidc`

Issuer side:

- `mini-keycloak`

This is important.
Real systems do not rely only on the client or only on the issuer.
Both sides participate.

Next chapter: [ninth](./ninth.md)
