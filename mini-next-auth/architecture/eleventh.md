# eleventh

## Full system sequence diagram

This is the complete round-trip view of the repo.

It connects:

- `apps/web`
- `mini-auth`
- `mini-auth-oidc`
- `mini-keycloak`

into one end-to-end story.

```text
User Browser
    |
    | 1. opens apps/web login page
    v
apps/web
    |
    | 2. user clicks "Sign in with Keycloak"
    v
mini-auth
    |
    | 3. signIn("keycloak")
    |    handlers/provider flow starts
    v
mini-auth-oidc
    |
    | 4. discover issuer metadata
    | 5. build authorization URL
    |    - client_id
    |    - redirect_uri
    |    - scope
    |    - state
    |    - nonce
    |    - code_challenge
    v
mini-keycloak
    |
    | 6. authorization endpoint validates request
    | 7. if needed, redirect user to issuer login page
    | 8. user authenticates at issuer
    | 9. issuer creates authorization code
    | 10. issuer redirects browser back to app callback
    v
apps/web callback route
    |
    | 11. callback reaches mini-auth handlers
    v
mini-auth
    |
    | 12. callback handling delegates protocol work
    v
mini-auth-oidc
    |
    | 13. exchange code for tokens at mini-keycloak
    | 14. validate ID token
    |     - issuer
    |     - audience
    |     - expiry
    |     - nonce
    |     - signature via JWKS
    | 15. fetch userinfo
    | 16. map external profile to mini-auth User
    v
mini-auth
    |
    | 17. link or update external account
    | 18. create local app session
    |     - jwt or database strategy
    | 19. set local session cookie
    | 20. redirect browser to /dashboard
    v
apps/web
    |
    | 21. protected page render calls auth()
    v
mini-auth
    |
    | 22. resolve local session from cookie
    | 23. maybe refresh/rotate/invalidate
    | 24. return normalized app session
    v
apps/web
    |
    | 25. dashboard renders using local session
    v
User Browser
```

## What this diagram is really showing

There are two different but connected auth worlds here:

### External identity world

Owned by:

- `mini-keycloak`
- `mini-auth-oidc`

This is where:

- OIDC requests happen
- authorization codes are issued
- tokens are exchanged
- ID tokens are validated

### Local application auth world

Owned by:

- `mini-auth`
- `apps/web`

This is where:

- application sessions are created
- route protection happens
- `auth()` and `useSession()` work
- the app decides whether a user can access protected pages

## Why this split matters

A common mistake is to think:

- “user logged in with Keycloak, so the app just uses Keycloak directly for everything”

But real app auth is usually more layered than that.

The actual pattern is:

1. external provider proves identity
2. app auth framework converts that into local app auth state
3. app uses its own local auth contract for normal page access

That is exactly what this repo is showing.

## Why the round trip goes back into `mini-auth`

Notice the flow is not:

- `apps/web -> mini-auth-oidc -> mini-keycloak -> apps/web`

It is:

- `apps/web -> mini-auth -> mini-auth-oidc -> mini-keycloak -> mini-auth -> apps/web`

That middle return to `mini-auth` is important.

Why:

- `mini-auth` is the package that owns local session creation
- `mini-auth` is the package that owns adapter persistence
- `mini-auth` is the package that exposes `auth()`, `handlers`, `signIn`, `signOut`, and middleware

So even when the provider flow is external, the final application auth state is still owned by `mini-auth`.

## Final takeaway

If you remember only one sentence from the whole repo, remember this:

`mini-keycloak` proves who the user is, `mini-auth-oidc` speaks the protocol, `mini-auth` turns that into application auth, and `apps/web` consumes the result.

