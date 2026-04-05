# seventh

## Session lifecycle diagram

This diagram is the easiest way to understand what `mini-auth` is doing over time.

```text
Browser / App
    |
    | 1. request page or call /api/auth/session
    v
MiniAuth.auth() or handlers.session()
    |
    | 2. read cookie header
    v
server/session-store.ts
    |
    +--> detect session strategy
    |      - jwt
    |      - database
    |
    +--> if jwt:
    |      - parse session cookie
    |      - verify JWT
    |      - inspect linked account if present
    |      - maybe refresh upstream tokens
    |      - maybe rotate local session token
    |
    +--> if database:
    |      - read session token from cookie
    |      - fetch session + user from adapter
    |      - check expiry
    |      - maybe update session timestamps
    |      - maybe refresh upstream tokens
    |
    +--> build final Session object
    |      - default session
    |      - callback-adjusted session
    |
    +--> decide final state
           - valid
           - refreshed
           - rotated
           - invalidated
    |
    v
handlers.ts or auth()
    |
    +--> if valid:
    |      return session
    |
    +--> if refreshed or rotated:
    |      issue new cookie
    |
    +--> if invalidated:
    |      return null
    |      clear cookie when response path is available
    |
    v
App receives normalized local session
```

## What this diagram is trying to show

`mini-auth` is not just checking a cookie.

It is managing a lifecycle:

- reading state
- validating state
- refreshing state
- rotating state
- invalidating state
- returning one normalized session shape to the app

## Why this is important

This is the core job of an auth framework on the app side.

Even if the original user identity came from Keycloak, the app still wants this local lifecycle.

