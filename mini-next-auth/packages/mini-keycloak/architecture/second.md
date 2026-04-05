# second

## Source layout

Files:

- [`src/index.ts`](../src/index.ts)
- [`src/cli.ts`](../src/cli.ts)
- [`src/http.ts`](../src/http.ts)
- [`src/server.ts`](../src/server.ts)
- [`src/store.ts`](../src/store.ts)
- [`src/realm-file.ts`](../src/realm-file.ts)
- [`src/types.ts`](../src/types.ts)

## File roles

### `cli.ts`

Starts the standalone service.

It resolves:

- host
- port
- realm file path
- persistence file path

### `http.ts`

Turns Node HTTP requests into web-style requests and routes them to issuer handlers.

This is the transport layer of the package.

### `server.ts`

This is the main logic file.

It contains:

- login pages and login handling
- authorization endpoint behavior
- token endpoint behavior
- userinfo
- discovery
- logout
- revocation
- introspection
- admin pages
- admin CRUD
- audit logging

### `store.ts`

This is persistent issuer state.

### `realm-file.ts`

This translates between `realm.json`-style config and runtime realm structures.

Next chapter: [third](./third.md)

