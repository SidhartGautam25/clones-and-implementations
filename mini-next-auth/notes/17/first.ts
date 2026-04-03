// so we are make oidc as real as possible
/// so in mini-auth-oidc
// we need to do these things
/*

-> stricter discovery metadata parsing in providers.ts
-> capability checks for:
        -> authorization_code
        -> code response type
        -> offline_access
        -> supported token endpoint auth methods

*/

/*
What we added in this step (18)

-> reads more discovery metadata
-> validates issuer capability claims before using them
-> checks support for code flow, refresh grant, and offline access
-> normalizes OAuth/OIDC endpoint errors into clearer protocol-level errors

*/
