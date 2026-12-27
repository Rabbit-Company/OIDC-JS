# Changelog

## [1.0.0] - 2026-12-27

### Added

- `OidcClient` for the authorization code flow with PKCE, with `startLogin`, `finishLogin`, `verifyIdToken`, `verifyLogoutToken`, `userinfo`, `refresh`, `endSessionUrl` and `metadata`.
- Discovery with caching that refuses a document naming another issuer, and https for every endpoint except on localhost.
- ID token and logout token verification on Web Crypto for RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512 and EdDSA with Ed25519. `none`, HMAC algorithms, RSA keys under 2048 bits and algorithms the provider does not advertise are refused.
- Key set caching that fetches the set again at once for an unknown key id, with such forced fetches at most once every 30 seconds.
- The issuer check of RFC 9207 on the callback.
- `client_secret_basic`, `client_secret_post` and public clients without a secret.
- Back-channel logout with a replaceable replay store.
- Userinfo claims merged into the identity after a login, with `fetchUserinfo` to turn it off, and verification of signed userinfo answers.
- `authenticatedAt`, `acr` and `amr` on the identity.
- `createOidcHandlers`, Fetch API handlers for login, callback and back-channel logout that keep the pending login in a cookie sealed with AES-256-GCM, with a client per request and a context passed to every callback.
- Strict option checks that throw at creation for timing values that are not finite, an issuer with a query or fragment, a secret under 32 bytes and an unsafe cookie name.
- Refusal of callbacks that repeat `state`, `code`, `iss` or `error`, of plain http endpoints from an https provider, and of non-canonical base64url in tokens.
- Size limits that hold without a `Content-Length` for provider answers (1 MiB) and back-channel logout bodies (64 KiB).
- Pushed authorization requests (RFC 9126) with `pushedAuthorization`, used by default when the provider advertises them.
- `private_key_jwt` and `client_secret_jwt` client authentication (RFC 7523) with `clientPrivateKey`, `clientKeyId` and `clientAssertionAudience`, `clientJwks()` to publish the public key, and `signJwt` and `importSigningKey` exports.
- Client secrets from a function, for secrets that expire, such as the signed one of Sign in with Apple.
- The `form_post` response mode with `responseMode`, and `callbackParams` in `onLogin`.
- Logins started by the provider (OpenID Connect Core section 4) with `readInitiatedLogin()`, also handled by the login handler on GET and POST.
- Token revocation (RFC 7009) with `revoke()`.
- Post-quantum ML-DSA-44, ML-DSA-65 and ML-DSA-87 (RFC 9964) for ID tokens, logout tokens, signed userinfo and `private_key_jwt`, on runtimes with ML-DSA in Web Crypto.
