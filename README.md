# OIDC-JS

[![NPM Version](https://img.shields.io/npm/v/@rabbit-company/oidc)](https://www.npmjs.com/package/@rabbit-company/oidc)
[![JSR Version](https://jsr.io/badges/@rabbit-company/oidc)](https://jsr.io/@rabbit-company/oidc)
[![License](https://img.shields.io/npm/l/@rabbit-company/oidc)](LICENSE)

Lightweight OpenID Connect client for signing users in with Keycloak, Authentik, Authelia, Pocket ID, Zitadel, Entra ID, Google, Sign in with Apple and any other OpenID provider. It runs on Bun, Node.js 22+, Deno and Cloudflare Workers, is built on Web Crypto and has no dependencies.

## Features

- Authorization code flow with PKCE (S256), `state` and `nonce`
- Discovery with caching, and a check that the provider names the issuer you configured
- ID token verification for RS256/384/512, PS256/384/512, ES256/384/512, EdDSA (Ed25519) and the post-quantum ML-DSA-44/65/87 of RFC 9964
- Refuses `none`, HMAC algorithms, RSA keys under 2048 bits and algorithms the provider does not advertise
- Key rotation: a new key id fetches the key set again at once, and forced fetches happen at most once every 30 seconds
- RFC 9207 issuer check on the callback against mix-up attacks
- Userinfo claims merged into the identity, because many providers put email, name and groups only there. Signed userinfo answers are verified too
- Pushed authorization requests (RFC 9126), used automatically when the provider offers them
- Client authentication with `client_secret_basic`, `client_secret_post`, `client_secret_jwt` and `private_key_jwt` (RFC 7523), or none for public clients
- The `form_post` response mode, for Sign in with Apple
- Logins started by the provider, such as from an app launcher (OpenID Connect Core section 4)
- Back-channel logout with replay protection, RP-initiated logout URLs, refresh and token revocation (RFC 7009)
- Ready-made Fetch API handlers that keep the pending login in a sealed cookie, so no server storage is needed
- One client per tenant or domain, picked per request

## Installation

```bash
# npm
npm install @rabbit-company/oidc

# bun
bun add @rabbit-company/oidc

# Deno (via JSR)
deno add jsr:@rabbit-company/oidc
```

## Quick start

`createOidcHandlers` returns three handlers that take a `Request` and return a `Response`, so they work with any framework built on the Fetch API.

```ts
import { createOidcHandlers, OidcClient } from "@rabbit-company/oidc";

const client = new OidcClient({
	issuer: "https://id.example.com/realms/main",
	clientId: "mail",
	clientSecret: process.env.OIDC_CLIENT_SECRET,
	redirectUri: "https://mail.example.com/auth/oidc/callback",
});

const sso = createOidcHandlers({
	client,
	secret: process.env.OIDC_COOKIE_SECRET!,
	onLogin: async ({ identity, returnTo }) => {
		const user = await users.findByIdentity(identity.issuer, identity.subject);
		if (!user)
			return new Response("No account is linked to this sign-in", {
				status: 403,
			});
		const session = await sessions.create(user.id, identity.sessionId);
		return new Response(null, {
			status: 303,
			headers: { location: returnTo, "set-cookie": session.cookie },
		});
	},
	onLogout: async ({ sessionId, subject }) => {
		await sessions.endProviderSession(sessionId, subject);
	},
});
```

Mount them in your server:

```ts
// Bun
Bun.serve({
	routes: {
		"/auth/oidc/login": { GET: (request) => sso.login(request) },
		"/auth/oidc/callback": { GET: (request) => sso.callback(request) },
		"/auth/oidc/logout": { POST: (request) => sso.logout(request) },
	},
});

// Hono
app.get("/auth/oidc/login", (c) => sso.login(c.req.raw));
app.get("/auth/oidc/callback", (c) => sso.callback(c.req.raw));
app.post("/auth/oidc/logout", (c) => sso.logout(c.req.raw));

// Elysia
app.get("/auth/oidc/login", ({ request }) => sso.login(request));
app.get("/auth/oidc/callback", ({ request }) => sso.callback(request));
app.post("/auth/oidc/logout", ({ request }) => sso.logout(request));
```

For [`@rabbit-company/web`](https://www.npmjs.com/package/@rabbit-company/web) use the `oidc` middleware from [`@rabbit-company/web-middleware/oidc`](https://www.npmjs.com/package/@rabbit-company/web-middleware), which is built on this library and hands the framework context to your callbacks.

Send users to `/auth/oidc/login?returnTo=/inbox`. After the login `onLogin` gets the verified identity and `/inbox`. A `returnTo` that is not a path on the same site becomes `/`.

Register these at your identity provider:

| Setting                 | Value                                           |
| ----------------------- | ----------------------------------------------- |
| Redirect URI            | `https://mail.example.com/auth/oidc/callback`   |
| Back-channel logout URI | `https://mail.example.com/auth/oidc/logout`     |
| Grant type              | Authorization code                              |
| Client authentication   | Client secret (basic or post) or none with PKCE |

### Passing framework context

Give `createOidcHandlers` a type for the second argument of the handlers, and every callback receives it.

```ts
const sso = createOidcHandlers<{ db: Database }>({
	client,
	secret,
	onLogin: async ({ identity, returnTo }, request, { db }) => {
		/* ... */
	},
});

sso.callback(request, { db });
```

## The identity

`finishLogin` and `onLogin` give you an `OidcIdentity`:

| Field               | From                                                      |
| ------------------- | --------------------------------------------------------- |
| `issuer`            | `iss` of the ID token                                     |
| `subject`           | `sub` of the ID token                                     |
| `email`             | `email`                                                   |
| `emailVerified`     | `email_verified`                                          |
| `name`              | `name`                                                    |
| `preferredUsername` | `preferred_username`                                      |
| `groups`            | string entries of `groups`                                |
| `sessionId`         | `sid`, for back-channel logout                            |
| `authenticatedAt`   | `auth_time`, in milliseconds                              |
| `acr`, `amr`        | how the user authenticated, for example to require `mfa`  |
| `claims`            | every claim, the userinfo ones overridden by the ID token |
| `userinfo`          | the userinfo answer, when it was read                     |

## Linking accounts

Identify users by `identity.issuer` and `identity.subject`. Do not look accounts up by email alone, because anyone who can choose their email address at the provider could take over an account with the same address. When you link an existing account by email once, require `identity.emailVerified`.

## Using the client directly

The client stores nothing. Keep the `pending` object until the callback, somewhere only the same browser can bring it back.

```ts
const { url, pending } = await client.startLogin({ prompt: "select_account" });
// save pending, redirect the browser to url

// on the callback
const { identity, tokens } = await client.finishLogin(pending, request.url);
```

Other operations:

```ts
await client.metadata(); // load and check discovery, for example when saving settings
await client.verifyLogoutToken(form.get("logout_token")!); // back-channel logout
await client.userinfo(tokens.accessToken!, identity.subject);
await client.refresh(tokens.refreshToken!, identity.subject);
await client.revoke(tokens.refreshToken!, "refresh_token");
await client.endSessionUrl({
	idTokenHint: tokens.idToken,
	postLogoutRedirectUri: "https://mail.example.com/",
});
```

## Several providers

Pass a function as `client` to pick one per request. Return `null` where single sign-on is off and the handlers answer 404. A pending login is only accepted by the client that started it.

```ts
const clients = new Map<string, OidcClient>();

const sso = createOidcHandlers({
	client: (request) => clients.get(new URL(request.url).hostname) ?? null,
	secret,
	onLogin,
});
```

## Pushed authorization requests

When the provider advertises a pushed authorization request endpoint, `startLogin` sends the authorization parameters there first and the browser only carries a short `request_uri`. Nothing changes in your code. Keycloak, Authelia, Okta and others support it.

With the default `pushedAuthorization: "auto"`, a provider that refuses the pushed request without requiring it gets a plain authorization request instead, unless it refused the client's credentials, which would fail at the token endpoint too. Set `"always"` to insist on it, or `"never"` to turn it off.

## Client authentication with a key

With `private_key_jwt` the client proves who it is with a short-lived token signed by its own private key, so there is no shared secret to leak. Generate a key once and keep the private JWK with your other secrets:

```ts
const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
const privateJwk = { ...(await crypto.subtle.exportKey("jwk", pair.privateKey)), kid: "mail-2026" };
```

Pass it as `clientPrivateKey` and register the public half at the provider, either pasted in or served as the client's JWKS URL:

```ts
const client = new OidcClient({
	issuer: "https://id.example.com/realms/main",
	clientId: "mail",
	clientPrivateKey: JSON.parse(process.env.OIDC_CLIENT_KEY!),
	redirectUri: "https://mail.example.com/auth/oidc/callback",
});

app.get("/.well-known/oidc-client-jwks.json", async () => Response.json(await client.clientJwks()));
```

RSA (2048 bits or more), P-256, P-384, P-521, Ed25519 and ML-DSA keys work, as a JWK or a `CryptoKey`. Every assertion has a new `jti` and lives 60 seconds. Its audience is the issuer, as current OpenID Connect and RFC 7523bis advise. Okta and Microsoft Entra ID expect the endpoint URL instead, so set `clientAssertionAudience: "endpoint"` for them.

`client_secret_jwt` works the same way with an HS256 assertion made from a client secret of at least 32 bytes. Set `tokenEndpointAuthMethod: "client_secret_jwt"` to use it.

## Sign in with Apple and form_post

Apple posts its answer to the redirect URI when it is asked for name or email, and its client secret is a token you sign with your Apple key. `responseMode: "form_post"` and a secret function cover both:

```ts
import { OidcClient, signJwt } from "@rabbit-company/oidc";

const der = Uint8Array.from(atob(process.env.APPLE_KEY_P8!.replace(/-----[^-]+-----|\s/g, "")), (char) => char.charCodeAt(0));
const appleKey = await crypto.subtle.importKey("pkcs8", der, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
let secret = { value: "", expiresAt: 0 };

const apple = new OidcClient({
	issuer: "https://appleid.apple.com",
	clientId: "com.example.mail.web",
	clientSecret: async () => {
		if (Date.now() > secret.expiresAt) {
			const now = Math.floor(Date.now() / 1000);
			const claims = { iss: APPLE_TEAM_ID, sub: "com.example.mail.web", aud: "https://appleid.apple.com", iat: now, exp: now + 86400 };
			secret = { value: await signJwt(claims, appleKey, { keyId: APPLE_KEY_ID }), expiresAt: Date.now() + 82_800_000 };
		}
		return secret.value;
	},
	redirectUri: "https://mail.example.com/auth/apple/callback",
	scopes: ["name", "email"],
	responseMode: "form_post",
});
```

Mount the callback handler with POST. In this mode the pending login cookie uses `SameSite=None`, because the browser would not send a `Lax` cookie with the provider's cross-site form post, and the callback accepts nothing but a posted form. Apple sends the user's name only on the first login, as the unsigned JSON `user` parameter, which `onLogin` finds in `callbackParams`.

## Post-quantum signatures

ML-DSA (FIPS 204) is supported as RFC 9964 defines it for JOSE: the algorithms `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`, and keys of type `AKP`. Like every algorithm here, it is used only when the provider advertises it, so nothing changes until your provider signs with it. It verifies ID tokens, logout tokens and signed userinfo, and it can sign `private_key_jwt` assertions:

```ts
const pair = await crypto.subtle.generateKey({ name: "ML-DSA-65" }, true, ["sign", "verify"]);
const privateJwk = { ...(await crypto.subtle.exportKey("jwk", pair.privateKey)), kid: "mail-pq-2026" };
```

The private JWK holds the 32-byte seed in `priv`, as RFC 9964 requires, and `pub` may be left out because it is derived from the seed. The public key of an `AKP` key must have the length of its level and name the same `alg` as the token.

ML-DSA needs it in Web Crypto: Bun 1.5, Node.js 24 (which prints an experimental warning) and Deno 2.9 have it. On older runtimes such a token fails with `invalid_configuration` and a message that says so. Signatures are large, 2420 to 4627 bytes, so an ID token grows to around 4 to 7 KB. That is fine everywhere except `idTokenHint` in `endSessionUrl`, which travels in the browser's address bar and can pass the 8 KB URL limit of some servers. Leave it out there if logouts fail.

## Logins started by the provider

Some providers let users open your app from their dashboard or app launcher. Register your login route as the client's `initiate_login_uri` and mount it with GET and POST. The handler then checks that `iss` names the client's provider, passes `login_hint` on, and returns to `target_link_uri` after the login when it points to your own site.

```ts
app.get("/auth/oidc/login", sso.login);
app.post("/auth/oidc/login", sso.login);
```

With several providers, pick the client in your `client` function from the `iss` parameter. Without the handlers, `client.readInitiatedLogin(params)` does the same checks and returns `{ loginHint, returnTo }`.

## Options

### `OidcClient`

| Option                     | Default                          | Description                                                                                               |
| -------------------------- | -------------------------------- | --------------------------------------------------------------------------------------------------------- |
| `issuer`                   | required                         | Issuer URL of the provider                                                                                |
| `clientId`                 | required                         | Client id registered at the provider                                                                      |
| `clientSecret`             | none                             | A string, or a function called for every request. Leave out for a public client that relies on PKCE alone |
| `clientPrivateKey`         | none                             | Private JWK or `CryptoKey` for `private_key_jwt`                                                          |
| `clientKeyId`              | the JWK's `kid`                  | Key id in the header of client assertions                                                                 |
| `clientAssertionAudience`  | `issuer`                         | `issuer`, or `endpoint` for Okta and Entra ID                                                             |
| `pushedAuthorization`      | `auto`                           | `auto`, `always` or `never`                                                                               |
| `responseMode`             | `query`                          | `query`, or `form_post` for Sign in with Apple                                                            |
| `redirectUri`              | required                         | Callback URL registered at the provider                                                                   |
| `scopes`                   | `["openid", "email", "profile"]` | `openid` is always added                                                                                  |
| `tokenEndpointAuthMethod`  | from the options and discovery   | `client_secret_basic`, `client_secret_post`, `client_secret_jwt`, `private_key_jwt` or `none`             |
| `algorithms`               | what the provider advertises     | Accepted ID token algorithms                                                                              |
| `clockToleranceSeconds`    | `60`                             | Allowed clock difference with the provider                                                                |
| `loginMaxAgeSeconds`       | `600`                            | How long a started login can be finished                                                                  |
| `cacheSeconds`             | `600`                            | How long discovery and the key set are cached                                                             |
| `timeoutMs`                | `10000`                          | Timeout of each request to the provider                                                                   |
| `logoutTokenMaxAgeSeconds` | `300`                            | How old a logout token can be                                                                             |
| `replayStore`              | in memory                        | Where used logout token ids are kept. Share one between server processes                                  |
| `fetchUserinfo`            | `true`                           | Read userinfo after a login and merge its claims into the identity                                        |
| `fetch`                    | global `fetch`                   | Fetch function to use                                                                                     |

The issuer, the redirect URI and every endpoint must use https. Plain http is allowed only for `localhost`, `127.0.0.1` and `[::1]`.

Discovery cannot tell which authentication method a client was registered with. When the token endpoint answers `invalid_client` although the secret is right, set `tokenEndpointAuthMethod` to the method chosen at the provider, usually `client_secret_post`. Authelia, for example, accepts only the registered method.

### `createOidcHandlers`

| Option          | Default        | Description                                                                       |
| --------------- | -------------- | --------------------------------------------------------------------------------- |
| `client`        | required       | An `OidcClient`, or a function that returns one or `null` per request             |
| `secret`        | required       | At least 32 bytes. Seals the pending login cookie. Use the same on every instance |
| `onLogin`       | required       | Creates the session and returns the response                                      |
| `onError`       | plain text 400 | Response for a failed login                                                       |
| `onLogout`      | none           | Ends sessions for a back-channel logout. Without it `logout` answers 404          |
| `loginOptions`  | none           | Extra authorization parameters per request, such as `prompt` or `loginHint`       |
| `cookieName`    | `oidc_login`   | Gets the `__Host-` prefix when the redirect URI uses https                        |
| `returnToParam` | `returnTo`     | Query parameter of the login route                                                |

## Errors

Every operation throws `OidcError` with a `code`:

| Code                           | Meaning                                                               |
| ------------------------------ | --------------------------------------------------------------------- |
| `invalid_configuration`        | An option or the provider metadata is not usable                      |
| `discovery_failed`             | Discovery or the key set could not be loaded                          |
| `provider_error`               | The provider sent the user back with an error such as `access_denied` |
| `invalid_callback`             | The callback does not belong to the pending login                     |
| `login_expired`                | The pending login is too old or its cookie is missing                 |
| `token_request_failed`         | The token endpoint refused or answered badly                          |
| `invalid_token`                | An ID token or logout token failed a check                            |
| `replayed_token`               | A logout token was used before                                        |
| `userinfo_failed`              | The userinfo endpoint refused or answered for another user            |
| `authorization_request_failed` | The pushed authorization request endpoint refused or answered badly   |
| `revocation_failed`            | The provider has no revocation endpoint or refused to revoke          |
| `invalid_request`              | A login started by the provider names another issuer, or is malformed |

`error.message` is written by this library and safe to show. What the provider sent is in `providerError` and `providerDescription`. Treat those as untrusted text.

## Security

- **Tokens:** every ID token, logout token and signed userinfo answer is checked for signature, issuer, audience, expiry, nonce and subject. `none`, HMAC algorithms, RSA keys under 2048 bits and algorithms the provider does not advertise are refused.
- **Callback:** `state` is compared in constant time, PKCE uses S256, the RFC 9207 issuer check stops mix-up attacks and repeated parameters are refused.
- **Back-channel logout:** only fresh tokens are accepted, each `jti` once, with bodies capped at 64 KiB.
- **Pending login cookie:** sealed with AES-256-GCM, `HttpOnly`, `Secure` with the `__Host-` prefix on https, and cleared after every callback.
- **Provider requests:** https only, no redirects followed, and a timeout and a 1 MiB cap on every answer.
- **Client authentication:** signed assertions get a new `jti`, a 60 second lifetime and the issuer as audience.
- **Redirects:** `returnTo` and `target_link_uri` always stay on your own site.
- **Configuration:** an invalid option throws at startup instead of quietly weakening a check.

## Support

This library is free and stays free. If it saves you time, you can [donate](https://rabbit-company.com/donation) to Rabbit Company, which builds it.

## License

MIT
