/**
 * Lightweight OpenID Connect client for signing users in with Keycloak, Authentik, Authelia, Entra ID, Google, Sign in with
 * Apple and any other OpenID provider. Built on Web Crypto with no dependencies, it runs on Bun, Node.js, Deno and Cloudflare
 * Workers.
 *
 * It covers the authorization code flow with PKCE, ID token, logout token and userinfo verification, pushed authorization
 * requests, `private_key_jwt`, the `form_post` response mode, logins started by the provider, back-channel logout, token
 * revocation and the post-quantum ML-DSA signatures of RFC 9964.
 *
 * @example
 * ```ts
 * import { createOidcHandlers, OidcClient } from "@rabbit-company/oidc";
 *
 * const client = new OidcClient({
 *   issuer: "https://id.example.com/realms/main",
 *   clientId: "mail",
 *   clientSecret: process.env.OIDC_CLIENT_SECRET,
 *   redirectUri: "https://mail.example.com/auth/oidc/callback",
 * });
 *
 * const sso = createOidcHandlers({
 *   client,
 *   secret: process.env.OIDC_COOKIE_SECRET!,
 *   onLogin: async ({ identity, returnTo }) => {
 *     const session = await createSession(identity.issuer, identity.subject);
 *     return new Response(null, { status: 303, headers: { location: returnTo, "set-cookie": session.cookie } });
 *   },
 * });
 *
 * Bun.serve({
 *   routes: {
 *     "/auth/oidc/login": sso.login,
 *     "/auth/oidc/callback": sso.callback,
 *   },
 * });
 * ```
 *
 * @module
 */
export {
	OidcClient,
	type EndSessionOptions,
	type InitiatedLogin,
	type LoginResult,
	type LogoutRequest,
	type OidcClientOptions,
	type OidcIdentity,
	type PendingLogin,
	type ProviderMetadata,
	type PushedAuthorizationMode,
	type ReplayStore,
	type ResponseMode,
	type StartedLogin,
	type StartLoginOptions,
	type TokenEndpointAuthMethod,
	type TokenSet,
} from "./client.ts";
export { OidcError, type OidcErrorCode } from "./errors.ts";
export { createOidcHandlers, type CallbackResult, type OidcHandler, type OidcHandlerOptions, type OidcHandlers } from "./handlers.ts";
export type { Fetcher } from "./http.ts";
export {
	decodeJwt,
	importSigningKey,
	JwksCache,
	signJwt,
	SUPPORTED_ALGORITHMS,
	verifyJws,
	type ClientSigningKey,
	type JwsAlgorithm,
	type PublicJwk,
	type VerifiedJwt,
} from "./jwt.ts";
