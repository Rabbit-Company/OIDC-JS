import { OidcError, type OidcErrorCode } from "./errors.ts";
import { equalText, isRecord, randomToken, sha256, toBase64Url, utf8 } from "./encoding.ts";
import { requestJson, safeReturnTo, secureUrl, type Fetcher } from "./http.ts";
import {
	importSigningKey,
	JwksCache,
	signWithKey,
	signWithSecret,
	SUPPORTED_ALGORITHMS,
	verifyJws,
	type ClientSigningKey,
	type JwsAlgorithm,
	type PublicJwk,
} from "./jwt.ts";

/** How the client proves its identity to the token, pushed authorization and revocation endpoints. */
export type TokenEndpointAuthMethod = "client_secret_basic" | "client_secret_post" | "client_secret_jwt" | "private_key_jwt" | "none";

/**
 * How the provider sends the browser back. `form_post` posts the answer to the redirect URI, which
 * Sign in with Apple needs when it is asked for name or email.
 */
export type ResponseMode = "query" | "form_post";

/**
 * When to send the authorization request to the provider first, as RFC 9126 describes, so its parameters
 * never pass through the browser.
 *
 * - `auto`: when the provider advertises it. When the provider refuses the pushed request and does not require it, the
 *   login goes on with a plain authorization request, unless the refusal is about the client's credentials.
 * - `always`: always, and fail when the provider does not support it.
 * - `never`: never, and fail when the provider requires it.
 */
export type PushedAuthorizationMode = "auto" | "always" | "never";

/**
 * Remembers which logout tokens were already used.
 *
 * The default keeps them in memory. Give your own store when several server processes receive
 * logout tokens, so a token used on one cannot be used again on another.
 */
export interface ReplayStore {
	/**
	 * Records a token id.
	 *
	 * @param key - A key that is unique for the token.
	 * @param expiresAt - When the record may be forgotten, in milliseconds since the epoch.
	 * @returns `true` when the key was not seen before, `false` when it was.
	 */
	use(key: string, expiresAt: number): boolean | Promise<boolean>;
}

/** Options for {@link OidcClient}. */
export interface OidcClientOptions {
	/** The issuer URL of the identity provider, such as `https://id.example.com/realms/main`. */
	issuer: string;
	/** The client id registered at the provider. */
	clientId: string;
	/**
	 * The client secret. Leave it out for a public client, which then relies on PKCE alone.
	 * A function is called for every request, for secrets that expire, such as the signed one of Sign in with Apple.
	 */
	clientSecret?: string | (() => string | Promise<string>);
	/**
	 * The private key for `private_key_jwt` client authentication, as a private JWK or a private `CryptoKey` with the
	 * `sign` usage. Register its public half, from {@link OidcClient.clientJwks}, at the provider.
	 */
	clientPrivateKey?: CryptoKey | JsonWebKey;
	/** The key id for the header of client assertions. Default: the `kid` of `clientPrivateKey` when it is a JWK. */
	clientKeyId?: string;
	/**
	 * The audience of client assertions. `issuer`, the default, follows the current advice of OpenID Connect and RFC 7523bis.
	 * Use `endpoint` for providers that expect the URL of the endpoint that is called, such as Okta and Microsoft Entra ID.
	 */
	clientAssertionAudience?: "issuer" | "endpoint";
	/** Whether to use pushed authorization requests. Default: `auto`. */
	pushedAuthorization?: PushedAuthorizationMode;
	/** How the provider sends the browser back. Default: `query`. */
	responseMode?: ResponseMode;
	/** The callback URL registered at the provider. It must use https, except on localhost. */
	redirectUri: string;
	/** Scopes to request. `openid` is always added. Default: `["openid", "email", "profile"]`. */
	scopes?: string[];
	/**
	 * How the client authenticates at the token endpoint.
	 * Default: `private_key_jwt` with `clientPrivateKey`, `client_secret_basic` with a secret unless the provider only
	 * supports `client_secret_post`, and `none` without either.
	 */
	tokenEndpointAuthMethod?: TokenEndpointAuthMethod;
	/** Token signature algorithms to accept. Default: those the provider advertises that this package supports, or `RS256`. */
	algorithms?: JwsAlgorithm[];
	/** Allowed clock difference with the provider, in seconds. Default: 60. */
	clockToleranceSeconds?: number;
	/** How long a started login can be finished, in seconds. Default: 600. */
	loginMaxAgeSeconds?: number;
	/** How long the discovery document and key set are cached, in seconds. Default: 600. */
	cacheSeconds?: number;
	/** Timeout for each request to the provider, in milliseconds. Default: 10000. */
	timeoutMs?: number;
	/** How old a logout token can be, in seconds. Default: 300. */
	logoutTokenMaxAgeSeconds?: number;
	/** Where used logout token ids are remembered. Default: an in-memory store. */
	replayStore?: ReplayStore;
	/**
	 * Whether {@link OidcClient.finishLogin} also reads the userinfo endpoint and adds its claims to the identity.
	 * Many providers put email, name and groups only there. Default: `true`, when the provider has a userinfo endpoint
	 * and returned an access token.
	 */
	fetchUserinfo?: boolean;
	/** The fetch function to use. Default: the global `fetch`. */
	fetch?: Fetcher;
}

/** The parts of a provider's discovery document this package uses. */
export interface ProviderMetadata {
	/** The provider's issuer identifier. It must equal the configured issuer. */
	issuer: string;
	/** Where the browser is sent to sign in. */
	authorization_endpoint: string;
	/** Where authorization codes and refresh tokens are exchanged for tokens. */
	token_endpoint: string;
	/** Where the provider's public signing keys are published. */
	jwks_uri: string;
	/** Where claims about the signed-in user can be read with an access token. */
	userinfo_endpoint?: string;
	/** Where the browser is sent to sign out at the provider. */
	end_session_endpoint?: string;
	/** Where tokens are revoked, as RFC 7009 describes. */
	revocation_endpoint?: string;
	/** Where authorization requests are pushed, as RFC 9126 describes. */
	pushed_authorization_request_endpoint?: string;
	/** Whether every client must use pushed authorization requests. */
	require_pushed_authorization_requests?: boolean;
	/** Response modes the provider supports, such as `query` and `form_post`. */
	response_modes_supported?: string[];
	/** Algorithms the provider accepts for client assertions. */
	token_endpoint_auth_signing_alg_values_supported?: string[];
	/** Algorithms the provider signs ID tokens with. */
	id_token_signing_alg_values_supported?: string[];
	/** Algorithms the provider signs userinfo answers with. */
	userinfo_signing_alg_values_supported?: string[];
	/** Client authentication methods the token endpoint supports. */
	token_endpoint_auth_methods_supported?: string[];
	/** PKCE methods the provider supports. */
	code_challenge_methods_supported?: string[];
	/** Whether the provider adds the `iss` parameter to its callbacks, as RFC 9207 describes. */
	authorization_response_iss_parameter_supported?: boolean;
	/** Whether the provider supports back-channel logout. */
	backchannel_logout_supported?: boolean;
	/** Whether back-channel logout tokens carry the `sid` claim. */
	backchannel_logout_session_supported?: boolean;
	/** Any other member of the discovery document. */
	[member: string]: unknown;
}

/**
 * What must be kept between starting and finishing a login.
 *
 * Store it where only the same browser can bring it back, such as a sealed cookie or a server-side
 * session. It holds the PKCE verifier, so it must stay secret.
 */
export interface PendingLogin {
	/** The `state` sent to the provider, which the callback must return. */
	state: string;
	/** The `nonce` sent to the provider, which the ID token must contain. */
	nonce: string;
	/** The PKCE code verifier. */
	codeVerifier: string;
	/** The issuer of the client that started the login. */
	issuer: string;
	/** The client id of the client that started the login. */
	clientId: string;
	/** The redirect URI of the client that started the login. */
	redirectUri: string;
	/** When the login was started, in milliseconds since the epoch. */
	createdAt: number;
	/** The `max_age` that was asked for, in seconds. */
	maxAgeSeconds?: number;
}

/** Options for {@link OidcClient.startLogin}. */
export interface StartLoginOptions {
	/** Scopes for this login only. `openid` is always added. */
	scopes?: string[];
	/** The `prompt` parameter, such as `login` or `select_account`. */
	prompt?: string;
	/** A hint about who is signing in, usually an email address. */
	loginHint?: string;
	/** Require the user to have authenticated at the provider within this many seconds. */
	maxAgeSeconds?: number;
	/** Requested authentication context class references. */
	acrValues?: string[];
	/** Preferred languages for the provider's pages. */
	uiLocales?: string[];
	/** Other authorization parameters. Parameters this package sets itself cannot be replaced. */
	extraParams?: Record<string, string>;
}

/** What a provider asked for when it started a login itself, from {@link OidcClient.readInitiatedLogin}. */
export interface InitiatedLogin {
	/** Who is signing in, from `login_hint`. */
	loginHint?: string;
	/** Where to go after the login, from `target_link_uri`, as a path on this site. Left out when it pointed elsewhere. */
	returnTo?: string;
}

/** The result of {@link OidcClient.startLogin}. */
export interface StartedLogin {
	/** Send the browser here. */
	url: string;
	/** Keep this until the callback arrives. */
	pending: PendingLogin;
}

/** Who signed in, read from a verified ID token and, after a login, the userinfo endpoint. */
export interface OidcIdentity {
	/** The issuer of the ID token. Together with `subject` it identifies the user. */
	issuer: string;
	/** The provider's stable id for the user. Link accounts by issuer and subject, not by email. */
	subject: string;
	/** The email address, from `email`. */
	email: string | null;
	/** Whether the provider says it verified the email address. */
	emailVerified: boolean;
	/** The full name, from `name`. */
	name: string | null;
	/** The username, from `preferred_username`. */
	preferredUsername: string | null;
	/** The provider's session id, used by back-channel logout. */
	sessionId: string | null;
	/** String entries of the `groups` claim. */
	groups: string[];
	/** When the user last authenticated at the provider, in milliseconds since the epoch, from `auth_time`. */
	authenticatedAt: number | null;
	/** The authentication context class reference, from `acr`. */
	acr: string | null;
	/** How the user authenticated, such as `pwd`, `otp` or `mfa`, from `amr`. */
	amr: string[];
	/** Every claim: those of the userinfo endpoint, overridden by those of the signed ID token. */
	claims: Record<string, unknown>;
	/** The claims of the userinfo endpoint, when it was read. */
	userinfo?: Record<string, unknown>;
}

/** Tokens returned by the token endpoint. */
export interface TokenSet {
	/** The ID token. Empty after a refresh that returned none. */
	idToken: string;
	/** The access token, for the userinfo endpoint or the provider's APIs. */
	accessToken?: string;
	/** The refresh token, when the provider issued one. */
	refreshToken?: string;
	/** The token type, normally `Bearer`. */
	tokenType?: string;
	/** When the access token expires, in milliseconds since the epoch. */
	expiresAt?: number;
	/** The scopes that were granted, when the provider said. */
	scope?: string;
}

/** The result of {@link OidcClient.finishLogin}. */
export interface LoginResult {
	/** Who signed in. */
	identity: OidcIdentity;
	/** The tokens the provider returned. */
	tokens: TokenSet;
}

/** A verified back-channel logout request. */
export interface LogoutRequest {
	/** The issuer of the logout token. */
	issuer: string;
	/** The user to sign out, when the provider named one. */
	subject: string | null;
	/** The provider session to end, when the provider named one. */
	sessionId: string | null;
	/** Every claim of the verified logout token. */
	claims: Record<string, unknown>;
}

/** Options for {@link OidcClient.endSessionUrl}. */
export interface EndSessionOptions {
	/** The ID token from the login, so the provider knows which session to end. */
	idTokenHint?: string;
	/** Where the provider sends the browser afterwards. It must be registered at the provider. */
	postLogoutRedirectUri?: string;
	/** A value the provider passes back to the post logout redirect URI. */
	state?: string;
}

const BACKCHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout";
const PROTECTED_PARAMS = new Set([
	"response_type",
	"client_id",
	"redirect_uri",
	"scope",
	"state",
	"nonce",
	"code_challenge",
	"code_challenge_method",
	"response_mode",
	"request",
	"request_uri",
	"max_age",
]);
const CALLBACK_PARAMS = ["state", "code", "iss", "error"];
const ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

class MemoryReplayStore implements ReplayStore {
	#seen = new Map<string, number>();

	use(key: string, expiresAt: number): boolean {
		const now = Date.now();
		if (this.#seen.size > 1000) {
			for (const [entry, until] of this.#seen) if (until <= now) this.#seen.delete(entry);
		}
		const until = this.#seen.get(key);
		if (until !== undefined && until > now) return false;
		if (this.#seen.size >= 10_000) this.#seen.delete(this.#seen.keys().next().value!);
		this.#seen.set(key, expiresAt);
		return true;
	}
}

function withoutTrailingSlash(value: string): string {
	return value.replace(/\/+$/u, "");
}

function scopeList(scopes: string[] | undefined, fallback: string[]): string {
	const list = scopes ?? fallback;
	for (const scope of list) {
		if (!/^[\x21\x23-\x5B\x5D-\x7E]+$/u.test(scope)) {
			throw new OidcError("invalid_configuration", `The scope ${JSON.stringify(scope)} is not valid`);
		}
	}
	return [...new Set(["openid", ...list])].join(" ");
}

function audienceOf(claims: Record<string, unknown>): string[] | null {
	if (typeof claims.aud === "string") return [claims.aud];
	if (Array.isArray(claims.aud) && claims.aud.length > 0 && claims.aud.every((entry) => typeof entry === "string")) return claims.aud as string[];
	return null;
}

function optionalString(value: unknown): string | null {
	return typeof value === "string" && value.length > 0 ? value : null;
}

function identityFrom(issuer: string, subject: string, claims: Record<string, unknown>): OidcIdentity {
	return {
		issuer,
		subject,
		email: optionalString(claims.email)?.trim() ?? null,
		emailVerified: claims.email_verified === true || claims.email_verified === "true",
		name: optionalString(claims.name),
		preferredUsername: optionalString(claims.preferred_username),
		sessionId: optionalString(claims.sid),
		groups: Array.isArray(claims.groups) ? claims.groups.filter((group): group is string => typeof group === "string") : [],
		authenticatedAt: typeof claims.auth_time === "number" && Number.isFinite(claims.auth_time) ? claims.auth_time * 1000 : null,
		acr: optionalString(claims.acr),
		amr: Array.isArray(claims.amr) ? claims.amr.filter((method): method is string => typeof method === "string") : [],
		claims,
	};
}

function duration(value: unknown, fallback: number, label: string, scale: number, positive = false): number {
	const result = value ?? fallback;
	if (typeof result !== "number" || !Number.isFinite(result) || result < 0 || (positive && result === 0)) {
		throw new OidcError("invalid_configuration", `${label} must be a finite number that is ${positive ? "above zero" : "not negative"}`);
	}
	return result * scale;
}

function formEncode(value: string): string {
	return new URLSearchParams({ v: value }).toString().slice(2);
}

/**
 * An OpenID Connect relying party for the authorization code flow with PKCE.
 *
 * It finds the provider's endpoints through discovery, builds the login URL, exchanges the code,
 * verifies ID tokens and back-channel logout tokens, and calls the userinfo endpoint. It stores no
 * sessions: what to keep between the login and the callback is returned as a {@link PendingLogin}.
 *
 * @example
 * ```ts
 * const client = new OidcClient({
 *   issuer: "https://id.example.com",
 *   clientId: "mail",
 *   clientSecret: process.env.OIDC_SECRET,
 *   redirectUri: "https://mail.example.com/auth/oidc/callback",
 * });
 *
 * const { url, pending } = await client.startLogin();
 * // keep pending, redirect to url, then on the callback:
 * const { identity } = await client.finishLogin(pending, request.url);
 * ```
 */
export class OidcClient {
	/** The configured issuer URL. */
	readonly issuer: string;
	/** The client id registered at the provider. */
	readonly clientId: string;
	/** The callback URL registered at the provider. */
	readonly redirectUri: string;
	/** How the provider sends the browser back. */
	readonly responseMode: ResponseMode;
	readonly #secret: string | (() => string | Promise<string>) | undefined;
	readonly #privateKey: CryptoKey | JsonWebKey | undefined;
	readonly #keyId: string | undefined;
	readonly #assertionAudience: "issuer" | "endpoint";
	readonly #pushed: PushedAuthorizationMode;
	#signer: Promise<ClientSigningKey> | null = null;
	readonly #scope: string;
	readonly #authMethod: TokenEndpointAuthMethod | undefined;
	readonly #algorithms: JwsAlgorithm[] | undefined;
	readonly #toleranceMs: number;
	readonly #loginMaxAgeMs: number;
	readonly #cacheMs: number;
	readonly #timeoutMs: number;
	readonly #logoutMaxAgeMs: number;
	readonly #replay: ReplayStore;
	readonly #fetch: Fetcher;
	readonly #fetchUserinfo: boolean;
	#metadata: {
		value: ProviderMetadata;
		expiresAt: number;
		keys: JwksCache;
	} | null = null;
	#loading: Promise<{ value: ProviderMetadata; keys: JwksCache }> | null = null;

	/**
	 * Creates a client for one provider and one client registration. Nothing is fetched until the first operation.
	 *
	 * @param options - The provider and client registration.
	 * @throws {OidcError} With code `invalid_configuration` when an option is not usable.
	 */
	constructor(options: OidcClientOptions) {
		const issuer = String(options.issuer ?? "").trim();
		const issuerUrl = secureUrl(issuer, "The issuer");
		if (issuerUrl.search || issuerUrl.hash || issuer.includes("?") || issuer.includes("#")) {
			throw new OidcError("invalid_configuration", "The issuer must not contain a query or a fragment");
		}
		this.issuer = issuer;
		if (typeof options.clientId !== "string" || options.clientId.length === 0) {
			throw new OidcError("invalid_configuration", "The client id is required");
		}
		this.clientId = options.clientId;
		this.redirectUri = secureUrl(options.redirectUri, "The redirect URI").href;
		if (new URL(this.redirectUri).hash) {
			throw new OidcError("invalid_configuration", "The redirect URI must not contain a fragment");
		}
		this.#secret = options.clientSecret || undefined;
		if (this.#secret !== undefined && typeof this.#secret !== "string" && typeof this.#secret !== "function") {
			throw new OidcError("invalid_configuration", "The client secret must be a string or a function");
		}
		this.#privateKey = options.clientPrivateKey;
		this.#keyId = options.clientKeyId;
		const method = options.tokenEndpointAuthMethod;
		if (method !== undefined && !["client_secret_basic", "client_secret_post", "client_secret_jwt", "private_key_jwt", "none"].includes(method)) {
			throw new OidcError("invalid_configuration", `Unknown token endpoint authentication method ${String(method)}`);
		}
		if (method?.startsWith("client_secret") && !this.#secret) {
			throw new OidcError("invalid_configuration", `${method} needs a client secret`);
		}
		if (method === "private_key_jwt" && !this.#privateKey) {
			throw new OidcError("invalid_configuration", "private_key_jwt needs clientPrivateKey");
		}
		if (this.#privateKey && method !== undefined && method !== "private_key_jwt") {
			throw new OidcError("invalid_configuration", "clientPrivateKey is only used with private_key_jwt");
		}
		if (method === "client_secret_jwt" && typeof this.#secret === "string" && utf8(this.#secret).length < 32) {
			throw new OidcError("invalid_configuration", "client_secret_jwt needs a client secret of at least 32 bytes");
		}
		this.#authMethod = method;
		this.#assertionAudience = options.clientAssertionAudience ?? "issuer";
		if (!["issuer", "endpoint"].includes(this.#assertionAudience)) {
			throw new OidcError("invalid_configuration", "clientAssertionAudience must be issuer or endpoint");
		}
		this.#pushed = options.pushedAuthorization ?? "auto";
		if (!["auto", "always", "never"].includes(this.#pushed)) {
			throw new OidcError("invalid_configuration", "pushedAuthorization must be auto, always or never");
		}
		this.responseMode = options.responseMode ?? "query";
		if (!["query", "form_post"].includes(this.responseMode)) {
			throw new OidcError("invalid_configuration", "responseMode must be query or form_post");
		}
		this.#scope = scopeList(options.scopes, ["email", "profile"]);
		if (options.algorithms) {
			const unknown = options.algorithms.filter((alg) => !SUPPORTED_ALGORITHMS.includes(alg));
			if (unknown.length > 0 || options.algorithms.length === 0) {
				throw new OidcError("invalid_configuration", `Unsupported token algorithms: ${unknown.join(", ") || "none given"}`);
			}
		}
		this.#algorithms = options.algorithms;
		this.#toleranceMs = duration(options.clockToleranceSeconds, 60, "clockToleranceSeconds", 1000);
		this.#loginMaxAgeMs = duration(options.loginMaxAgeSeconds, 600, "loginMaxAgeSeconds", 1000, true);
		this.#cacheMs = duration(options.cacheSeconds, 600, "cacheSeconds", 1000);
		this.#timeoutMs = duration(options.timeoutMs, 10_000, "timeoutMs", 1, true);
		this.#logoutMaxAgeMs = duration(options.logoutTokenMaxAgeSeconds, 300, "logoutTokenMaxAgeSeconds", 1000, true);
		this.#replay = options.replayStore ?? new MemoryReplayStore();
		this.#fetch = options.fetch ?? ((input, init) => fetch(input, init));
		this.#fetchUserinfo = options.fetchUserinfo ?? true;
	}

	async #discover(): Promise<{ value: ProviderMetadata; keys: JwksCache }> {
		const url = `${withoutTrailingSlash(this.issuer)}/.well-known/openid-configuration`;
		const { status, body } = await requestJson(
			this.#fetch,
			url,
			{ headers: { accept: "application/json" } },
			this.#timeoutMs,
			"discovery_failed",
			"discovery document",
		);
		if (status !== 200 || !body) {
			throw new OidcError("discovery_failed", "The identity provider's discovery document could not be loaded", { status });
		}
		for (const field of ["issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"]) {
			if (typeof body[field] !== "string") {
				throw new OidcError("discovery_failed", `The identity provider's discovery document has no ${field}`);
			}
		}
		const value = body as ProviderMetadata;
		if (withoutTrailingSlash(value.issuer) !== withoutTrailingSlash(this.issuer)) {
			throw new OidcError("discovery_failed", "The identity provider's discovery document names a different issuer");
		}
		const httpsOnly = new URL(this.issuer).protocol === "https:";
		for (const field of [
			"authorization_endpoint",
			"token_endpoint",
			"jwks_uri",
			"userinfo_endpoint",
			"end_session_endpoint",
			"revocation_endpoint",
			"pushed_authorization_request_endpoint",
		] as const) {
			if (value[field] !== undefined) {
				if (typeof value[field] !== "string") throw new OidcError("discovery_failed", `The identity provider's ${field} is not a URL`);
				secureUrl(value[field], `The identity provider's ${field}`, !httpsOnly);
			}
		}
		const keys = new JwksCache(value.jwks_uri, {
			fetch: this.#fetch,
			ttlMs: this.#cacheMs,
			timeoutMs: this.#timeoutMs,
		});
		this.#metadata = { value, keys, expiresAt: Date.now() + this.#cacheMs };
		return { value, keys };
	}

	async #provider(): Promise<{ value: ProviderMetadata; keys: JwksCache }> {
		if (this.#metadata && this.#metadata.expiresAt > Date.now()) {
			return this.#metadata;
		}
		this.#loading ??= this.#discover().finally(() => {
			this.#loading = null;
		});
		return this.#loading;
	}

	/**
	 * Loads the provider's discovery document, or returns the cached copy.
	 *
	 * Call it when saving the configuration to find mistakes early.
	 *
	 * @throws {OidcError} With code `discovery_failed` when the document cannot be loaded or does not fit the issuer.
	 */
	async metadata(): Promise<ProviderMetadata> {
		return (await this.#provider()).value;
	}

	/** Forgets the cached discovery document and key set. */
	clearCache(): void {
		this.#metadata?.keys.clear();
		this.#metadata = null;
	}

	#acceptedAlgorithms(metadata: ProviderMetadata): JwsAlgorithm[] {
		if (this.#algorithms) return this.#algorithms;
		const advertised = (metadata.id_token_signing_alg_values_supported ?? []).filter((alg): alg is JwsAlgorithm =>
			SUPPORTED_ALGORITHMS.includes(alg as JwsAlgorithm),
		);
		return advertised.length > 0 ? advertised : ["RS256"];
	}

	#tokenAuth(metadata: ProviderMetadata): TokenEndpointAuthMethod {
		if (this.#authMethod) return this.#authMethod;
		if (this.#privateKey) return "private_key_jwt";
		if (!this.#secret) return "none";
		const supported = metadata.token_endpoint_auth_methods_supported;
		if (Array.isArray(supported) && !supported.includes("client_secret_basic") && supported.includes("client_secret_post")) {
			return "client_secret_post";
		}
		return "client_secret_basic";
	}

	/**
	 * Starts a login.
	 *
	 * @param options - Extra authorization parameters for this login.
	 * @returns The URL to send the browser to, and the pending login to keep until the callback.
	 * @throws {OidcError} When discovery fails or an option is not usable.
	 */
	async startLogin(options: StartLoginOptions = {}): Promise<StartedLogin> {
		const { value: metadata } = await this.#provider();
		const methods = metadata.code_challenge_methods_supported;
		if (Array.isArray(methods) && !methods.includes("S256")) {
			throw new OidcError("invalid_configuration", "The identity provider does not support PKCE with S256");
		}
		const state = randomToken();
		const nonce = randomToken();
		const codeVerifier = randomToken(48);
		const url = new URL(metadata.authorization_endpoint);
		const params: Record<string, string> = {
			response_type: "code",
			client_id: this.clientId,
			redirect_uri: this.redirectUri,
			scope: options.scopes ? scopeList(options.scopes, []) : this.#scope,
			state,
			nonce,
			code_challenge: toBase64Url(await sha256(codeVerifier)),
			code_challenge_method: "S256",
		};
		if (this.responseMode === "form_post") {
			const modes = metadata.response_modes_supported;
			if (Array.isArray(modes) && !modes.includes("form_post")) {
				throw new OidcError("invalid_configuration", "The identity provider does not support the form_post response mode");
			}
			params.response_mode = "form_post";
		}
		if (options.prompt) params.prompt = options.prompt;
		if (options.loginHint) params.login_hint = options.loginHint;
		if (options.maxAgeSeconds !== undefined) {
			if (!Number.isInteger(options.maxAgeSeconds) || options.maxAgeSeconds < 0) {
				throw new OidcError("invalid_configuration", "maxAgeSeconds must be a whole number of seconds");
			}
			params.max_age = String(options.maxAgeSeconds);
		}
		if (options.acrValues?.length) params.acr_values = options.acrValues.join(" ");
		if (options.uiLocales?.length) params.ui_locales = options.uiLocales.join(" ");
		for (const [name, value] of Object.entries(options.extraParams ?? {})) {
			if (PROTECTED_PARAMS.has(name) || Object.hasOwn(params, name)) {
				throw new OidcError("invalid_configuration", `The authorization parameter ${name} cannot be replaced`);
			}
			params[name] = value;
		}
		const pushedEndpoint = metadata.pushed_authorization_request_endpoint;
		const required = metadata.require_pushed_authorization_requests === true;
		if (this.#pushed === "never" && required) {
			throw new OidcError("invalid_configuration", "The identity provider requires pushed authorization requests");
		}
		if (this.#pushed === "always" && !pushedEndpoint) {
			throw new OidcError("invalid_configuration", "The identity provider does not support pushed authorization requests");
		}
		let requestUri: string | null = null;
		if (pushedEndpoint && this.#pushed !== "never") {
			try {
				requestUri = await this.#pushAuthorization(metadata, pushedEndpoint, params);
			} catch (error) {
				const refused =
					error instanceof OidcError &&
					error.code === "authorization_request_failed" &&
					error.status !== undefined &&
					error.status !== 401 &&
					error.providerError !== "invalid_client";
				if (!refused || this.#pushed === "always" || required) throw error;
			}
		}
		if (requestUri) {
			url.searchParams.set("client_id", this.clientId);
			url.searchParams.set("request_uri", requestUri);
		} else {
			for (const [name, value] of Object.entries(params)) url.searchParams.set(name, value);
		}
		const pending: PendingLogin = {
			state,
			nonce,
			codeVerifier,
			issuer: this.issuer,
			clientId: this.clientId,
			redirectUri: this.redirectUri,
			createdAt: Date.now(),
		};
		if (options.maxAgeSeconds !== undefined) pending.maxAgeSeconds = options.maxAgeSeconds;
		return { url: url.href, pending };
	}

	/**
	 * Finishes a login from the provider's callback.
	 *
	 * It checks the state, the issuer parameter of RFC 9207 and the age of the pending login,
	 * exchanges the code with the PKCE verifier, and verifies the ID token.
	 *
	 * @param pending - The pending login returned by {@link startLogin}.
	 * @param callback - The full callback URL, or its query parameters.
	 * @returns Who signed in and the tokens.
	 * @throws {OidcError} When the callback, the token exchange or the ID token is not valid.
	 */
	async finishLogin(pending: PendingLogin, callback: string | URL | URLSearchParams): Promise<LoginResult> {
		const params =
			callback instanceof URLSearchParams ? callback : callback instanceof URL ? callback.searchParams : new URL(callback, this.redirectUri).searchParams;
		const { value: metadata, keys } = await this.#provider();
		for (const name of CALLBACK_PARAMS) {
			if (params.getAll(name).length > 1) {
				throw new OidcError("invalid_callback", `The callback repeats the ${name} parameter`);
			}
		}
		const iss = params.get("iss");
		if (iss !== null && iss !== metadata.issuer) {
			throw new OidcError("invalid_callback", "The callback came from a different identity provider");
		}
		if (iss === null && metadata.authorization_response_iss_parameter_supported === true) {
			throw new OidcError("invalid_callback", "The callback is missing the issuer parameter");
		}
		const state = params.get("state");
		if (!isRecord(pending) || typeof pending.state !== "string" || state === null || !equalText(state, pending.state)) {
			throw new OidcError("invalid_callback", "The callback does not belong to this login");
		}
		const error = params.get("error");
		if (error !== null) {
			const description = params.get("error_description") ?? undefined;
			throw new OidcError(
				"provider_error",
				error === "access_denied" ? "The sign-in was cancelled or refused" : `The identity provider could not sign you in (${error.slice(0, 64)})`,
				{
					providerError: error,
					...(description === undefined ? {} : { providerDescription: description }),
				},
			);
		}
		if (pending.issuer !== this.issuer || pending.clientId !== this.clientId || pending.redirectUri !== this.redirectUri) {
			throw new OidcError("invalid_callback", "The callback belongs to a login with another identity provider");
		}
		if (typeof pending.createdAt !== "number" || Date.now() - pending.createdAt > this.#loginMaxAgeMs || pending.createdAt > Date.now() + this.#toleranceMs) {
			throw new OidcError("login_expired", "The sign-in took too long. Try again.");
		}
		const code = params.get("code");
		if (!code) {
			throw new OidcError("invalid_callback", "The callback has no authorization code");
		}
		const tokens = await this.#tokenRequest(metadata, {
			grant_type: "authorization_code",
			code,
			redirect_uri: pending.redirectUri,
			code_verifier: pending.codeVerifier,
		});
		if (!tokens.idToken) {
			throw new OidcError("token_request_failed", "The identity provider did not return an ID token");
		}
		const identity = await this.#verifyIdToken(tokens.idToken, metadata, keys, {
			fromProvider: true,
			nonce: pending.nonce,
			...(pending.maxAgeSeconds === undefined ? {} : { maxAgeSeconds: pending.maxAgeSeconds }),
		});
		if (this.#fetchUserinfo && tokens.accessToken && metadata.userinfo_endpoint) {
			const userinfo = await this.#userinfo(metadata, keys, tokens.accessToken, identity.subject);
			const merged = identityFrom(metadata.issuer, identity.subject, { ...userinfo, ...identity.claims });
			return { identity: { ...merged, userinfo }, tokens: tokens as TokenSet };
		}
		return { identity, tokens: tokens as TokenSet };
	}

	async #clientSecret(): Promise<string> {
		const secret = typeof this.#secret === "function" ? await this.#secret() : this.#secret;
		if (typeof secret !== "string" || secret.length === 0) {
			throw new OidcError("invalid_configuration", "The client secret function did not return a secret");
		}
		return secret;
	}

	#clientKey(): Promise<ClientSigningKey> {
		if (!this.#privateKey) return Promise.reject(new OidcError("invalid_configuration", "No clientPrivateKey is configured"));
		this.#signer ??= importSigningKey(this.#privateKey, this.#keyId);
		this.#signer.catch(() => {
			this.#signer = null;
		});
		return this.#signer;
	}

	/**
	 * Returns the public half of `clientPrivateKey` as a JSON Web Key Set, to register at the provider or to serve as the
	 * client's `jwks_uri`.
	 *
	 * @throws {OidcError} With code `invalid_configuration` when no key is configured, or when it is a non-extractable `CryptoKey`.
	 */
	async clientJwks(): Promise<{ keys: PublicJwk[] }> {
		const signer = await this.#clientKey();
		if (!signer.publicJwk) {
			throw new OidcError("invalid_configuration", "The public key cannot be read from a non-extractable CryptoKey. Pass a JWK or an extractable key");
		}
		return { keys: [signer.publicJwk] };
	}

	async #assertion(metadata: ProviderMetadata, endpoint: string, method: "client_secret_jwt" | "private_key_jwt"): Promise<string> {
		const issuedAt = Math.floor(Date.now() / 1000);
		const claims = {
			iss: this.clientId,
			sub: this.clientId,
			aud: this.#assertionAudience === "endpoint" ? endpoint : metadata.issuer,
			jti: randomToken(),
			iat: issuedAt,
			exp: issuedAt + 60,
		};
		const advertised = metadata.token_endpoint_auth_signing_alg_values_supported;
		const allowed = (alg: string) => !Array.isArray(advertised) || advertised.some((entry) => entry === alg || (alg === "EdDSA" && entry === "Ed25519"));
		if (method === "client_secret_jwt") {
			if (!allowed("HS256")) throw new OidcError("invalid_configuration", "The identity provider does not accept HS256 client assertions");
			return signWithSecret(claims, await this.#clientSecret());
		}
		const signer = await this.#clientKey();
		if (!allowed(signer.alg)) throw new OidcError("invalid_configuration", `The identity provider does not accept ${signer.alg} client assertions`);
		return signWithKey(claims, signer);
	}

	async #clientRequest(
		metadata: ProviderMetadata,
		endpoint: string,
		fields: Record<string, string>,
		code: OidcErrorCode,
		what: string,
	): Promise<{ status: number; body: Record<string, unknown> | null }> {
		const body = new URLSearchParams(fields);
		const headers: Record<string, string> = {
			"content-type": "application/x-www-form-urlencoded",
			accept: "application/json",
		};
		const method = this.#tokenAuth(metadata);
		if (method === "client_secret_basic") {
			headers.authorization = `Basic ${btoa(`${formEncode(this.clientId)}:${formEncode(await this.#clientSecret())}`)}`;
		} else {
			body.set("client_id", this.clientId);
			if (method === "client_secret_post") body.set("client_secret", await this.#clientSecret());
			if (method === "client_secret_jwt" || method === "private_key_jwt") {
				body.set("client_assertion_type", ASSERTION_TYPE);
				body.set("client_assertion", await this.#assertion(metadata, endpoint, method));
			}
		}
		const { status, body: answer } = await requestJson(this.#fetch, endpoint, { method: "POST", headers, body }, this.#timeoutMs, code, what);
		return { status, body: answer };
	}

	#refused(code: OidcErrorCode, what: string, status: number, answer: Record<string, unknown> | null): OidcError {
		const providerError = typeof answer?.error === "string" ? answer.error : undefined;
		const providerDescription = typeof answer?.error_description === "string" ? answer.error_description : undefined;
		return new OidcError(code, `The identity provider refused the ${what}${providerError ? ` (${providerError.slice(0, 64)})` : ""}`, {
			status,
			...(providerError === undefined ? {} : { providerError }),
			...(providerDescription === undefined ? {} : { providerDescription }),
		});
	}

	async #pushAuthorization(metadata: ProviderMetadata, endpoint: string, params: Record<string, string>): Promise<string> {
		const { status, body } = await this.#clientRequest(metadata, endpoint, params, "authorization_request_failed", "pushed authorization request endpoint");
		if ((status !== 201 && status !== 200) || !body) {
			throw this.#refused("authorization_request_failed", "pushed authorization request", status, body);
		}
		if (typeof body.request_uri !== "string" || body.request_uri.length === 0 || body.request_uri.length > 2048) {
			throw new OidcError("authorization_request_failed", "The identity provider answered the pushed authorization request without a request_uri");
		}
		return body.request_uri;
	}

	async #tokenRequest(metadata: ProviderMetadata, fields: Record<string, string>): Promise<Partial<TokenSet>> {
		const { status, body: answer } = await this.#clientRequest(metadata, metadata.token_endpoint, fields, "token_request_failed", "token endpoint");
		if (status !== 200 || !answer) {
			throw this.#refused("token_request_failed", "token request", status, answer);
		}
		if (answer.token_type !== undefined && (typeof answer.token_type !== "string" || answer.token_type.toLowerCase() !== "bearer")) {
			throw new OidcError("token_request_failed", "The identity provider returned an unsupported token type");
		}
		const tokens: Partial<TokenSet> = {};
		if (typeof answer.id_token === "string") tokens.idToken = answer.id_token;
		if (typeof answer.access_token === "string") tokens.accessToken = answer.access_token;
		if (typeof answer.refresh_token === "string") tokens.refreshToken = answer.refresh_token;
		if (typeof answer.token_type === "string") tokens.tokenType = answer.token_type;
		if (typeof answer.scope === "string") tokens.scope = answer.scope;
		if (typeof answer.expires_in === "number" && Number.isFinite(answer.expires_in) && answer.expires_in > 0) {
			tokens.expiresAt = Date.now() + answer.expires_in * 1000;
		}
		return tokens;
	}

	#checkCommonClaims(claims: Record<string, unknown>, metadata: ProviderMetadata, what: string): void {
		const now = Date.now();
		if (claims.iss !== metadata.issuer) {
			throw new OidcError("invalid_token", `The ${what} was issued by a different identity provider`);
		}
		const audience = audienceOf(claims);
		if (!audience || !audience.includes(this.clientId)) {
			throw new OidcError("invalid_token", `The ${what} was issued for a different client`);
		}
		if (claims.azp !== undefined && claims.azp !== this.clientId) {
			throw new OidcError("invalid_token", `The ${what} was issued for a different client`);
		}
		if (audience.length > 1 && claims.azp === undefined) {
			throw new OidcError("invalid_token", `The ${what} names several audiences but no authorized party`);
		}
		if (typeof claims.iat !== "number" || !Number.isFinite(claims.iat)) {
			throw new OidcError("invalid_token", `The ${what} has no issue time`);
		}
		if (claims.iat * 1000 > now + this.#toleranceMs) {
			throw new OidcError("invalid_token", `The ${what} was issued in the future`);
		}
		if (claims.nbf !== undefined && (typeof claims.nbf !== "number" || claims.nbf * 1000 > now + this.#toleranceMs)) {
			throw new OidcError("invalid_token", `The ${what} is not valid yet`);
		}
	}

	async #verifyIdToken(
		token: string,
		metadata: ProviderMetadata,
		keys: JwksCache,
		options: { nonce?: string; maxAgeSeconds?: number; subject?: string; fromProvider?: boolean },
	): Promise<OidcIdentity> {
		const { header, payload: claims } = await verifyJws(token, keys, this.#acceptedAlgorithms(metadata), { fromProvider: options.fromProvider === true });
		if (typeof header.typ === "string" && header.typ.toLowerCase().replace(/^application\//u, "") !== "jwt") {
			throw new OidcError("invalid_token", "The token is not an ID token");
		}
		if (claims.events !== undefined) {
			throw new OidcError("invalid_token", "The token is not an ID token");
		}
		this.#checkCommonClaims(claims, metadata, "ID token");
		if (typeof claims.exp !== "number" || claims.exp * 1000 <= Date.now() - this.#toleranceMs) {
			throw new OidcError("invalid_token", "The ID token has expired");
		}
		const subject = optionalString(claims.sub);
		if (!subject || subject.length > 255) {
			throw new OidcError("invalid_token", "The ID token has no valid subject");
		}
		if (options.subject !== undefined && subject !== options.subject) {
			throw new OidcError("invalid_token", "The ID token is for a different user");
		}
		if (options.nonce !== undefined) {
			if (typeof claims.nonce !== "string" || !equalText(claims.nonce, options.nonce)) {
				throw new OidcError("invalid_token", "The ID token does not belong to this login");
			}
		}
		if (options.maxAgeSeconds !== undefined) {
			if (typeof claims.auth_time !== "number" || claims.auth_time * 1000 < Date.now() - options.maxAgeSeconds * 1000 - this.#toleranceMs) {
				throw new OidcError("invalid_token", "The identity provider did not sign you in recently enough");
			}
		}
		return identityFrom(metadata.issuer, subject, claims);
	}

	/**
	 * Verifies an ID token on its own.
	 *
	 * {@link finishLogin} already does this. Use it for ID tokens that reach your server another way.
	 *
	 * @param token - The ID token.
	 * @param options - The nonce to expect, the maximum authentication age, or the subject to expect.
	 * @returns Who the token identifies.
	 * @throws {OidcError} With code `invalid_token` when the token is not valid.
	 */
	async verifyIdToken(token: string, options: { nonce?: string; maxAgeSeconds?: number; subject?: string } = {}): Promise<OidcIdentity> {
		const { value, keys } = await this.#provider();
		return this.#verifyIdToken(token, value, keys, { ...options, fromProvider: false });
	}

	/**
	 * Verifies a back-channel logout token, as sent by the provider in the `logout_token` form field.
	 *
	 * Each token is accepted once. End the sessions with the returned session id, or every session
	 * of the subject when there is no session id.
	 *
	 * @param token - The logout token.
	 * @returns Which user or session to sign out.
	 * @throws {OidcError} With code `invalid_token` or `replayed_token` when the token must be refused.
	 */
	async verifyLogoutToken(token: string): Promise<LogoutRequest> {
		const { value: metadata, keys } = await this.#provider();
		const { header, payload: claims } = await verifyJws(token, keys, this.#acceptedAlgorithms(metadata));
		if (typeof header.typ === "string" && !["jwt", "logout+jwt"].includes(header.typ.toLowerCase().replace(/^application\//u, ""))) {
			throw new OidcError("invalid_token", "The token is not a logout token");
		}
		this.#checkCommonClaims(claims, metadata, "logout token");
		const now = Date.now();
		if (now - (claims.iat as number) * 1000 > this.#logoutMaxAgeMs + this.#toleranceMs) {
			throw new OidcError("invalid_token", "The logout token is too old");
		}
		if (claims.exp !== undefined && (typeof claims.exp !== "number" || claims.exp * 1000 <= now - this.#toleranceMs)) {
			throw new OidcError("invalid_token", "The logout token has expired");
		}
		if (!isRecord(claims.events) || !isRecord(claims.events[BACKCHANNEL_LOGOUT_EVENT])) {
			throw new OidcError("invalid_token", "The token is not a logout token");
		}
		if (claims.nonce !== undefined) {
			throw new OidcError("invalid_token", "The logout token must not contain a nonce");
		}
		const subject = optionalString(claims.sub);
		const sessionId = optionalString(claims.sid);
		if (!subject && !sessionId) {
			throw new OidcError("invalid_token", "The logout token names neither a user nor a session");
		}
		const jti = optionalString(claims.jti);
		if (!jti) {
			throw new OidcError("invalid_token", "The logout token has no id");
		}
		const expiresAt =
			Math.max((claims.iat as number) * 1000 + this.#logoutMaxAgeMs, typeof claims.exp === "number" ? claims.exp * 1000 : 0) + this.#toleranceMs;
		if (!(await this.#replay.use(`${metadata.issuer} ${jti}`, expiresAt))) {
			throw new OidcError("replayed_token", "The logout token was already used");
		}
		return { issuer: metadata.issuer, subject, sessionId, claims };
	}

	/**
	 * Gets a fresh token set with a refresh token.
	 *
	 * A new ID token in the answer is verified and must be for the same user.
	 *
	 * @param refreshToken - The refresh token.
	 * @param subject - The subject of the original login.
	 * @returns The new tokens. `idToken` is empty when the provider did not send a new one.
	 * @throws {OidcError} When the provider refuses or the new ID token is not valid.
	 */
	async refresh(refreshToken: string, subject: string): Promise<TokenSet> {
		const { value: metadata, keys } = await this.#provider();
		const tokens = await this.#tokenRequest(metadata, {
			grant_type: "refresh_token",
			refresh_token: refreshToken,
		});
		if (tokens.idToken) {
			await this.#verifyIdToken(tokens.idToken, metadata, keys, { subject, fromProvider: true });
		}
		return { idToken: "", ...tokens };
	}

	/**
	 * Calls the userinfo endpoint.
	 *
	 * @param accessToken - The access token from the login.
	 * @param subject - The subject of the ID token. The answer must be for the same user.
	 * @returns The claims from the endpoint.
	 * @throws {OidcError} With code `userinfo_failed` when the provider has no such endpoint, refuses, or answers for another user.
	 */
	async userinfo(accessToken: string, subject: string): Promise<Record<string, unknown>> {
		const { value: metadata, keys } = await this.#provider();
		return this.#userinfo(metadata, keys, accessToken, subject);
	}

	async #userinfo(metadata: ProviderMetadata, keys: JwksCache, accessToken: string, subject: string): Promise<Record<string, unknown>> {
		if (!metadata.userinfo_endpoint) {
			throw new OidcError("userinfo_failed", "The identity provider has no userinfo endpoint");
		}
		const { status, body, contentType, text } = await requestJson(
			this.#fetch,
			metadata.userinfo_endpoint,
			{ headers: { authorization: `Bearer ${accessToken}`, accept: "application/json, application/jwt" } },
			this.#timeoutMs,
			"userinfo_failed",
			"userinfo endpoint",
		);
		let claims = body;
		if (status === 200 && contentType === "application/jwt") {
			const advertised = (metadata.userinfo_signing_alg_values_supported ?? []).filter((alg): alg is JwsAlgorithm =>
				SUPPORTED_ALGORITHMS.includes(alg as JwsAlgorithm),
			);
			let verified: Record<string, unknown>;
			try {
				verified = (await verifyJws(text.trim(), keys, advertised.length > 0 ? advertised : this.#acceptedAlgorithms(metadata), { fromProvider: true }))
					.payload;
			} catch (error) {
				throw new OidcError("userinfo_failed", "The signed userinfo answer is not valid", { cause: error });
			}
			const audience = audienceOf(verified);
			if (verified.iss !== metadata.issuer || !audience || !audience.includes(this.clientId)) {
				throw new OidcError("userinfo_failed", "The signed userinfo answer was issued by another provider or for another client");
			}
			claims = verified;
		}
		if (status !== 200 || !claims) {
			throw new OidcError("userinfo_failed", "The identity provider refused the userinfo request", { status });
		}
		if (claims.sub !== subject) {
			throw new OidcError("userinfo_failed", "The userinfo answer is for a different user");
		}
		return claims;
	}

	/**
	 * Builds the provider's logout URL for RP-initiated logout.
	 *
	 * @param options - The ID token hint and where to return afterwards.
	 * @returns The URL, or `null` when the provider has no end session endpoint.
	 */
	/**
	 * Revokes a token at the provider, as RFC 7009 describes. Revoking a refresh token usually ends the
	 * access tokens issued with it too.
	 *
	 * @param token - The access or refresh token.
	 * @param tokenTypeHint - Which kind of token it is, to speed up the lookup.
	 * @throws {OidcError} With code `revocation_failed` when the provider has no revocation endpoint or refuses.
	 */
	async revoke(token: string, tokenTypeHint?: "access_token" | "refresh_token"): Promise<void> {
		const { value: metadata } = await this.#provider();
		if (typeof token !== "string" || token.length === 0) {
			throw new OidcError("revocation_failed", "There is no token to revoke");
		}
		if (!metadata.revocation_endpoint) {
			throw new OidcError("revocation_failed", "The identity provider has no revocation endpoint");
		}
		const fields: Record<string, string> = { token };
		if (tokenTypeHint) fields.token_type_hint = tokenTypeHint;
		const { status, body } = await this.#clientRequest(metadata, metadata.revocation_endpoint, fields, "revocation_failed", "revocation endpoint");
		if (status !== 200 && status !== 204) {
			throw this.#refused("revocation_failed", "revocation", status, body);
		}
	}

	/**
	 * Reads a login that the provider or another party started, as OpenID Connect Core section 4 describes.
	 *
	 * Serve it at the URL registered at the provider as `initiate_login_uri`, then call {@link startLogin} with the
	 * returned `loginHint`. The `iss` parameter must name this client's provider, and `target_link_uri` is kept only
	 * when it points to the origin of the redirect URI, so the request cannot send the user to another site.
	 *
	 * @param input - The query or form parameters of the request.
	 * @throws {OidcError} With code `invalid_request` when `iss` is missing, repeated or names another provider.
	 */
	async readInitiatedLogin(input: string | URL | URLSearchParams): Promise<InitiatedLogin> {
		const params = input instanceof URLSearchParams ? input : input instanceof URL ? input.searchParams : new URL(input, this.redirectUri).searchParams;
		for (const name of ["iss", "login_hint", "target_link_uri"]) {
			if (params.getAll(name).length > 1) throw new OidcError("invalid_request", `The login request repeats the ${name} parameter`);
		}
		const iss = params.get("iss");
		if (!iss) throw new OidcError("invalid_request", "The login request does not name an identity provider");
		const { value: metadata } = await this.#provider();
		if (iss !== metadata.issuer) throw new OidcError("invalid_request", "The login request names an identity provider this client does not use");
		const result: InitiatedLogin = {};
		const hint = params.get("login_hint");
		if (hint && hint.length <= 1024 && !/[\u0000-\u001f\u007f]/u.test(hint)) result.loginHint = hint;
		const target = params.get("target_link_uri");
		if (target && target.length <= 2048) {
			let path: string | null = null;
			if (target.startsWith("/")) path = target;
			else {
				try {
					const url = new URL(target);
					if (url.origin === new URL(this.redirectUri).origin && !url.username && !url.password) path = `${url.pathname}${url.search}${url.hash}`;
				} catch {
					path = null;
				}
			}
			if (path !== null && safeReturnTo(path) === path) result.returnTo = path;
		}
		return result;
	}

	/**
	 * Builds the URL that signs the user out at the provider, as OpenID Connect RP-Initiated Logout describes.
	 *
	 * @param options - The ID token hint, where to go afterwards and a state value.
	 * @returns The URL to send the browser to, or `null` when the provider has no end session endpoint.
	 * @throws {OidcError} With code `invalid_configuration` when the post logout redirect URI is not usable.
	 */
	async endSessionUrl(options: EndSessionOptions = {}): Promise<string | null> {
		const { value: metadata } = await this.#provider();
		if (!metadata.end_session_endpoint) return null;
		const url = new URL(metadata.end_session_endpoint);
		url.searchParams.set("client_id", this.clientId);
		if (options.idTokenHint) url.searchParams.set("id_token_hint", options.idTokenHint);
		if (options.postLogoutRedirectUri)
			url.searchParams.set("post_logout_redirect_uri", secureUrl(options.postLogoutRedirectUri, "The post logout redirect URI").href);
		if (options.state) url.searchParams.set("state", options.state);
		return url.href;
	}
}
