import type { LoginResult, LogoutRequest, OidcClient, PendingLogin, StartLoginOptions } from "./client.ts";
import { OidcError } from "./errors.ts";
import { fromBase64Url, fromUtf8, isRecord, toBase64Url, utf8 } from "./encoding.ts";
import { readLimited, safeReturnTo } from "./http.ts";

/**
 * Options for {@link createOidcHandlers}.
 *
 * @template C - Whatever the framework passes along with the request, such as its context object.
 *   It is handed to every callback unchanged. Leave it out when you only have the `Request`.
 */
export interface OidcHandlerOptions<C = undefined> {
	/**
	 * The client to use, or a function that picks one for the request, for example per tenant.
	 * Return `null` when single sign-on is not available, and the request gets a 404.
	 */
	client: OidcClient | ((request: Request, context: C) => OidcClient | null | Promise<OidcClient | null>);
	/**
	 * Secret that seals the pending login cookie, at least 32 bytes. Keep it stable across restarts
	 * and the same on every server instance, or logins in progress fail.
	 */
	secret: string | Uint8Array;
	/** Name of the pending login cookie. It gets the `__Host-` prefix when the redirect URI uses https. Default: `oidc_login`. */
	cookieName?: string;
	/**
	 * Query parameter of the login route that names where to go after the login. Default: `returnTo`.
	 * A login started by the provider uses its `target_link_uri` instead, when it points to this site.
	 */
	returnToParam?: string;
	/** Extra authorization parameters for a login. A `login_hint` from a login the provider started is used when these set none. */
	loginOptions?: (request: Request, context: C) => StartLoginOptions | Promise<StartLoginOptions>;
	/**
	 * Called after a successful login. Create your session here and return the response, usually a
	 * redirect to `returnTo`. The pending login cookie is cleared on the response for you.
	 */
	onLogin: (result: CallbackResult, request: Request, context: C) => Response | Promise<Response>;
	/** Called when a login fails. Default: a plain text response with the error message. */
	onError?: (error: OidcError, request: Request, context: C) => Response | Promise<Response>;
	/** Called with a verified back-channel logout request. End the matching sessions here. Without it the logout handler answers 404. */
	onLogout?: (logout: LogoutRequest, request: Request, context: C) => void | Promise<void>;
}

/** What `onLogin` receives. */
export interface CallbackResult extends LoginResult {
	/** Where to go now, a path on this site. */
	returnTo: string;
	/**
	 * Every parameter of the callback. Sign in with Apple sends the user's name only here, as the unsigned JSON `user` parameter
	 * of the first login.
	 */
	callbackParams: URLSearchParams;
}

/** A handler that takes a Fetch API request and returns a response. */
export type OidcHandler<C = undefined> = (request: Request, ...context: C extends undefined ? [context?: C] : [context: C]) => Promise<Response>;

/** Route handlers returned by {@link createOidcHandlers}. */
export interface OidcHandlers<C = undefined> {
	/**
	 * Mount with GET. Sends the browser to the identity provider. When the provider can start logins itself, register this
	 * route as its `initiate_login_uri` and mount it with POST too.
	 */
	login: OidcHandler<C>;
	/**
	 * Mount on the path of the client's redirect URI, with GET, or with POST when the client uses the `form_post` response
	 * mode. Finishes the login and calls `onLogin`.
	 */
	callback: OidcHandler<C>;
	/** Mount with POST on the back-channel logout URI registered at the provider. Calls `onLogout`. */
	logout: OidcHandler<C>;
}

interface SealedLogin {
	p: PendingLogin;
	r: string;
}

const NO_STORE = { "cache-control": "no-store", pragma: "no-cache" };

function readCookie(request: Request, name: string): string | null {
	for (const part of (request.headers.get("cookie") ?? "").split(";")) {
		const index = part.indexOf("=");
		if (index > 0 && part.slice(0, index).trim() === name) {
			return part.slice(index + 1).trim();
		}
	}
	return null;
}

function cookieHeader(name: string, value: string, cookie: { secure: boolean; crossSite: boolean }, maxAge: number): string {
	const sameSite = cookie.crossSite ? "None; Secure" : `Lax${cookie.secure ? "; Secure" : ""}`;
	return `${name}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; SameSite=${sameSite}`;
}

async function formParams(request: Request): Promise<URLSearchParams | null> {
	const type = (request.headers.get("content-type") ?? "").split(";")[0]!.trim().toLowerCase();
	if (type !== "application/x-www-form-urlencoded" || Number(request.headers.get("content-length") ?? "0") > 64 * 1024) return null;
	try {
		const body = await readLimited(request.body, 64 * 1024);
		return body === null ? null : new URLSearchParams(body);
	} catch {
		return null;
	}
}

function secretBytes(secret: string | Uint8Array): Uint8Array<ArrayBuffer> {
	const material = typeof secret === "string" ? utf8(secret) : secret instanceof Uint8Array ? new Uint8Array(secret) : new Uint8Array(0);
	if (material.length < 32) {
		throw new OidcError("invalid_configuration", "The OIDC secret must be at least 32 bytes");
	}
	return material;
}

async function sealingKey(material: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
	const base = await crypto.subtle.importKey("raw", material, "HKDF", false, ["deriveKey"]);
	return crypto.subtle.deriveKey(
		{
			name: "HKDF",
			hash: "SHA-256",
			salt: new Uint8Array(32),
			info: utf8("@rabbit-company/oidc pending login"),
		},
		base,
		{ name: "AES-GCM", length: 256 },
		false,
		["encrypt", "decrypt"],
	);
}

async function seal(key: CryptoKey, name: string, value: SealedLogin): Promise<string> {
	const iv = crypto.getRandomValues(new Uint8Array(12));
	const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: utf8(name) }, key, utf8(JSON.stringify(value))));
	const out = new Uint8Array(iv.length + sealed.length);
	out.set(iv);
	out.set(sealed, iv.length);
	return toBase64Url(out);
}

async function unseal(key: CryptoKey, name: string, value: string): Promise<SealedLogin | null> {
	try {
		const bytes = fromBase64Url(value);
		if (bytes.length < 29) return null;
		const plain = await crypto.subtle.decrypt(
			{
				name: "AES-GCM",
				iv: bytes.subarray(0, 12),
				additionalData: utf8(name),
			},
			key,
			bytes.subarray(12),
		);
		const parsed: unknown = JSON.parse(fromUtf8(new Uint8Array(plain)));
		if (!isRecord(parsed) || !isRecord(parsed.p) || typeof parsed.r !== "string") return null;
		return parsed as unknown as SealedLogin;
	} catch {
		return null;
	}
}

function withHeaders(response: Response, headers: Record<string, string>, cookie: string): Response {
	const copy = new Response(response.body, response);
	for (const [name, value] of Object.entries(headers)) copy.headers.set(name, value);
	copy.headers.append("set-cookie", cookie);
	return copy;
}

function asOidcError(error: unknown): OidcError {
	return error instanceof OidcError
		? error
		: new OidcError("invalid_callback", "The sign-in could not be finished", {
				cause: error,
			});
}

/**
 * OpenID Connect login handlers for any framework built on the Fetch API, such as Bun.serve, Deno,
 * Cloudflare Workers, Hono, Elysia or `@rabbit-company/web`.
 *
 * - `login` sends the browser to the identity provider. A `returnTo` query parameter with a path
 *   on the same site is passed to `onLogin` afterwards.
 * - `callback` finishes the login and calls `onLogin`.
 * - `logout` verifies back-channel logout tokens and calls `onLogout`.
 *
 * The pending login is kept in an HttpOnly cookie sealed with AES-256-GCM, so no server storage is
 * needed.
 *
 * @example
 * ```ts
 * const sso = createOidcHandlers({
 *   client,
 *   secret: process.env.OIDC_COOKIE_SECRET!,
 *   onLogin: async ({ identity, returnTo }) => {
 *     const session = await sessions.create(identity.issuer, identity.subject, identity.sessionId);
 *     return new Response(null, { status: 303, headers: { location: returnTo, "set-cookie": session.cookie } });
 *   },
 *   onLogout: ({ sessionId, subject }) => sessions.endProviderSession(sessionId, subject),
 * });
 *
 * Bun.serve({
 *   routes: {
 *     "/auth/oidc/login": { GET: sso.login },
 *     "/auth/oidc/callback": { GET: sso.callback },
 *     "/auth/oidc/logout": { POST: sso.logout },
 *   },
 * });
 * ```
 */
export function createOidcHandlers<C = undefined>(options: OidcHandlerOptions<C>): OidcHandlers<C> {
	const baseName = options.cookieName ?? "oidc_login";
	if (!/^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$/u.test(baseName) || baseName.startsWith("__")) {
		throw new OidcError("invalid_configuration", "The cookie name may only contain token characters and must not start with __");
	}
	const returnToParam = options.returnToParam ?? "returnTo";
	const keyPromise = sealingKey(secretBytes(options.secret));
	keyPromise.catch(() => undefined);
	const onError =
		options.onError ??
		((error: OidcError) =>
			new Response(error.message, {
				status: error.code === "discovery_failed" ? 502 : 400,
				headers: {
					"content-type": "text/plain; charset=utf-8",
					"x-content-type-options": "nosniff",
					...NO_STORE,
				},
			}));

	const clientFor = async (request: Request, context: C): Promise<OidcClient | null> =>
		typeof options.client === "function" ? options.client(request, context) : options.client;
	const cookieFor = (client: OidcClient) => {
		const secure = new URL(client.redirectUri).protocol === "https:";
		return { name: secure ? `__Host-${baseName}` : baseName, secure, crossSite: client.responseMode === "form_post" };
	};
	const notFound = () =>
		new Response("Not Found", {
			status: 404,
			headers: { "content-type": "text/plain; charset=utf-8" },
		});

	const login = async (request: Request, context?: C): Promise<Response> => {
		const ctx = context as C;
		const client = await clientFor(request, ctx);
		if (!client) return notFound();
		try {
			const key = await keyPromise;
			let params = new URL(request.url).searchParams;
			if (request.method === "POST") {
				const form = await formParams(request);
				if (!form) throw new OidcError("invalid_request", "The login request must be a form of at most 64 KiB");
				params = form;
			}
			const initiated = params.has("iss") ? await client.readInitiatedLogin(params) : null;
			const chosen = options.loginOptions ? await options.loginOptions(request, ctx) : {};
			const loginOptions = initiated?.loginHint && chosen.loginHint === undefined ? { ...chosen, loginHint: initiated.loginHint } : chosen;
			const { url, pending } = await client.startLogin(loginOptions);
			const cookie = cookieFor(client);
			const value = await seal(key, cookie.name, {
				p: pending,
				r: initiated?.returnTo ?? safeReturnTo(params.get(returnToParam)),
			});
			return new Response(null, {
				status: request.method === "POST" ? 303 : 302,
				headers: {
					location: url,
					"set-cookie": cookieHeader(cookie.name, value, cookie, 600),
					"referrer-policy": "no-referrer",
					...NO_STORE,
				},
			});
		} catch (error) {
			return onError(asOidcError(error), request, ctx);
		}
	};

	const callback = async (request: Request, context?: C): Promise<Response> => {
		const ctx = context as C;
		const client = await clientFor(request, ctx);
		if (!client) return notFound();
		const cookie = cookieFor(client);
		const clear = cookieHeader(cookie.name, "", cookie, 0);
		const headers = { "referrer-policy": "no-referrer", ...NO_STORE };
		try {
			const key = await keyPromise;
			const raw = readCookie(request, cookie.name);
			const sealed = raw ? await unseal(key, cookie.name, raw) : null;
			if (!sealed) {
				throw new OidcError("login_expired", "The sign-in expired or was started in another browser. Try again.");
			}
			let params: URLSearchParams;
			if (client.responseMode === "form_post") {
				const form = request.method === "POST" ? await formParams(request) : null;
				if (!form) throw new OidcError("invalid_callback", "The identity provider must post its answer as a form of at most 64 KiB");
				params = form;
			} else {
				if (request.method !== "GET") throw new OidcError("invalid_callback", "The identity provider must send its answer in the query of a GET request");
				params = new URL(request.url).searchParams;
			}
			const result = await client.finishLogin(sealed.p, params);
			return withHeaders(await options.onLogin({ ...result, returnTo: safeReturnTo(sealed.r), callbackParams: params }, request, ctx), headers, clear);
		} catch (error) {
			return withHeaders(await onError(asOidcError(error), request, ctx), headers, clear);
		}
	};

	const logout = async (request: Request, context?: C): Promise<Response> => {
		const ctx = context as C;
		const onLogout = options.onLogout;
		const client = onLogout ? await clientFor(request, ctx) : null;
		if (!onLogout || !client) return notFound();
		const refuse = (error: string, description: string) =>
			new Response(JSON.stringify({ error, error_description: description }), {
				status: 400,
				headers: { "content-type": "application/json", ...NO_STORE },
			});
		const type = (request.headers.get("content-type") ?? "").split(";")[0]!.trim().toLowerCase();
		if (type !== "application/x-www-form-urlencoded") return refuse("invalid_request", "Expected a form body");
		if (Number(request.headers.get("content-length") ?? "0") > 64 * 1024) return refuse("invalid_request", "The body is too large");
		let body: string | null;
		try {
			body = await readLimited(request.body, 64 * 1024);
		} catch {
			return refuse("invalid_request", "The body could not be read");
		}
		if (body === null) return refuse("invalid_request", "The body is too large");
		const token = new URLSearchParams(body).get("logout_token");
		if (!token) return refuse("invalid_request", "The logout_token field is missing");
		let verified: LogoutRequest;
		try {
			verified = await client.verifyLogoutToken(token);
		} catch (error) {
			return refuse("invalid_request", asOidcError(error).message);
		}
		try {
			await onLogout(verified, request, ctx);
		} catch {
			return refuse("server_error", "The sessions could not be ended");
		}
		return new Response(null, { status: 200, headers: NO_STORE });
	};

	return { login, callback, logout } as OidcHandlers<C>;
}
