import { beforeAll, describe, expect, it } from "bun:test";
import { createOidcHandlers, OidcClient, type LoginResult, type LogoutRequest, type OidcError, type OidcHandlerOptions } from "../src/oidc.ts";
import { CLIENT_ID, CLIENT_SECRET, FakeProvider, ISSUER, REDIRECT_URI, sign, signingKey, type SigningKey } from "./provider";

const SECRET = "a cookie sealing secret that is long enough";
let key: SigningKey;

beforeAll(async () => {
	key = await signingKey("ES256");
});

type Tenant = { tenant: string };

function setup(overrides: Partial<OidcHandlerOptions<Tenant>> = {}, redirectUri = REDIRECT_URI) {
	const provider = new FakeProvider([key]);
	const client = new OidcClient({
		issuer: ISSUER,
		clientId: CLIENT_ID,
		clientSecret: CLIENT_SECRET,
		redirectUri,
		fetch: provider.fetch,
	});
	const logins: Array<LoginResult & { returnTo: string }> = [];
	const logouts: LogoutRequest[] = [];
	const errors: OidcError[] = [];
	const contexts: string[] = [];
	const sso = createOidcHandlers<Tenant>({
		client,
		secret: SECRET,
		onLogin: (result, _request, context) => {
			logins.push(result);
			contexts.push(context.tenant);
			return new Response(null, {
				status: 303,
				headers: { location: result.returnTo },
			});
		},
		onError: (error) => {
			errors.push(error);
			return new Response(`failed: ${error.code}`, { status: 400 });
		},
		onLogout: (logout) => {
			logouts.push(logout);
		},
		...overrides,
	});
	const routes: Record<string, (request: Request, context: Tenant) => Promise<Response>> = {
		"GET /auth/oidc/login": sso.login,
		"GET /auth/oidc/callback": sso.callback,
		"POST /auth/oidc/logout": sso.logout,
	};
	const origin = new URL(redirectUri).origin;
	const request = async (path: string, init: RequestInit = {}) => {
		const req = new Request(new URL(path, origin), init);
		const handler = routes[`${req.method} ${new URL(req.url).pathname}`];
		return handler ? handler(req, { tenant: "main" }) : new Response("Not Found", { status: 404 });
	};
	return { provider, client, request, logins, logouts, errors, contexts };
}

function cookieOf(response: Response): {
	name: string;
	value: string;
	attributes: string;
} {
	const header = response.headers.get("set-cookie")!;
	const [pair, ...rest] = header.split("; ");
	const index = pair!.indexOf("=");
	return {
		name: pair!.slice(0, index),
		value: pair!.slice(index + 1),
		attributes: rest.join("; "),
	};
}

async function startLogin(request: (path: string, init?: RequestInit) => Promise<Response>, path = "/auth/oidc/login?returnTo=%2Finbox%3Ffolder%3Dsent") {
	const response = await request(path);
	expect(response.status).toBe(302);
	return {
		response,
		location: response.headers.get("location")!,
		cookie: cookieOf(response),
	};
}

function form(token: string): RequestInit {
	return {
		method: "POST",
		headers: { "content-type": "application/x-www-form-urlencoded" },
		body: new URLSearchParams({ logout_token: token }),
	};
}

describe("createOidcHandlers", () => {
	it("sends the browser to the provider with a sealed, host-only cookie", async () => {
		const { request } = setup();
		const { response, location, cookie } = await startLogin(request);
		expect(location.startsWith(`${ISSUER}/protocol/openid-connect/auth?`)).toBe(true);
		expect(response.headers.get("cache-control")).toBe("no-store");
		expect(cookie.name).toBe("__Host-oidc_login");
		expect(cookie.attributes).toBe("Path=/; Max-Age=600; HttpOnly; SameSite=Lax; Secure");
		expect(cookie.value).not.toContain(new URL(location).searchParams.get("state")!);
		expect(Buffer.from(cookie.value, "base64url").toString("latin1")).not.toContain("codeVerifier");
	});

	it("finishes the login, calls onLogin with the return path and context, and clears the cookie", async () => {
		const { request, provider, logins, contexts } = setup();
		const { location, cookie } = await startLogin(request);
		const callback = provider.authorize(location);
		const response = await request(callback.pathname + callback.search, {
			headers: { cookie: `other=1; ${cookie.name}=${cookie.value}` },
		});
		expect(response.status).toBe(303);
		expect(response.headers.get("location")).toBe("/inbox?folder=sent");
		expect(response.headers.get("referrer-policy")).toBe("no-referrer");
		expect(response.headers.get("cache-control")).toBe("no-store");
		expect(cookieOf(response)).toMatchObject({
			name: "__Host-oidc_login",
			value: "",
			attributes: expect.stringContaining("Max-Age=0"),
		});
		expect(logins).toHaveLength(1);
		expect(logins[0]!.identity).toMatchObject({
			subject: "user-123",
			issuer: ISSUER,
			sessionId: "session-1",
		});
		expect(logins[0]!.returnTo).toBe("/inbox?folder=sent");
		expect(contexts).toEqual(["main"]);
	});

	it("keeps the cookie of onLogin next to the cleared login cookie", async () => {
		const { request, provider } = setup({
			onLogin: () =>
				new Response(null, {
					status: 303,
					headers: {
						location: "/",
						"set-cookie": "session=abc; Path=/; HttpOnly; Secure",
					},
				}),
		});
		const { location, cookie } = await startLogin(request);
		const callback = provider.authorize(location);
		const response = await request(callback.pathname + callback.search, {
			headers: { cookie: `${cookie.name}=${cookie.value}` },
		});
		expect(response.headers.getSetCookie()).toEqual([
			"session=abc; Path=/; HttpOnly; Secure",
			"__Host-oidc_login=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure",
		]);
	});

	it("adds headers to an immutable redirect response from onLogin", async () => {
		const { request, provider } = setup({
			onLogin: () => Response.redirect("https://mail.example.com/inbox", 303),
		});
		const { location, cookie } = await startLogin(request);
		const callback = provider.authorize(location);
		const response = await request(callback.pathname + callback.search, {
			headers: { cookie: `${cookie.name}=${cookie.value}` },
		});
		expect(response.status).toBe(303);
		expect(response.headers.get("set-cookie")).toContain("Max-Age=0");
	});

	it("refuses a callback without the cookie, with a changed cookie or with a cookie of another login", async () => {
		const { request, provider, errors, logins } = setup();
		const first = await startLogin(request);
		const second = await startLogin(request);
		const callback = provider.authorize(first.location);
		const path = callback.pathname + callback.search;

		expect((await request(path)).status).toBe(400);
		const tampered = first.cookie.value.slice(0, -2) + (first.cookie.value.endsWith("AA") ? "BB" : "AA");
		expect(
			(
				await request(path, {
					headers: { cookie: `${first.cookie.name}=${tampered}` },
				})
			).status,
		).toBe(400);
		expect(
			(
				await request(path, {
					headers: { cookie: `${second.cookie.name}=${second.cookie.value}` },
				})
			).status,
		).toBe(400);
		expect(errors.map((error) => error.code)).toEqual(["login_expired", "login_expired", "invalid_callback"]);
		expect(logins).toHaveLength(0);
		expect(provider.tokenRequests).toHaveLength(0);
	});

	it("does not accept a cookie sealed under another name", async () => {
		const { request, provider, errors } = setup();
		const { location, cookie } = await startLogin(request);
		const callback = provider.authorize(location);
		const other = setup({ cookieName: "other_login" });
		const response = await other.request(callback.pathname + callback.search, {
			headers: { cookie: `__Host-other_login=${cookie.value}` },
		});
		expect(response.status).toBe(400);
		expect(other.errors[0]!.code).toBe("login_expired");
		expect(errors).toHaveLength(0);
	});

	for (const [returnTo, expected] of [
		["//evil.example.com/inbox", "/"],
		["/\\evil.example.com", "/"],
		["https://evil.example.com", "/"],
		["/inbox\r\nSet-Cookie: x=1", "/"],
		["/settings#security", "/settings#security"],
	] as const) {
		it(`turns the return path ${JSON.stringify(returnTo)} into ${expected}`, async () => {
			const { request, provider, logins } = setup();
			const { location, cookie } = await startLogin(request, `/auth/oidc/login?returnTo=${encodeURIComponent(returnTo)}`);
			const callback = provider.authorize(location);
			await request(callback.pathname + callback.search, {
				headers: { cookie: `${cookie.name}=${cookie.value}` },
			});
			expect(logins[0]!.returnTo).toBe(expected);
		});
	}

	it("uses a plain cookie name without Secure for a localhost redirect URI", async () => {
		const { request } = setup({}, "http://localhost:3000/auth/oidc/callback");
		const { cookie } = await startLogin(request);
		expect(cookie.name).toBe("oidc_login");
		expect(cookie.attributes).toBe("Path=/; Max-Age=600; HttpOnly; SameSite=Lax");
	});

	it("refuses a short secret and an unsafe cookie name when the handlers are created", () => {
		expect(() => setup({ secret: "short" })).toThrow("at least 32 bytes");
		expect(() => setup({ secret: new Uint8Array(31) })).toThrow("at least 32 bytes");
		for (const cookieName of ["a;b", "a=b", "a b", "__Host-x", ""]) {
			expect(() => setup({ cookieName })).toThrow("cookie name");
		}
	});

	it("refuses an oversized back-channel logout body, with or without a declared length", async () => {
		const { request, logouts } = setup();
		const huge = `logout_token=${"a".repeat(70 * 1024)}`;
		const declared = await request("/auth/oidc/logout", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: huge });
		expect(declared.status).toBe(400);
		expect(await declared.json()).toEqual({ error: "invalid_request", error_description: "The body is too large" });
		const stream = new ReadableStream<Uint8Array>({
			start(controller) {
				for (let index = 0; index < 80; index++) controller.enqueue(new Uint8Array(1024).fill(97));
				controller.close();
			},
		});
		const chunked = await request("/auth/oidc/logout", {
			method: "POST",
			headers: { "content-type": "application/x-www-form-urlencoded" },
			body: stream,
			duplex: "half",
		} as RequestInit);
		expect(chunked.status).toBe(400);
		expect((await chunked.json()).error_description).toBe("The body is too large");
		expect(logouts).toHaveLength(0);
	});

	it("answers 400 when the logout body was already read", async () => {
		const sso = createOidcHandlers({ client: setup().client, secret: SECRET, onLogin: () => new Response(), onLogout: () => undefined });
		const used = new Request("https://mail.example.com/auth/oidc/logout", {
			method: "POST",
			headers: { "content-type": "application/x-www-form-urlencoded" },
			body: "logout_token=x",
		});
		await used.text();
		expect((await sso.logout(used)).status).toBe(400);
	});

	it("answers 404 when the resolver has no client", async () => {
		const { request } = setup({ client: () => null });
		expect((await request("/auth/oidc/login")).status).toBe(404);
		expect((await request("/auth/oidc/callback")).status).toBe(404);
	});

	it("picks the client per request and passes the context to the resolver", async () => {
		const provider = new FakeProvider([key]);
		const tenants = new Map([
			[
				"a.example.com",
				new OidcClient({
					issuer: ISSUER,
					clientId: CLIENT_ID,
					redirectUri: "https://a.example.com/cb",
					fetch: provider.fetch,
				}),
			],
		]);
		const seen: string[] = [];
		const sso = createOidcHandlers<string>({
			client: (request, context) => {
				seen.push(context);
				return tenants.get(new URL(request.url).hostname) ?? null;
			},
			secret: SECRET,
			onLogin: () => new Response("ok"),
		});
		const known = await sso.login(new Request("https://a.example.com/login"), "first");
		expect(new URL(known.headers.get("location")!).searchParams.get("redirect_uri")).toBe("https://a.example.com/cb");
		expect((await sso.login(new Request("https://b.example.com/login"), "second")).status).toBe(404);
		expect(seen).toEqual(["first", "second"]);
	});

	it("works with only a Request", async () => {
		const provider = new FakeProvider([key]);
		const client = new OidcClient({
			issuer: ISSUER,
			clientId: CLIENT_ID,
			redirectUri: REDIRECT_URI,
			fetch: provider.fetch,
		});
		const sso = createOidcHandlers({
			client,
			secret: SECRET,
			onLogin: ({ returnTo }) => new Response(returnTo),
		});
		const started = await sso.login(new Request("https://mail.example.com/auth/oidc/login?returnTo=/inbox"));
		const cookie = cookieOf(started);
		const callback = provider.authorize(started.headers.get("location")!);
		const finished = await sso.callback(
			new Request(callback, {
				headers: { cookie: `${cookie.name}=${cookie.value}` },
			}),
		);
		expect(await finished.text()).toBe("/inbox");
	});

	it("works as Bun.serve route handlers", async () => {
		const provider = new FakeProvider([key]);
		const client = new OidcClient({
			issuer: ISSUER,
			clientId: CLIENT_ID,
			redirectUri: "http://127.0.0.1:4790/cb",
			fetch: provider.fetch,
		});
		const sso = createOidcHandlers({
			client,
			secret: SECRET,
			onLogin: ({ identity }) => new Response(identity.subject),
		});
		const server = Bun.serve({
			port: 4790,
			hostname: "127.0.0.1",
			routes: {
				"/login": { GET: (request) => sso.login(request) },
				"/cb": { GET: (request) => sso.callback(request) },
			},
		});
		try {
			const started = await fetch("http://127.0.0.1:4790/login", {
				redirect: "manual",
			});
			const cookie = cookieOf(started);
			const callback = provider.authorize(started.headers.get("location")!);
			const finished = await fetch(callback, {
				headers: { cookie: `${cookie.name}=${cookie.value}` },
			});
			expect(await finished.text()).toBe("user-123");
		} finally {
			await server.stop(true);
		}
	});

	it("verifies back-channel logout tokens and refuses replays", async () => {
		const { request, provider, logouts } = setup();
		const token = await sign(key, provider.logoutClaims(), {
			typ: "logout+jwt",
		});
		const accepted = await request("/auth/oidc/logout", form(token));
		expect(accepted.status).toBe(200);
		expect(accepted.headers.get("cache-control")).toBe("no-store");
		expect(logouts).toEqual([expect.objectContaining({ subject: "user-123", sessionId: "session-1" })]);
		const replayed = await request("/auth/oidc/logout", form(token));
		expect(replayed.status).toBe(400);
		expect(await replayed.json()).toEqual({
			error: "invalid_request",
			error_description: "The logout token was already used",
		});
		expect(logouts).toHaveLength(1);
	});

	it("refuses logout requests that are not forms or have no token, and reports failed logouts", async () => {
		const { request, provider } = setup({
			onLogout: () => {
				throw new Error("database down");
			},
		});
		expect(
			(
				await request("/auth/oidc/logout", {
					method: "POST",
					headers: { "content-type": "application/json" },
					body: "{}",
				})
			).status,
		).toBe(400);
		expect(
			(
				await request("/auth/oidc/logout", {
					method: "POST",
					headers: { "content-type": "application/x-www-form-urlencoded" },
					body: "a=b",
				})
			).status,
		).toBe(400);
		const failed = await request("/auth/oidc/logout", form(await sign(key, provider.logoutClaims())));
		expect(failed.status).toBe(400);
		expect(((await failed.json()) as { error: string }).error).toBe("server_error");
	});

	it("answers 404 on the logout route without onLogout", async () => {
		const { request } = setup({ onLogout: undefined });
		expect((await request("/auth/oidc/logout", { method: "POST" })).status).toBe(404);
	});

	it("shows a plain text error by default", async () => {
		const { request } = setup({ onError: undefined });
		const response = await request("/auth/oidc/callback?code=x&state=y");
		expect(response.status).toBe(400);
		expect(response.headers.get("content-type")).toBe("text/plain; charset=utf-8");
		expect(response.headers.get("x-content-type-options")).toBe("nosniff");
		expect(await response.text()).toBe("The sign-in expired or was started in another browser. Try again.");
	});
});
