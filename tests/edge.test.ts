import { beforeAll, describe, expect, it } from "bun:test";
import { createOidcHandlers, decodeJwt, OidcClient, OidcError, type OidcClientOptions } from "../src/oidc.ts";
import { CLIENT_ID, CLIENT_SECRET, FakeProvider, ISSUER, REDIRECT_URI, now, sign, signingKey, type SigningKey } from "./provider";

let rs256: SigningKey;
let es256: SigningKey;

beforeAll(async () => {
	[rs256, es256] = await Promise.all([signingKey("RS256"), signingKey("ES256")]);
});

function setup(keys: SigningKey[] = [rs256], metadata: Record<string, unknown> = {}, options: Partial<OidcClientOptions> = {}) {
	const provider = new FakeProvider(keys, metadata);
	const client = new OidcClient({
		issuer: ISSUER,
		clientId: CLIENT_ID,
		clientSecret: CLIENT_SECRET,
		redirectUri: REDIRECT_URI,
		fetch: provider.fetch,
		...options,
	});
	return { provider, client };
}

async function login(client: OidcClient, provider: FakeProvider) {
	const { url, pending } = await client.startLogin();
	return client.finishLogin(pending, provider.authorize(url));
}

async function failure(promise: Promise<unknown>): Promise<OidcError> {
	try {
		await promise;
	} catch (error) {
		if (!(error instanceof OidcError)) throw new Error(`Expected an OidcError, got ${String(error)}`);
		return error;
	}
	throw new Error("Expected the operation to fail");
}

function random(max: number): number {
	return crypto.getRandomValues(new Uint32Array(1))[0]! % max;
}

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.";

function mutate(token: string): string {
	const chars = [...token];
	const kind = random(4);
	const index = random(chars.length);
	if (kind === 0) chars[index] = ALPHABET[(ALPHABET.indexOf(chars[index]!) + 1 + random(ALPHABET.length - 1)) % ALPHABET.length]!;
	if (kind === 1) chars.splice(index, 1);
	if (kind === 2) chars.splice(index, 0, ALPHABET[random(ALPHABET.length)]!);
	if (kind === 3) return chars.slice(0, index).join("");
	return chars.join("");
}

describe("userinfo during login", () => {
	it("adds claims that only the userinfo endpoint has, while the ID token wins on overlap", async () => {
		const { client, provider } = setup();
		provider.claims = { email: undefined, email_verified: undefined, groups: undefined, name: "From ID Token" };
		provider.userinfoResponse = { sub: "user-123", email: "ana@example.com", email_verified: true, groups: ["mail-admins"], name: "From Userinfo" };
		const { identity } = await login(client, provider);
		expect(identity.email).toBe("ana@example.com");
		expect(identity.emailVerified).toBe(true);
		expect(identity.groups).toEqual(["mail-admins"]);
		expect(identity.name).toBe("From ID Token");
		expect(identity.userinfo).toEqual(provider.userinfoResponse);
		expect(identity.claims.iss).toBe(ISSUER);
	});

	it("fails the login when userinfo answers for another user", async () => {
		const { client, provider } = setup();
		provider.userinfoResponse = { sub: "attacker", email: "admin@example.com" };
		expect((await failure(login(client, provider))).code).toBe("userinfo_failed");
	});

	it("skips userinfo when turned off, without an access token, or without an endpoint", async () => {
		for (const [options, metadata, answer] of [
			[{ fetchUserinfo: false }, {}, undefined],
			[{}, { userinfo_endpoint: undefined }, undefined],
			[{}, {}, "no access token"],
		] as const) {
			const { client, provider } = setup([rs256], metadata, options);
			if (answer) {
				provider.tokenResponse = async () => ({ status: 200, body: { token_type: "Bearer", id_token: await sign(rs256, provider.idClaims(provider.nonce)) } });
			}
			const { identity } = await login(client, provider);
			expect(identity.userinfo).toBeUndefined();
			expect(provider.requests.some((path) => path.endsWith("/userinfo"))).toBe(false);
		}
	});

	it("accepts signed userinfo and refuses it for another client or with a bad signature", async () => {
		const signedFetch =
			(provider: FakeProvider, claims: Record<string, unknown>, key = rs256) =>
			async (input: string | URL | Request, init?: RequestInit) => {
				const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
				if (url.endsWith("/userinfo")) return new Response(await sign(key, claims), { headers: { "content-type": "application/jwt" } });
				return provider.fetch(input, init);
			};
		const provider = new FakeProvider([rs256]);
		const good = new OidcClient({
			issuer: ISSUER,
			clientId: CLIENT_ID,
			redirectUri: REDIRECT_URI,
			fetch: signedFetch(provider, { iss: ISSUER, aud: CLIENT_ID, sub: "user-123", email: "signed@example.com" }),
		});
		expect(await good.userinfo("token", "user-123")).toMatchObject({ email: "signed@example.com" });

		const otherClient = new OidcClient({
			issuer: ISSUER,
			clientId: CLIENT_ID,
			redirectUri: REDIRECT_URI,
			fetch: signedFetch(provider, { iss: ISSUER, aud: "other", sub: "user-123" }),
		});
		expect((await failure(otherClient.userinfo("token", "user-123"))).message).toContain("another client");

		const forged = new OidcClient({
			issuer: ISSUER,
			clientId: CLIENT_ID,
			redirectUri: REDIRECT_URI,
			fetch: signedFetch(provider, { iss: ISSUER, aud: CLIENT_ID, sub: "user-123" }, es256),
		});
		expect((await failure(forged.userinfo("token", "user-123"))).code).toBe("userinfo_failed");
	});

	it("exposes acr, amr and the authentication time", async () => {
		const { client, provider } = setup();
		const authTime = now() - 30;
		provider.claims = { acr: "urn:mace:incommon:iap:silver", amr: ["pwd", "otp", 3], auth_time: authTime };
		const { identity } = await login(client, provider);
		expect(identity.acr).toBe("urn:mace:incommon:iap:silver");
		expect(identity.amr).toEqual(["pwd", "otp"]);
		expect(identity.authenticatedAt).toBe(authTime * 1000);
	});
});

describe("network behaviour", () => {
	it("gives up on a provider that does not answer", async () => {
		const client = new OidcClient({
			issuer: ISSUER,
			clientId: CLIENT_ID,
			redirectUri: REDIRECT_URI,
			timeoutMs: 50,
			fetch: (_input, init) =>
				new Promise((_resolve, reject) => {
					init?.signal?.addEventListener("abort", () => reject(init.signal!.reason));
				}),
		});
		const started = Date.now();
		const error = await failure(client.metadata());
		expect(error.code).toBe("discovery_failed");
		expect(Date.now() - started).toBeLessThan(2000);
	});

	it("does not follow redirects from the provider", async () => {
		const { provider } = setup();
		const original = provider.fetch;
		provider.fetch = async (input, init) => {
			const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
			expect(init?.redirect).toBe("manual");
			if (url.endsWith("/token")) return new Response(null, { status: 307, headers: { location: "https://evil.example.com/token" } });
			return original(input, init);
		};
		const redirected = new OidcClient({ issuer: ISSUER, clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, redirectUri: REDIRECT_URI, fetch: provider.fetch });
		const error = await failure(login(redirected, provider));
		expect(error.code).toBe("token_request_failed");
		expect(error.status).toBe(307);
	});

	it("refuses answers that are not JSON or too large", async () => {
		const { provider } = setup();
		const original = provider.fetch;
		provider.fetch = async (input, init) => {
			const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
			if (url.endsWith("/token")) return new Response("<html>maintenance</html>", { status: 200, headers: { "content-type": "text/html" } });
			return original(input, init);
		};
		const html = new OidcClient({ issuer: ISSUER, clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, redirectUri: REDIRECT_URI, fetch: provider.fetch });
		expect((await failure(login(html, provider))).code).toBe("token_request_failed");

		const huge = new OidcClient({
			issuer: ISSUER,
			clientId: CLIENT_ID,
			redirectUri: REDIRECT_URI,
			fetch: async () => new Response("{" + " ".repeat(2 * 1024 * 1024) + "}", { headers: { "content-type": "application/json" } }),
		});
		expect((await failure(huge.metadata())).message).toContain("too much data");
	});

	it("does not cache a failed discovery", async () => {
		const provider = new FakeProvider([rs256]);
		let fail = true;
		const client = new OidcClient({
			issuer: ISSUER,
			clientId: CLIENT_ID,
			redirectUri: REDIRECT_URI,
			fetch: async (input, init) => (fail ? new Response("down", { status: 503 }) : provider.fetch(input, init)),
		});
		expect((await failure(client.metadata())).status).toBe(503);
		fail = false;
		expect((await client.metadata()).issuer).toBe(ISSUER);
	});

	it("loads discovery and keys once for many parallel logins", async () => {
		const { client, provider } = setup();
		const started = await Promise.all(Array.from({ length: 50 }, () => client.startLogin()));
		const tokens = await Promise.all(started.map(({ url }) => sign(rs256, provider.idClaims(new URL(url).searchParams.get("nonce")!))));
		provider.tokenResponse = (request) => ({
			status: 200,
			body: { token_type: "Bearer", access_token: "a", id_token: tokens[Number(request.body.get("code"))]! },
		});
		const finished = await Promise.all(
			started.map(({ url, pending }, index) => {
				const callback = provider.authorize(url);
				callback.searchParams.set("code", String(index));
				return client.finishLogin(pending, callback);
			}),
		);
		expect(finished.every((result) => result.identity.subject === "user-123")).toBe(true);
		expect(provider.requests.filter((path) => path.endsWith("openid-configuration"))).toHaveLength(1);
		expect(provider.requests.filter((path) => path.endsWith("/certs"))).toHaveLength(1);
	});

	it("loads discovery again after the cache time", async () => {
		const { client, provider } = setup([rs256], {}, { cacheSeconds: 60 });
		await client.metadata();
		const original = Date.now;
		try {
			Date.now = () => original() + 61_000;
			await client.metadata();
		} finally {
			Date.now = original;
		}
		expect(provider.requests.filter((path) => path.endsWith("openid-configuration"))).toHaveLength(2);
	});
});

describe("key sets", () => {
	it("ignores junk entries, encryption keys and private members", async () => {
		const junk = [null, 7, "key", { kid: "x" }, { ...rs256.jwk, use: "enc" }, { ...rs256.jwk, key_ops: ["encrypt"] }];
		const withPrivate = { ...rs256, jwk: { ...rs256.jwk, d: "AAAA", p: "AAAA" } };
		const { provider } = setup([withPrivate]);
		const original = provider.fetch;
		provider.fetch = async (input, init) => {
			const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
			if (url.endsWith("/certs")) return Response.json({ keys: [...junk, withPrivate.jwk] });
			return original(input, init);
		};
		const tolerant = new OidcClient({ issuer: ISSUER, clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, redirectUri: REDIRECT_URI, fetch: provider.fetch });
		expect((await login(tolerant, provider)).identity.subject).toBe("user-123");
	});

	it("picks the key of the right type when two keys share a key id", async () => {
		const shared = { ...es256, kid: rs256.kid, jwk: { ...es256.jwk, kid: rs256.kid } };
		const { client, provider } = setup([rs256, shared]);
		provider.signWith = shared;
		expect((await login(client, provider)).identity.subject).toBe("user-123");
		provider.signWith = rs256;
		expect((await login(client, provider)).identity.subject).toBe("user-123");
	});

	it("refuses a key set that cannot be loaded", async () => {
		const { provider } = setup();
		const original = provider.fetch;
		provider.fetch = async (input, init) => {
			const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
			if (url.endsWith("/certs")) return new Response("nope", { status: 500 });
			return original(input, init);
		};
		const broken = new OidcClient({ issuer: ISSUER, clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, redirectUri: REDIRECT_URI, fetch: provider.fetch });
		expect((await failure(login(broken, provider))).code).toBe("discovery_failed");
	});
});

describe("fuzzing", () => {
	it("refuses every mutation of a valid ID token with an OidcError", async () => {
		const { client } = setup();
		const provider = new FakeProvider([rs256]);
		const token = await sign(rs256, provider.idClaims("n"));
		expect((await client.verifyIdToken(token, { nonce: "n" })).subject).toBe("user-123");
		let accepted = 0;
		for (let round = 0; round < 400; round++) {
			let variant = mutate(token);
			if (random(3) === 0) variant = mutate(variant);
			if (variant === token) continue;
			try {
				await client.verifyIdToken(variant, { nonce: "n" });
				accepted++;
			} catch (error) {
				if (!(error instanceof OidcError)) throw new Error(`variant ${variant} threw ${String(error)}`);
				expect(error.code).toBe("invalid_token");
			}
		}
		expect(accepted).toBe(0);
	});

	it("refuses a signature in a non-canonical base64url encoding", async () => {
		const { client } = setup();
		const provider = new FakeProvider([rs256]);
		const token = await sign(rs256, provider.idClaims("n"));
		const base64url = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
		const index = base64url.indexOf(token.at(-1)!);
		const variant = token.slice(0, -1) + base64url[(index & ~15) | ((index + 1) & 15)];
		expect(Buffer.from(variant.split(".")[2]!, "base64url")).toEqual(Buffer.from(token.split(".")[2]!, "base64url"));
		expect((await client.verifyIdToken(token, { nonce: "n" })).subject).toBe("user-123");
		expect((await failure(client.verifyIdToken(variant, { nonce: "n" }))).message).toContain("malformed");
	});

	it("refuses random garbage with an OidcError", async () => {
		const { client } = setup();
		await client.metadata();
		const samples = [
			"",
			".",
			"..",
			"...",
			"a.b.c",
			"e30.e30.",
			"e30.e30.e30",
			"W10.e30.AAAA",
			"eyJhbGciOiJub25lIn0.e30.",
			"\u0000.\u0000.\u0000",
			"x".repeat(70_000),
		];
		for (let round = 0; round < 200; round++) {
			const length = random(300);
			samples.push(Array.from({ length }, () => ALPHABET[random(ALPHABET.length)]).join(""));
		}
		for (const sample of samples) {
			const error = await failure(client.verifyIdToken(sample));
			expect(error.code).toBe("invalid_token");
			await failure(client.verifyLogoutToken(sample));
		}
		expect(() => decodeJwt("not a token")).toThrow(OidcError);
	});

	it("refuses headers and claims of the wrong type", async () => {
		const { client } = setup();
		const provider = new FakeProvider([rs256]);
		const cases: Array<[Record<string, unknown>, Record<string, unknown>]> = [
			[{ alg: "rs256" }, {}],
			[{ kid: 7 }, {}],
			[{}, { aud: 12 }],
			[{}, { aud: [] }],
			[{}, { exp: String(now() + 60) }],
			[{}, { iat: String(now()) }],
			[{}, { sub: 12345 }],
			[{}, { sub: "" }],
			[{}, { sub: "x".repeat(256) }],
			[{}, { nonce: 1 }],
			[{}, { iss: [ISSUER] }],
			[{}, { azp: 1, aud: [CLIENT_ID, "x"] }],
		];
		for (const [header, claims] of cases) {
			const token = await sign(rs256, provider.idClaims("n", claims), header);
			const error = await failure(client.verifyIdToken(token, { nonce: "n" }));
			expect(error.code).toBe("invalid_token");
		}
		const odd = await sign(rs256, provider.idClaims("n", { email: 42, name: ["x"], groups: "admins", email_verified: "yes" }));
		const identity = await client.verifyIdToken(odd, { nonce: "n" });
		expect(identity).toMatchObject({ email: null, name: null, groups: [], emailVerified: false });
	});

	it("refuses every mutation of the pending login cookie", async () => {
		const provider = new FakeProvider([rs256]);
		const client = new OidcClient({ issuer: ISSUER, clientId: CLIENT_ID, redirectUri: REDIRECT_URI, fetch: provider.fetch });
		const codes: string[] = [];
		const sso = createOidcHandlers({
			client,
			secret: "a cookie sealing secret that is long enough",
			onLogin: () => new Response("logged in"),
			onError: (error) => {
				codes.push(error.code);
				return new Response(error.code, { status: 400 });
			},
		});
		const started = await sso.login(new Request("https://mail.example.com/login"));
		const [pair] = started.headers.get("set-cookie")!.split(";");
		const [name, value] = [pair!.slice(0, pair!.indexOf("=")), pair!.slice(pair!.indexOf("=") + 1)];
		const callback = provider.authorize(started.headers.get("location")!);
		for (let round = 0; round < 200; round++) {
			const variant = mutate(value);
			if (variant === value) continue;
			const response = await sso.callback(new Request(callback, { headers: { cookie: `${name}=${variant}` } }));
			expect(response.status).toBe(400);
		}
		expect(new Set(codes)).toEqual(new Set(["login_expired"]));
		expect(provider.tokenRequests).toHaveLength(0);
	});
});

describe("details", () => {
	it("encodes client credentials for the basic scheme as RFC 6749 asks", async () => {
		const secret = "p@ss:wörd+%&=/ ";
		const id = "client:with space";
		const { client, provider } = setup([rs256], {}, { clientId: id, clientSecret: secret });
		provider.claims = { aud: id };
		await login(client, provider);
		const header = provider.tokenRequests[0]!.headers.get("authorization")!;
		const [user, pass] = atob(header.slice(6)).split(":") as [string, string];
		const decode = (value: string) => decodeURIComponent(value.replace(/\+/g, " "));
		expect(decode(user)).toBe(id);
		expect(decode(pass)).toBe(secret);
		expect(user).not.toContain(":");
	});

	it("uses fresh PKCE verifiers, states and nonces with the right alphabet", async () => {
		const { client } = setup();
		const seen = new Set<string>();
		for (let round = 0; round < 300; round++) {
			const { pending } = await client.startLogin();
			expect(pending.codeVerifier).toMatch(/^[A-Za-z0-9\-._~]{43,128}$/);
			for (const value of [pending.codeVerifier, pending.state, pending.nonce]) {
				expect(seen.has(value)).toBe(false);
				seen.add(value);
			}
		}
	});

	it("applies the clock tolerance on both sides", async () => {
		const provider = new FakeProvider([rs256]);
		const client = new OidcClient({ issuer: ISSUER, clientId: CLIENT_ID, redirectUri: REDIRECT_URI, fetch: provider.fetch, clockToleranceSeconds: 10 });
		const ok = await sign(rs256, provider.idClaims("n", { exp: now() - 5, iat: now() + 5 }));
		expect((await client.verifyIdToken(ok, { nonce: "n" })).subject).toBe("user-123");
		const expired = await sign(rs256, provider.idClaims("n", { exp: now() - 20 }));
		expect((await failure(client.verifyIdToken(expired, { nonce: "n" }))).message).toContain("expired");
		const future = await sign(rs256, provider.idClaims("n", { iat: now() + 20 }));
		expect((await failure(client.verifyIdToken(future, { nonce: "n" }))).message).toContain("future");
	});

	it("refuses logout tokens from the future, with other types or other algorithms", async () => {
		const { client, provider } = setup([rs256, es256], { id_token_signing_alg_values_supported: ["RS256"] });
		expect((await failure(client.verifyLogoutToken(await sign(rs256, provider.logoutClaims({ iat: now() + 600 }))))).message).toContain("future");
		expect((await failure(client.verifyLogoutToken(await sign(rs256, provider.logoutClaims(), { typ: "at+jwt" })))).message).toContain("not a logout token");
		expect((await failure(client.verifyLogoutToken(await sign(es256, provider.logoutClaims())))).message).toContain("not accepted");
		expect((await client.verifyLogoutToken(await sign(rs256, provider.logoutClaims(), { typ: "JWT" }))).subject).toBe("user-123");
	});

	it("deduplicates scopes and refuses a plain http logout redirect", async () => {
		const { client } = setup([rs256], {}, { scopes: ["openid", "email", "email", "offline_access"] });
		const { url } = await client.startLogin();
		expect(new URL(url).searchParams.get("scope")).toBe("openid email offline_access");
		expect((await failure(client.endSessionUrl({ postLogoutRedirectUri: "http://mail.example.com/" }))).code).toBe("invalid_configuration");
	});

	it("accepts a configured issuer with or without a trailing slash", async () => {
		for (const issuer of [`${ISSUER}/`, ISSUER]) {
			const provider = new FakeProvider([rs256]);
			const client = new OidcClient({ issuer, clientId: CLIENT_ID, redirectUri: REDIRECT_URI, fetch: provider.fetch });
			expect((await login(client, provider)).identity.issuer).toBe(ISSUER);
		}
	});
});

describe("security hardening", () => {
	it("refuses timing options that would switch checks off", () => {
		for (const [name, value] of [
			["clockToleranceSeconds", Number.NaN],
			["clockToleranceSeconds", Number.POSITIVE_INFINITY],
			["clockToleranceSeconds", -1],
			["clockToleranceSeconds", "60"],
			["loginMaxAgeSeconds", Number.NaN],
			["loginMaxAgeSeconds", 0],
			["logoutTokenMaxAgeSeconds", Number.NaN],
			["cacheSeconds", Number.NaN],
			["timeoutMs", 0],
		] as const) {
			expect(() => setup([rs256], {}, { [name]: value } as Partial<OidcClientOptions>)).toThrow(name);
		}
		expect(() => setup([rs256], {}, { clockToleranceSeconds: 0, cacheSeconds: 0 })).not.toThrow();
	});

	it("refuses an issuer with a query or a fragment", () => {
		for (const issuer of [`${ISSUER}?tenant=a`, `${ISSUER}#x`, `${ISSUER}?`]) {
			expect(() => setup([rs256], {}, { issuer })).toThrow("query or a fragment");
		}
	});

	it("refuses plain http endpoints from an https provider, even on loopback", async () => {
		for (const field of ["token_endpoint", "jwks_uri", "userinfo_endpoint", "end_session_endpoint", "authorization_endpoint"]) {
			const { client } = setup([rs256], { [field]: "http://127.0.0.1:8080/x" });
			expect((await failure(client.metadata())).message).toContain(`${field} must use https`);
		}
	});

	it("refuses a callback that repeats state, code, iss or error", async () => {
		for (const name of ["state", "code", "iss", "error"]) {
			const { client, provider } = setup();
			const { url, pending } = await client.startLogin();
			const callback = provider.authorize(url);
			if (!callback.searchParams.has(name)) callback.searchParams.set(name, name === "iss" ? ISSUER : "x");
			callback.searchParams.append(name, name === "iss" ? "https://evil.example.com" : "y");
			const error = await failure(client.finishLogin(pending, callback));
			expect(error.code).toBe("invalid_callback");
			expect(error.message).toContain(`repeats the ${name}`);
			expect(provider.tokenRequests).toHaveLength(0);
		}
	});

	it("does not let extraParams set max_age around the auth_time check, nor trip on names like constructor", async () => {
		const { client } = setup();
		await expect(client.startLogin({ extraParams: { max_age: "0" } })).rejects.toThrow("max_age cannot be replaced");
		const { url } = await client.startLogin({ extraParams: { constructor: "1", toString: "2" } });
		expect(new URL(url).searchParams.get("constructor")).toBe("1");
	});

	it("keeps a key rotation working while forged logout tokens use up the shared refetch allowance", async () => {
		const rotated = await signingKey("RS256", "rotated-key");
		const forger = await signingKey("RS256", "forged-key");
		const { client, provider } = setup([rs256]);
		const certs = () => provider.requests.filter((path) => path.endsWith("/certs")).length;
		await login(client, provider);
		const forged = await sign(forger, provider.logoutClaims());
		expect((await failure(client.verifyLogoutToken(forged))).message).toContain("No key");
		expect(certs()).toBe(2);
		expect((await failure(client.verifyLogoutToken(await sign(forger, provider.logoutClaims({ jti: "other" }))))).message).toContain("No key");
		expect(certs()).toBe(2);
		provider.keys = [rs256, rotated];
		provider.signWith = rotated;
		expect((await login(client, provider)).identity.subject).toBe("user-123");
		expect(certs()).toBe(3);
		expect((await client.verifyLogoutToken(await sign(rotated, provider.logoutClaims({ jti: "after" })))).subject).toBe("user-123");
	});

	it("stops reading a provider answer that has no length but grows past 1 MiB", async () => {
		let pulled = 0;
		const { client } = setup(
			[rs256],
			{},
			{
				fetch: async (input) => {
					if (String(input).endsWith("/.well-known/openid-configuration")) {
						return new Response(
							new ReadableStream<Uint8Array>({
								pull(controller) {
									pulled++;
									controller.enqueue(new Uint8Array(64 * 1024).fill(32));
								},
							}),
							{ headers: { "content-type": "application/json" } },
						);
					}
					return new Response("{}", { status: 404 });
				},
			},
		);
		expect((await failure(client.metadata())).message).toContain("too much data");
		expect(pulled).toBeLessThan(40);
	});
});
