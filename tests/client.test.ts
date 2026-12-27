import { beforeAll, describe, expect, it } from "bun:test";
import { OidcClient, OidcError, type OidcClientOptions, type OidcErrorCode } from "../src/oidc.ts";
import { CLIENT_ID, CLIENT_SECRET, FakeProvider, ISSUER, REDIRECT_URI, now, sign, signingKey, unsigned, type SigningKey } from "./provider";

let rs256: SigningKey;
let ps256: SigningKey;
let es256: SigningKey;
let es384: SigningKey;
let eddsa: SigningKey;
let rotated: SigningKey;
let weak: SigningKey;

beforeAll(async () => {
	[rs256, ps256, es256, es384, eddsa, rotated, weak] = await Promise.all([
		signingKey("RS256"),
		signingKey("PS256"),
		signingKey("ES256"),
		signingKey("ES384"),
		signingKey("EdDSA"),
		signingKey("RS256", "rotated-key"),
		signingKey("RS256", "weak-key", 1024),
	]);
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

async function login(client: OidcClient, provider: FakeProvider, extra: Record<string, string> = {}) {
	const { url, pending } = await client.startLogin();
	return client.finishLogin(pending, provider.authorize(url, extra));
}

async function failure(promise: Promise<unknown>): Promise<OidcError> {
	try {
		await promise;
	} catch (error) {
		expect(error).toBeInstanceOf(OidcError);
		return error as OidcError;
	}
	throw new Error("Expected the operation to fail");
}

async function expectCode(promise: Promise<unknown>, code: OidcErrorCode, message?: RegExp): Promise<void> {
	const error = await failure(promise);
	expect(error.code).toBe(code);
	if (message) expect(error.message).toMatch(message);
}

describe("OidcClient configuration", () => {
	it("refuses plain http issuers and redirect URIs except on localhost", () => {
		expect(
			() =>
				new OidcClient({
					issuer: "http://id.example.com",
					clientId: "a",
					redirectUri: REDIRECT_URI,
				}),
		).toThrow("must use https");
		expect(
			() =>
				new OidcClient({
					issuer: ISSUER,
					clientId: "a",
					redirectUri: "http://mail.example.com/cb",
				}),
		).toThrow("must use https");
		expect(
			() =>
				new OidcClient({
					issuer: "http://localhost:8080/realms/dev",
					clientId: "a",
					redirectUri: "http://127.0.0.1:3000/cb",
				}),
		).not.toThrow();
	});

	it("refuses a missing client id, a fragment, unknown algorithms and secret methods without a secret", () => {
		expect(
			() =>
				new OidcClient({
					issuer: ISSUER,
					clientId: "",
					redirectUri: REDIRECT_URI,
				}),
		).toThrow("client id");
		expect(
			() =>
				new OidcClient({
					issuer: ISSUER,
					clientId: "a",
					redirectUri: `${REDIRECT_URI}#x`,
				}),
		).toThrow("fragment");
		expect(
			() =>
				new OidcClient({
					issuer: ISSUER,
					clientId: "a",
					redirectUri: REDIRECT_URI,
					algorithms: ["HS256" as never],
				}),
		).toThrow("Unsupported");
		expect(
			() =>
				new OidcClient({
					issuer: ISSUER,
					clientId: "a",
					redirectUri: REDIRECT_URI,
					tokenEndpointAuthMethod: "client_secret_post",
				}),
		).toThrow("needs a client secret");
		expect(
			() =>
				new OidcClient({
					issuer: ISSUER,
					clientId: "a",
					redirectUri: REDIRECT_URI,
					scopes: ["bad scope"],
				}),
		).toThrow("not valid");
	});
});

describe("discovery", () => {
	it("caches the discovery document and key set", async () => {
		const { client, provider } = setup();
		await login(client, provider);
		await login(client, provider);
		expect(provider.requests.filter((path) => path.endsWith("openid-configuration"))).toHaveLength(1);
		expect(provider.requests.filter((path) => path.endsWith("/certs"))).toHaveLength(1);
	});

	it("refuses a document that names another issuer", async () => {
		const { client } = setup([rs256], { issuer: "https://evil.example.com" });
		await expectCode(client.metadata(), "discovery_failed", /different issuer/);
	});

	it("accepts an issuer that differs only by a trailing slash", async () => {
		const { client } = setup([rs256], { issuer: `${ISSUER}/` });
		expect((await client.metadata()).issuer).toBe(`${ISSUER}/`);
	});

	it("refuses endpoints over plain http and documents without required fields", async () => {
		await expectCode(
			setup([rs256], {
				token_endpoint: "http://id.example.com/token",
			}).client.metadata(),
			"invalid_configuration",
			/must use https/,
		);
		await expectCode(setup([rs256], { jwks_uri: undefined }).client.metadata(), "discovery_failed", /jwks_uri/);
	});

	it("reports an unreachable provider", async () => {
		const client = new OidcClient({
			issuer: ISSUER,
			clientId: CLIENT_ID,
			redirectUri: REDIRECT_URI,
			fetch: async () => {
				throw new TypeError("connection refused");
			},
		});
		await expectCode(client.metadata(), "discovery_failed", /Could not reach/);
	});
});

describe("login", () => {
	it("builds the authorization URL with PKCE S256, state and nonce", async () => {
		const { client } = setup();
		const { url, pending } = await client.startLogin({
			prompt: "login",
			loginHint: "ana@example.com",
			uiLocales: ["sl", "en"],
			extraParams: { kc_idp_hint: "github" },
		});
		const params = new URL(url).searchParams;
		expect(url.startsWith(`${ISSUER}/protocol/openid-connect/auth?`)).toBe(true);
		expect(params.get("response_type")).toBe("code");
		expect(params.get("client_id")).toBe(CLIENT_ID);
		expect(params.get("redirect_uri")).toBe(REDIRECT_URI);
		expect(params.get("scope")).toBe("openid email profile");
		expect(params.get("state")).toBe(pending.state);
		expect(params.get("nonce")).toBe(pending.nonce);
		expect(params.get("code_challenge_method")).toBe("S256");
		const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(pending.codeVerifier)));
		expect(params.get("code_challenge")).toBe(Buffer.from(digest).toString("base64url"));
		expect(params.get("prompt")).toBe("login");
		expect(params.get("login_hint")).toBe("ana@example.com");
		expect(params.get("ui_locales")).toBe("sl en");
		expect(params.get("kc_idp_hint")).toBe("github");
		expect(pending.codeVerifier.length).toBeGreaterThanOrEqual(43);
		expect(pending.state).not.toBe(pending.nonce);
	});

	it("does not let extra parameters replace protected ones", async () => {
		const { client } = setup();
		await expectCode(
			client.startLogin({
				extraParams: { redirect_uri: "https://evil.example.com" },
			}),
			"invalid_configuration",
			/cannot be replaced/,
		);
		await expectCode(client.startLogin({ extraParams: { response_mode: "form_post" } }), "invalid_configuration");
	});

	it("refuses providers that advertise PKCE without S256", async () => {
		const { client } = setup([rs256], {
			code_challenge_methods_supported: ["plain"],
		});
		await expectCode(client.startLogin(), "invalid_configuration", /S256/);
	});

	it("finishes a login with client_secret_basic and returns the identity", async () => {
		const { client, provider } = setup();
		const { identity, tokens } = await login(client, provider);
		expect(identity).toMatchObject({
			issuer: ISSUER,
			subject: "user-123",
			email: "Ana@Example.com",
			emailVerified: true,
			name: "Ana Novak",
			preferredUsername: "ana",
			sessionId: "session-1",
			groups: ["mail-admins", "staff"],
		});
		expect(tokens.accessToken).toBe("access-token");
		expect(tokens.refreshToken).toBe("refresh-token");
		expect(tokens.expiresAt).toBeGreaterThan(Date.now());
		const request = provider.tokenRequests[0]!;
		expect(request.headers.get("authorization")).toBe(`Basic ${btoa(`${CLIENT_ID}:s3cret+value`)}`);
		expect(request.body.get("grant_type")).toBe("authorization_code");
		expect(request.body.get("code")).toBe("code-abc");
		expect(request.body.get("redirect_uri")).toBe(REDIRECT_URI);
		expect(request.body.get("code_verifier")?.length).toBeGreaterThanOrEqual(43);
		expect(request.body.has("client_secret")).toBe(false);
	});

	it("uses client_secret_post when the provider does not support basic", async () => {
		const { client, provider } = setup([rs256], {
			token_endpoint_auth_methods_supported: ["client_secret_post", "private_key_jwt"],
		});
		await login(client, provider);
		const request = provider.tokenRequests[0]!;
		expect(request.headers.get("authorization")).toBeNull();
		expect(request.body.get("client_id")).toBe(CLIENT_ID);
		expect(request.body.get("client_secret")).toBe(CLIENT_SECRET);
	});

	it("sends only the client id for a public client", async () => {
		const { client, provider } = setup([rs256], {}, { clientSecret: undefined });
		await login(client, provider);
		const request = provider.tokenRequests[0]!;
		expect(request.headers.get("authorization")).toBeNull();
		expect(request.body.get("client_id")).toBe(CLIENT_ID);
		expect(request.body.has("client_secret")).toBe(false);
	});

	for (const name of ["PS256", "ES256", "ES384", "EdDSA"]) {
		it(`verifies ${name} ID tokens`, async () => {
			const key = { PS256: ps256, ES256: es256, ES384: es384, EdDSA: eddsa }[name]!;
			const { client, provider } = setup([key]);
			expect((await login(client, provider)).identity.subject).toBe("user-123");
		});
	}

	it("finds the right key without a key id", async () => {
		const { client, provider } = setup([rotated, rs256]);
		provider.header = { kid: undefined };
		expect((await login(client, provider)).identity.subject).toBe("user-123");
	});
});

describe("callback checks", () => {
	it("refuses a callback with another state", async () => {
		const { client, provider } = setup();
		const { url, pending } = await client.startLogin();
		const callback = provider.authorize(url);
		callback.searchParams.set("state", "forged");
		await expectCode(client.finishLogin(pending, callback), "invalid_callback", /does not belong/);
		expect(provider.tokenRequests).toHaveLength(0);
	});

	it("reports a provider error without trusting its description", async () => {
		const { client } = setup();
		const { pending } = await client.startLogin();
		const params = new URLSearchParams({
			state: pending.state,
			error: "access_denied",
			error_description: "Call +1 555 to unlock",
		});
		const error = await failure(client.finishLogin(pending, params));
		expect(error.code).toBe("provider_error");
		expect(error.message).toBe("The sign-in was cancelled or refused");
		expect(error.providerError).toBe("access_denied");
		expect(error.providerDescription).toBe("Call +1 555 to unlock");
	});

	it("checks the iss parameter of RFC 9207", async () => {
		const { client, provider } = setup([rs256], {
			authorization_response_iss_parameter_supported: true,
		});
		const first = await client.startLogin();
		await expectCode(
			client.finishLogin(first.pending, provider.authorize(first.url, { iss: "https://evil.example.com" })),
			"invalid_callback",
			/different identity provider/,
		);
		const second = await client.startLogin();
		await expectCode(client.finishLogin(second.pending, provider.authorize(second.url)), "invalid_callback", /missing the issuer/);
		const third = await client.startLogin();
		expect((await client.finishLogin(third.pending, provider.authorize(third.url, { iss: ISSUER }))).identity.subject).toBe("user-123");
	});

	it("refuses old pending logins, logins of another client and callbacks without a code", async () => {
		const { client, provider } = setup();
		const first = await client.startLogin();
		await expectCode(client.finishLogin({ ...first.pending, createdAt: Date.now() - 601_000 }, provider.authorize(first.url)), "login_expired");
		const second = await client.startLogin();
		await expectCode(
			client.finishLogin({ ...second.pending, clientId: "other" }, provider.authorize(second.url)),
			"invalid_callback",
			/another identity provider/,
		);
		const third = await client.startLogin();
		const callback = provider.authorize(third.url);
		callback.searchParams.delete("code");
		await expectCode(client.finishLogin(third.pending, callback), "invalid_callback", /no authorization code/);
	});

	it("reports token endpoint errors", async () => {
		const { client, provider } = setup();
		provider.tokenResponse = () => ({
			status: 400,
			body: { error: "invalid_grant", error_description: "Code expired" },
		});
		const error = await failure(login(client, provider));
		expect(error.code).toBe("token_request_failed");
		expect(error.providerError).toBe("invalid_grant");
		expect(error.status).toBe(400);
	});

	it("refuses DPoP token types and answers without an ID token", async () => {
		const { client, provider } = setup();
		provider.tokenResponse = () => ({
			status: 200,
			body: { access_token: "a", token_type: "DPoP" },
		});
		await expectCode(login(client, provider), "token_request_failed", /token type/);
		provider.tokenResponse = () => ({
			status: 200,
			body: { access_token: "a", token_type: "Bearer" },
		});
		await expectCode(login(client, provider), "token_request_failed", /ID token/);
	});
});

describe("ID token checks", () => {
	const cases: Array<[string, Record<string, unknown>, RegExp]> = [
		["another nonce", { nonce: "other" }, /does not belong/],
		["no nonce", { nonce: undefined }, /does not belong/],
		["another issuer", { iss: "https://evil.example.com" }, /different identity provider/],
		["another audience", { aud: "other-client" }, /different client/],
		["several audiences without azp", { aud: [CLIENT_ID, "other"] }, /no authorized party/],
		["another authorized party", { aud: [CLIENT_ID, "other"], azp: "other" }, /different client/],
		["an expired token", { exp: now() - 120 }, /expired/],
		["no expiry", { exp: undefined }, /expired/],
		["an issue time in the future", { iat: now() + 600 }, /future/],
		["no issue time", { iat: undefined }, /issue time/],
		["a not-before in the future", { nbf: now() + 600 }, /not valid yet/],
		["no subject", { sub: undefined }, /subject/],
		["a logout event", { events: { "http://schemas.openid.net/event/backchannel-logout": {} } }, /not an ID token/],
	];

	for (const [name, claims, message] of cases) {
		it(`refuses ${name}`, async () => {
			const { client, provider } = setup();
			provider.claims = claims;
			await expectCode(login(client, provider), "invalid_token", message);
		});
	}

	it("accepts several audiences with the right authorized party", async () => {
		const { client, provider } = setup();
		provider.claims = { aud: [CLIENT_ID, "other"], azp: CLIENT_ID };
		expect((await login(client, provider)).identity.subject).toBe("user-123");
	});

	it("tolerates small clock differences", async () => {
		const { client, provider } = setup();
		provider.claims = { iat: now() + 30, exp: now() - 30 };
		expect((await login(client, provider)).identity.subject).toBe("user-123");
	});

	it("refuses unsigned tokens and tokens with a changed payload", async () => {
		const { client, provider } = setup();
		provider.tokenResponse = () => ({
			status: 200,
			body: {
				token_type: "Bearer",
				id_token: unsigned(provider.idClaims(provider.nonce)),
			},
		});
		await expectCode(login(client, provider), "invalid_token", /malformed/);
		provider.tokenResponse = () => ({
			status: 200,
			body: {
				token_type: "Bearer",
				id_token: `${unsigned(provider.idClaims(provider.nonce))}AAAA`,
			},
		});
		await expectCode(login(client, provider), "invalid_token", /not accepted \(none\)/);
		provider.tokenResponse = async () => {
			const [head, , signature] = (await sign(rs256, provider.idClaims(provider.nonce))).split(".");
			const forged = Buffer.from(JSON.stringify(provider.idClaims(provider.nonce, { sub: "admin" }))).toString("base64url");
			return {
				status: 200,
				body: {
					token_type: "Bearer",
					id_token: `${head}.${forged}.${signature}`,
				},
			};
		};
		await expectCode(login(client, provider), "invalid_token", /signature is not valid/);
	});

	it("refuses HS256 tokens signed with the public key", async () => {
		const { client, provider } = setup();
		const secret = await crypto.subtle.importKey("raw", new TextEncoder().encode(JSON.stringify(rs256.jwk)), { name: "HMAC", hash: "SHA-256" }, false, [
			"sign",
		]);
		provider.tokenResponse = async () => {
			const head = Buffer.from(JSON.stringify({ alg: "HS256", kid: rs256.kid })).toString("base64url");
			const body = Buffer.from(JSON.stringify(provider.idClaims(provider.nonce))).toString("base64url");
			const mac = new Uint8Array(await crypto.subtle.sign("HMAC", secret, new TextEncoder().encode(`${head}.${body}`)));
			return {
				status: 200,
				body: {
					token_type: "Bearer",
					id_token: `${head}.${body}.${Buffer.from(mac).toString("base64url")}`,
				},
			};
		};
		await expectCode(login(client, provider), "invalid_token", /not accepted \(HS256\)/);
	});

	it("refuses algorithms the provider does not advertise", async () => {
		const { client, provider } = setup([rs256, es256], {
			id_token_signing_alg_values_supported: ["RS256"],
		});
		provider.signWith = es256;
		await expectCode(login(client, provider), "invalid_token", /not accepted \(ES256\)/);
	});

	it("refuses a key whose algorithm does not match the token", async () => {
		const { client, provider } = setup([rs256], {
			id_token_signing_alg_values_supported: ["RS256", "PS256"],
		});
		provider.tokenResponse = async () => {
			const token = await sign(ps256, provider.idClaims(provider.nonce), {
				kid: rs256.kid,
			});
			return { status: 200, body: { token_type: "Bearer", id_token: token } };
		};
		await expectCode(login(client, provider), "invalid_token", /No key/);
	});

	it("refuses RSA keys shorter than 2048 bits", async () => {
		const { client, provider } = setup([weak]);
		await expectCode(login(client, provider), "invalid_token", /No key/);
	});

	it("refuses critical header parameters and other token types", async () => {
		const { client, provider } = setup();
		provider.header = { crit: ["exp"] };
		await expectCode(login(client, provider), "invalid_token", /critical/);
		provider.header = { typ: "logout+jwt" };
		await expectCode(login(client, provider), "invalid_token", /not an ID token/);
		provider.header = { typ: "at+jwt" };
		await expectCode(login(client, provider), "invalid_token", /not an ID token/);
	});

	it("fetches the key set again at once when the provider rotates keys, but at most once every 30 seconds", async () => {
		const third = await signingKey("RS256", "third-key");
		const { client, provider } = setup([rs256]);
		const certs = () => provider.requests.filter((path) => path.endsWith("/certs")).length;
		await login(client, provider);
		expect(certs()).toBe(1);

		provider.keys = [rs256, rotated];
		provider.signWith = rotated;
		expect((await login(client, provider)).identity.subject).toBe("user-123");
		expect(certs()).toBe(2);

		provider.keys = [rs256, rotated, third];
		provider.signWith = third;
		await expectCode(login(client, provider), "invalid_token", /No key/);
		expect(certs()).toBe(2);

		const original = Date.now;
		try {
			Date.now = () => original() + 31_000;
			expect((await login(client, provider)).identity.subject).toBe("user-123");
		} finally {
			Date.now = original;
		}
		expect(certs()).toBe(3);
	});

	it("does not fetch the key set again for tokens without a key id", async () => {
		const { client, provider } = setup([rs256]);
		await login(client, provider);
		provider.keys = [rotated];
		provider.signWith = rotated;
		provider.header = { kid: undefined };
		await expectCode(login(client, provider), "invalid_token", /signature is not valid|No key/);
		expect(provider.requests.filter((path) => path.endsWith("/certs"))).toHaveLength(1);
	});

	it("checks auth_time when a maximum authentication age was requested", async () => {
		const { client, provider } = setup();
		const first = await client.startLogin({ maxAgeSeconds: 300 });
		expect(new URL(first.url).searchParams.get("max_age")).toBe("300");
		provider.claims = { auth_time: now() - 900 };
		await expectCode(client.finishLogin(first.pending, provider.authorize(first.url)), "invalid_token", /recently enough/);
		const second = await client.startLogin({ maxAgeSeconds: 300 });
		provider.claims = { auth_time: now() - 60 };
		expect((await client.finishLogin(second.pending, provider.authorize(second.url))).identity.subject).toBe("user-123");
	});
});

describe("back-channel logout", () => {
	it("accepts a valid logout token once", async () => {
		const { client, provider } = setup();
		const token = await sign(rs256, provider.logoutClaims(), {
			typ: "logout+jwt",
		});
		expect(await client.verifyLogoutToken(token)).toMatchObject({
			issuer: ISSUER,
			subject: "user-123",
			sessionId: "session-1",
		});
		await expectCode(client.verifyLogoutToken(token), "replayed_token");
	});

	it("uses a custom replay store", async () => {
		const seen: string[] = [];
		const { client, provider } = setup(
			[rs256],
			{},
			{
				replayStore: {
					use: (key) => (seen.includes(key) ? false : (seen.push(key), true)),
				},
			},
		);
		const claims = provider.logoutClaims({ jti: "fixed" });
		await client.verifyLogoutToken(await sign(rs256, claims));
		expect(seen).toEqual([`${ISSUER} fixed`]);
		await expectCode(client.verifyLogoutToken(await sign(rs256, claims)), "replayed_token");
	});

	const cases: Array<[string, Record<string, unknown>, RegExp]> = [
		["a nonce", { nonce: "n" }, /nonce/],
		["no logout event", { events: { other: {} } }, /not a logout token/],
		["no events", { events: undefined }, /not a logout token/],
		["neither subject nor session", { sub: undefined, sid: undefined }, /neither/],
		["no id", { jti: undefined }, /no id/],
		["an old issue time", { iat: now() - 3600, exp: now() + 60 }, /too old/],
		["an expired token", { exp: now() - 3600 }, /expired/],
		["another audience", { aud: "other" }, /different client/],
		["another issuer", { iss: "https://evil.example.com" }, /different identity provider/],
	];

	for (const [name, claims, message] of cases) {
		it(`refuses a logout token with ${name}`, async () => {
			const { client, provider } = setup();
			await expectCode(client.verifyLogoutToken(await sign(rs256, provider.logoutClaims(claims))), "invalid_token", message);
		});
	}

	it("refuses an ID token sent as a logout token", async () => {
		const { client, provider } = setup();
		await expectCode(client.verifyLogoutToken(await sign(rs256, provider.idClaims("n"))), "invalid_token");
	});
});

describe("other endpoints", () => {
	it("checks that userinfo answers for the same user", async () => {
		const { client, provider } = setup();
		provider.userinfoResponse = { sub: "user-123", email: "ana@example.com" };
		expect(await client.userinfo("access-token", "user-123")).toEqual({
			sub: "user-123",
			email: "ana@example.com",
		});
		provider.userinfoResponse = { sub: "someone-else" };
		await expectCode(client.userinfo("access-token", "user-123"), "userinfo_failed", /different user/);
	});

	it("refreshes tokens and checks the new ID token is for the same user", async () => {
		const { client, provider } = setup();
		provider.claims = { nonce: undefined };
		const tokens = await client.refresh("refresh-token", "user-123");
		expect(tokens.accessToken).toBe("access-token");
		expect(provider.tokenRequests[0]!.body.get("grant_type")).toBe("refresh_token");
		await expectCode(client.refresh("refresh-token", "other-user"), "invalid_token", /different user/);
	});

	it("builds the end session URL", async () => {
		const { client } = setup();
		const url = new URL(
			(await client.endSessionUrl({
				idTokenHint: "token",
				postLogoutRedirectUri: "https://mail.example.com/",
				state: "s",
			}))!,
		);
		expect(url.origin + url.pathname).toBe(`${ISSUER}/protocol/openid-connect/logout`);
		expect(Object.fromEntries(url.searchParams)).toEqual({
			client_id: CLIENT_ID,
			id_token_hint: "token",
			post_logout_redirect_uri: "https://mail.example.com/",
			state: "s",
		});
		expect(
			await setup([rs256], {
				end_session_endpoint: undefined,
			}).client.endSessionUrl(),
		).toBeNull();
	});
});
