import { beforeAll, describe, expect, it } from "bun:test";
import {
	createOidcHandlers,
	decodeJwt,
	importSigningKey,
	JwksCache,
	OidcClient,
	OidcError,
	signJwt,
	verifyJws,
	type CallbackResult,
	type JwsAlgorithm,
	type OidcClientOptions,
	type OidcHandlerOptions,
} from "../src/oidc.ts";
import { CLIENT_ID, CLIENT_SECRET, FakeProvider, ISSUER, PAR_ENDPOINT, REDIRECT_URI, REVOCATION_ENDPOINT, signingKey, type SigningKey } from "./provider";

const SECRET = "a cookie sealing secret that is long enough";
const LONG_SECRET = "a client secret that is long enough for HS256";
const ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
let rs256: SigningKey;

beforeAll(async () => {
	rs256 = await signingKey("RS256");
});

function setup(metadata: Record<string, unknown> = {}, options: Partial<OidcClientOptions> = {}) {
	const provider = new FakeProvider([rs256], metadata);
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

async function privateJwk(alg: "RS256" | "ES256" | "EdDSA", modulusLength = 2048): Promise<JsonWebKey> {
	const params =
		alg === "RS256"
			? { name: "RSASSA-PKCS1-v1_5", modulusLength, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }
			: alg === "ES256"
				? { name: "ECDSA", namedCurve: "P-256" }
				: { name: "Ed25519" };
	const pair = (await crypto.subtle.generateKey(params, true, ["sign", "verify"])) as CryptoKeyPair;
	return (await crypto.subtle.exportKey("jwk", pair.privateKey)) as JsonWebKey;
}

async function verifyAssertion(token: string, jwks: { keys: unknown[] }, alg: JwsAlgorithm) {
	const keys = new JwksCache("https://keys.example.com/jwks", { fetch: async () => Response.json(jwks) });
	return verifyJws(token, keys, [alg]);
}

const PAR = { pushed_authorization_request_endpoint: PAR_ENDPOINT };

describe("pushed authorization requests", () => {
	it("pushes the parameters when the provider advertises it and sends only client_id and request_uri through the browser", async () => {
		const { client, provider } = setup(PAR);
		const { url, pending } = await client.startLogin({ loginHint: "ana@example.com" });
		const query = new URL(url).searchParams;
		expect([...query.keys()].sort()).toEqual(["client_id", "request_uri"]);
		expect(url.startsWith(`${ISSUER}/protocol/openid-connect/auth?`)).toBe(true);
		const pushed = provider.parRequests[0]!;
		expect(pushed.headers.get("authorization")).toStartWith("Basic ");
		expect(pushed.body.get("state")).toBe(pending.state);
		expect(pushed.body.get("nonce")).toBe(pending.nonce);
		expect(pushed.body.get("code_challenge_method")).toBe("S256");
		expect(pushed.body.get("redirect_uri")).toBe(REDIRECT_URI);
		expect(pushed.body.get("login_hint")).toBe("ana@example.com");
		expect(pushed.body.get("response_type")).toBe("code");
		const { identity } = await client.finishLogin(pending, provider.authorize(url));
		expect(identity.subject).toBe("user-123");
	});

	it("sends client_id in the body for a public client", async () => {
		const { client, provider } = setup(PAR, { clientSecret: undefined });
		await login(client, provider);
		expect(provider.parRequests[0]!.headers.get("authorization")).toBeNull();
		expect(provider.parRequests[0]!.body.get("client_id")).toBe(CLIENT_ID);
		expect(provider.parRequests[0]!.body.has("client_secret")).toBe(false);
	});

	it("goes on with a plain request when the provider refuses a push it does not require", async () => {
		const { client, provider } = setup(PAR);
		provider.parResponse = () => ({ status: 400, body: { error: "unauthorized_client" } });
		const { url } = await client.startLogin();
		expect(new URL(url).searchParams.get("state")).toBeTruthy();
		expect(new URL(url).searchParams.has("request_uri")).toBe(false);
		expect(provider.parRequests).toHaveLength(1);
	});

	it("does not fall back when the push is refused for the client's credentials", async () => {
		for (const answer of [
			{ status: 401, body: { error: "invalid_client" } },
			{ status: 400, body: { error: "invalid_client" } },
		]) {
			const { client, provider } = setup(PAR);
			provider.parResponse = () => answer;
			const error = await failure(client.startLogin());
			expect(error.code).toBe("authorization_request_failed");
			expect(error.providerError).toBe("invalid_client");
		}
	});

	it("fails when the provider refuses a push it requires, or when pushing is set to always", async () => {
		for (const [metadata, options] of [
			[{ ...PAR, require_pushed_authorization_requests: true }, {}],
			[PAR, { pushedAuthorization: "always" }],
		] as const) {
			const { client, provider } = setup(metadata, options);
			provider.parResponse = () => ({ status: 400, body: { error: "invalid_request", error_description: "nope" } });
			const error = await failure(client.startLogin());
			expect(error.code).toBe("authorization_request_failed");
			expect(error.providerError).toBe("invalid_request");
			expect(error.status).toBe(400);
		}
	});

	it("does not fall back when the provider cannot be reached or answers without a request_uri", async () => {
		const unreachable = setup(PAR, {
			fetch: async (input) => {
				if (String(input) === PAR_ENDPOINT) throw new TypeError("connection refused");
				return new FakeProvider([rs256], PAR).fetch(input);
			},
		});
		expect((await failure(unreachable.client.startLogin())).code).toBe("authorization_request_failed");
		const { client, provider } = setup(PAR);
		provider.parResponse = () => ({ status: 201, body: { expires_in: 60 } });
		expect((await failure(client.startLogin())).message).toContain("without a request_uri");
	});

	it("honours always and never against what the provider supports and requires", async () => {
		expect((await failure(setup({}, { pushedAuthorization: "always" }).client.startLogin())).message).toContain("does not support pushed");
		const required = setup({ ...PAR, require_pushed_authorization_requests: true }, { pushedAuthorization: "never" });
		expect((await failure(required.client.startLogin())).message).toContain("requires pushed");
		const never = setup(PAR, { pushedAuthorization: "never" });
		const { url } = await never.client.startLogin();
		expect(new URL(url).searchParams.has("state")).toBe(true);
		expect(never.provider.parRequests).toHaveLength(0);
		expect(() => setup({}, { pushedAuthorization: "sometimes" as never })).toThrow("pushedAuthorization");
	});

	it("refuses a plain http push endpoint from an https provider", async () => {
		const { client } = setup({ pushed_authorization_request_endpoint: "http://127.0.0.1/par" });
		expect((await failure(client.startLogin())).message).toContain("must use https");
	});
});

describe("private_key_jwt and client_secret_jwt", () => {
	for (const alg of ["RS256", "ES256", "EdDSA"] as const) {
		it(`authenticates with a signed assertion from a private ${alg} JWK`, async () => {
			const jwk = { ...(await privateJwk(alg)), kid: `client-${alg}` };
			const { client, provider } = setup(PAR, { clientSecret: undefined, clientPrivateKey: jwk });
			await login(client, provider);
			await client.refresh("refresh-token", "user-123");
			const jwks = await client.clientJwks();
			expect(jwks.keys[0]).not.toHaveProperty("d");
			expect(jwks.keys[0]!.kid).toBe(`client-${alg}`);
			expect(jwks.keys[0]!.use).toBe("sig");
			const ids = new Set<string>();
			for (const request of [...provider.parRequests, ...provider.tokenRequests]) {
				expect(request.headers.get("authorization")).toBeNull();
				expect(request.body.has("client_secret")).toBe(false);
				expect(request.body.get("client_id")).toBe(CLIENT_ID);
				expect(request.body.get("client_assertion_type")).toBe(ASSERTION_TYPE);
				const { header, payload } = await verifyAssertion(request.body.get("client_assertion")!, jwks, alg);
				expect(header.kid).toBe(`client-${alg}`);
				expect(payload.iss).toBe(CLIENT_ID);
				expect(payload.sub).toBe(CLIENT_ID);
				expect(payload.aud).toBe(ISSUER);
				expect((payload.exp as number) - (payload.iat as number)).toBe(60);
				ids.add(payload.jti as string);
			}
			expect(ids.size).toBe(3);
		});
	}

	it("uses the called endpoint as audience when asked", async () => {
		const { client, provider } = setup(
			{ ...PAR, revocation_endpoint: REVOCATION_ENDPOINT },
			{ clientSecret: undefined, clientPrivateKey: await privateJwk("ES256"), clientAssertionAudience: "endpoint" },
		);
		await login(client, provider);
		await client.revoke("refresh-token");
		const audience = (request: { body: URLSearchParams }) => decodeJwt(request.body.get("client_assertion")!).payload.aud;
		expect(audience(provider.parRequests[0]!)).toBe(PAR_ENDPOINT);
		expect(audience(provider.tokenRequests[0]!)).toBe(`${ISSUER}/protocol/openid-connect/token`);
		expect(audience(provider.revocationRequests[0]!)).toBe(REVOCATION_ENDPOINT);
	});

	it("accepts a private CryptoKey, and reads the public key only when it is extractable", async () => {
		const extractable = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, true, ["sign", "verify"])) as CryptoKeyPair;
		const first = setup({}, { clientSecret: undefined, clientPrivateKey: extractable.privateKey, clientKeyId: "k1" });
		await login(first.client, first.provider);
		const jwks = await first.client.clientJwks();
		expect(jwks.keys[0]!.alg).toBe("ES384");
		expect((await verifyAssertion(first.provider.tokenRequests[0]!.body.get("client_assertion")!, jwks, "ES384")).header.kid).toBe("k1");

		const locked = (await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"])) as CryptoKeyPair;
		const second = setup({}, { clientSecret: undefined, clientPrivateKey: locked.privateKey });
		await login(second.client, second.provider);
		expect((await failure(second.client.clientJwks())).message).toContain("non-extractable");
	});

	it("refuses keys that cannot sign safely", async () => {
		const rsa = (await crypto.subtle.generateKey(
			{ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
			true,
			["sign", "verify"],
		)) as CryptoKeyPair;
		const hmac = await crypto.subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, true, ["sign"]);
		const publicJwk = (await crypto.subtle.exportKey("jwk", rsa.publicKey)) as JsonWebKey;
		const cases: Array<[CryptoKey | JsonWebKey, string]> = [
			[rsa.publicKey, "private key"],
			[hmac, "private key"],
			[publicJwk, "private JWK"],
			[await privateJwk("RS256", 1024), "under 2048"],
			[{ ...(await privateJwk("RS256")), alg: "HS256" }, "not supported"],
			[{ ...(await privateJwk("ES256")), alg: "RS256" }, "does not fit"],
			[{ ...(await privateJwk("ES256")), d: "AAAA" }, "could not be imported"],
		];
		for (const [key, message] of cases) {
			const { client, provider } = setup({}, { clientSecret: undefined, clientPrivateKey: key });
			const error = await failure(login(client, provider));
			expect(error.code).toBe("invalid_configuration");
			expect(error.message).toContain(message);
			expect(provider.tokenRequests).toHaveLength(0);
		}
	});

	it("refuses an assertion algorithm the provider does not accept", async () => {
		const { client, provider } = setup(
			{ token_endpoint_auth_signing_alg_values_supported: ["PS256"] },
			{ clientSecret: undefined, clientPrivateKey: await privateJwk("RS256") },
		);
		expect((await failure(login(client, provider))).message).toContain("does not accept RS256");
		const ed = setup(
			{ token_endpoint_auth_signing_alg_values_supported: ["Ed25519"] },
			{ clientSecret: undefined, clientPrivateKey: await privateJwk("EdDSA") },
		);
		expect((await login(ed.client, ed.provider)).identity.subject).toBe("user-123");
	});

	it("checks the combination of method, key and secret when the client is created", async () => {
		const key = await privateJwk("ES256");
		expect(() => setup({}, { clientSecret: undefined, tokenEndpointAuthMethod: "private_key_jwt" })).toThrow("needs clientPrivateKey");
		expect(() => setup({}, { clientPrivateKey: key, tokenEndpointAuthMethod: "client_secret_basic" })).toThrow("only used with private_key_jwt");
		expect(() => setup({}, { tokenEndpointAuthMethod: "client_secret_jwt" })).toThrow("at least 32 bytes");
		expect(() => setup({}, { clientSecret: undefined, tokenEndpointAuthMethod: "client_secret_jwt" })).toThrow("needs a client secret");
		expect(() => setup({}, { tokenEndpointAuthMethod: "magic" as never })).toThrow("Unknown token endpoint");
		expect(() => setup({}, { clientAssertionAudience: "token" as never })).toThrow("clientAssertionAudience");
		expect(() => setup({}, { clientSecret: 42 as never })).toThrow("string or a function");
	});

	it("signs client_secret_jwt assertions with HS256 and the secret", async () => {
		const { client, provider } = setup({}, { clientSecret: LONG_SECRET, tokenEndpointAuthMethod: "client_secret_jwt" });
		await login(client, provider);
		const assertion = provider.tokenRequests[0]!.body.get("client_assertion")!;
		const [header, payload, signature] = assertion.split(".") as [string, string, string];
		expect(decodeJwt(assertion).header.alg).toBe("HS256");
		const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(LONG_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
		expect(await crypto.subtle.verify("HMAC", key, Buffer.from(signature, "base64url"), new TextEncoder().encode(`${header}.${payload}`))).toBe(true);
		expect(provider.tokenRequests[0]!.body.has("client_secret")).toBe(false);
		const short = setup({}, { clientSecret: () => "short", tokenEndpointAuthMethod: "client_secret_jwt" });
		expect((await failure(login(short.client, short.provider))).message).toContain("at least 32 bytes");
	});

	it("calls a client secret function for every request", async () => {
		let calls = 0;
		const { client, provider } = setup({}, { clientSecret: async () => `secret-${++calls}`, tokenEndpointAuthMethod: "client_secret_post" });
		await login(client, provider);
		await client.refresh("refresh-token", "user-123");
		expect(provider.tokenRequests.map((request) => request.body.get("client_secret"))).toEqual(["secret-1", "secret-2"]);
		const empty = setup({}, { clientSecret: () => "" });
		expect((await failure(login(empty.client, empty.provider))).message).toContain("did not return a secret");
	});

	it("exports signJwt for secrets that are signed tokens, such as Apple's", async () => {
		const jwk = await privateJwk("ES256");
		const token = await signJwt({ iss: "TEAM", sub: "com.example.mail", aud: "https://appleid.apple.com" }, jwk, { keyId: "APPLEKEY" });
		const signer = await importSigningKey(jwk, "APPLEKEY");
		const { header, payload } = await verifyAssertion(token, { keys: [signer.publicJwk] }, "ES256");
		expect(header).toEqual({ alg: "ES256", typ: "JWT", kid: "APPLEKEY" });
		expect(payload.aud).toBe("https://appleid.apple.com");
	});
});

describe("token revocation", () => {
	it("revokes with the token, the hint and client authentication", async () => {
		const { client, provider } = setup({ revocation_endpoint: REVOCATION_ENDPOINT });
		await client.revoke("refresh-token", "refresh_token");
		const request = provider.revocationRequests[0]!;
		expect(request.headers.get("authorization")).toStartWith("Basic ");
		expect(request.body.get("token")).toBe("refresh-token");
		expect(request.body.get("token_type_hint")).toBe("refresh_token");
		provider.revocationResponse = () => ({ status: 204, body: {} });
		await client.revoke("access-token");
		expect(provider.revocationRequests[1]!.body.has("token_type_hint")).toBe(false);
	});

	it("reports refusals, a missing endpoint and a missing token", async () => {
		const { client, provider } = setup({ revocation_endpoint: REVOCATION_ENDPOINT });
		provider.revocationResponse = () => ({ status: 400, body: { error: "unsupported_token_type" } });
		const refused = await failure(client.revoke("token"));
		expect(refused.code).toBe("revocation_failed");
		expect(refused.providerError).toBe("unsupported_token_type");
		provider.revocationResponse = () => ({ status: 503, body: {} });
		expect((await failure(client.revoke("token"))).status).toBe(503);
		expect((await failure(client.revoke(""))).message).toContain("no token");
		expect((await failure(setup().client.revoke("token"))).message).toContain("no revocation endpoint");
		expect((await failure(setup({ revocation_endpoint: "http://127.0.0.1/revoke" }).client.revoke("token"))).message).toContain("must use https");
	});
});

describe("form_post response mode", () => {
	it("asks for form_post and refuses a provider that does not list it", async () => {
		const { client } = setup({}, { responseMode: "form_post" });
		expect(new URL((await client.startLogin()).url).searchParams.get("response_mode")).toBe("form_post");
		const listed = setup({ response_modes_supported: ["query", "form_post"] }, { responseMode: "form_post" });
		expect(new URL((await listed.client.startLogin()).url).searchParams.get("response_mode")).toBe("form_post");
		const unlisted = setup({ response_modes_supported: ["query", "fragment"] }, { responseMode: "form_post" });
		expect((await failure(unlisted.client.startLogin())).message).toContain("form_post");
		expect(() => setup({}, { responseMode: "fragment" as never })).toThrow("responseMode");
	});

	it("puts response_mode in the pushed request", async () => {
		const { client, provider } = setup(PAR, { responseMode: "form_post" });
		await client.startLogin();
		expect(provider.parRequests[0]!.body.get("response_mode")).toBe("form_post");
	});
});

type Routes = { login: (request: Request) => Promise<Response>; callback: (request: Request) => Promise<Response> };

function handlers(client: OidcClient, overrides: Partial<OidcHandlerOptions> = {}) {
	const results: CallbackResult[] = [];
	const errors: OidcError[] = [];
	const sso = createOidcHandlers({
		client,
		secret: SECRET,
		onLogin: (result) => {
			results.push(result);
			return new Response(null, { status: 303, headers: { location: result.returnTo } });
		},
		onError: (error) => {
			errors.push(error);
			return new Response(error.code, { status: 400 });
		},
		...overrides,
	});
	return { sso: sso as Routes, results, errors };
}

function cookieOf(response: Response): string {
	return response.headers.getSetCookie()[0]!.split(";")[0]!;
}

function form(url: string, body: URLSearchParams, cookie?: string): Request {
	return new Request(url, {
		method: "POST",
		headers: { "content-type": "application/x-www-form-urlencoded", ...(cookie ? { cookie } : {}) },
		body,
	});
}

describe("form_post through the handlers", () => {
	it("uses a SameSite=None cookie and finishes the login from a posted form", async () => {
		const { client, provider } = setup({}, { responseMode: "form_post" });
		const { sso, results } = handlers(client);
		const started = await sso.login(new Request("https://mail.example.com/auth/oidc/login?returnTo=/inbox"));
		expect(started.headers.getSetCookie()[0]).toEndWith("; HttpOnly; SameSite=None; Secure");
		const answer = provider.authorize(started.headers.get("location")!);
		answer.searchParams.set("user", JSON.stringify({ name: { firstName: "Ana" } }));
		const finished = await sso.callback(form(REDIRECT_URI, answer.searchParams, cookieOf(started)));
		expect(finished.status).toBe(303);
		expect(finished.headers.get("location")).toBe("/inbox");
		expect(finished.headers.getSetCookie()[0]).toContain("Max-Age=0; HttpOnly; SameSite=None; Secure");
		expect(JSON.parse(results[0]!.callbackParams.get("user")!).name.firstName).toBe("Ana");
		expect(results[0]!.identity.subject).toBe("user-123");
	});

	it("refuses an answer in the query in form_post mode, and a posted answer in query mode", async () => {
		const posted = setup({}, { responseMode: "form_post" });
		const first = handlers(posted.client);
		const started = await first.sso.login(new Request("https://mail.example.com/auth/oidc/login"));
		const answer = posted.provider.authorize(started.headers.get("location")!);
		await first.sso.callback(new Request(answer, { headers: { cookie: cookieOf(started) } }));
		expect(first.errors[0]!.code).toBe("invalid_callback");
		const json = new Request(REDIRECT_URI, { method: "POST", headers: { "content-type": "application/json", cookie: cookieOf(started) }, body: "{}" });
		await first.sso.callback(json);
		expect(first.errors[1]!.message).toContain("form");

		const query = setup();
		const second = handlers(query.client);
		const again = await second.sso.login(new Request("https://mail.example.com/auth/oidc/login"));
		expect(again.headers.getSetCookie()[0]).toEndWith("; HttpOnly; SameSite=Lax; Secure");
		const reply = query.provider.authorize(again.headers.get("location")!);
		await second.sso.callback(form(REDIRECT_URI, reply.searchParams, cookieOf(again)));
		expect(second.errors[0]!.message).toContain("GET request");
		expect(query.provider.tokenRequests).toHaveLength(0);
	});

	it("keeps Secure on the cookie for a form_post client on http localhost", async () => {
		const { client } = setup({}, { responseMode: "form_post", redirectUri: "http://localhost:3000/cb" });
		const { sso } = handlers(client);
		const started = await sso.login(new Request("http://localhost:3000/auth/oidc/login"));
		expect(started.headers.getSetCookie()[0]).toStartWith("oidc_login=");
		expect(started.headers.getSetCookie()[0]).toEndWith("SameSite=None; Secure");
	});
});

describe("logins started by the provider", () => {
	it("reads the hint and keeps a target on this site as a path", async () => {
		const { client } = setup();
		const read = (query: Record<string, string>) => client.readInitiatedLogin(new URLSearchParams({ iss: ISSUER, ...query }));
		expect(await read({ login_hint: "ana@example.com", target_link_uri: "https://mail.example.com/inbox?folder=work#top" })).toEqual({
			loginHint: "ana@example.com",
			returnTo: "/inbox?folder=work#top",
		});
		expect(await read({ target_link_uri: "/settings" })).toEqual({ returnTo: "/settings" });
		for (const target of [
			"https://evil.example.com/",
			"https://mail.example.com.evil.com/",
			"http://mail.example.com/inbox",
			"//evil.example.com/",
			"/\\evil.example.com",
			"javascript:alert(1)",
			"https://mail.example.com:8443/",
			"https://mail.example.com//evil.example.com/",
			"https://mail.example.com/\\evil.example.com",
			"https://user:pass@mail.example.com/inbox",
		]) {
			expect(await read({ target_link_uri: target })).toEqual({});
		}
		expect(await read({ login_hint: "ana\r\nx" })).toEqual({});
	});

	it("refuses a missing, repeated or foreign issuer", async () => {
		const { client } = setup();
		for (const query of ["", "iss=https://evil.example.com", `iss=${ISSUER}/`, `iss=${ISSUER}&iss=${ISSUER}`, `iss=${ISSUER}&login_hint=a&login_hint=b`]) {
			const error = await failure(client.readInitiatedLogin(new URLSearchParams(query)));
			expect(error.code).toBe("invalid_request");
		}
	});

	it("starts the login from a GET or a posted form and returns to the target", async () => {
		const { client, provider } = setup();
		const { sso, results } = handlers(client);
		const query = new URLSearchParams({ iss: ISSUER, login_hint: "ana@example.com", target_link_uri: "https://mail.example.com/inbox" });
		const viaGet = await sso.login(new Request(`https://mail.example.com/auth/oidc/login?${query}`));
		expect(viaGet.status).toBe(302);
		expect(new URL(viaGet.headers.get("location")!).searchParams.get("login_hint")).toBe("ana@example.com");
		const finished = await sso.callback(new Request(provider.authorize(viaGet.headers.get("location")!), { headers: { cookie: cookieOf(viaGet) } }));
		expect(finished.headers.get("location")).toBe("/inbox");
		expect(results).toHaveLength(1);

		const viaPost = await sso.login(form("https://mail.example.com/auth/oidc/login", query));
		expect(viaPost.status).toBe(303);
		expect(new URL(viaPost.headers.get("location")!).searchParams.get("login_hint")).toBe("ana@example.com");
	});

	it("lets loginOptions choose the hint, and refuses a foreign issuer or a body that is not a form", async () => {
		const { client } = setup();
		const { sso, errors } = handlers(client, { loginOptions: () => ({ loginHint: "chosen@example.com" }) });
		const started = await sso.login(new Request(`https://mail.example.com/auth/oidc/login?iss=${encodeURIComponent(ISSUER)}&login_hint=other@example.com`));
		expect(new URL(started.headers.get("location")!).searchParams.get("login_hint")).toBe("chosen@example.com");
		expect((await sso.login(new Request("https://mail.example.com/auth/oidc/login?iss=https://evil.example.com"))).status).toBe(400);
		expect(errors[0]!.code).toBe("invalid_request");
		const json = new Request("https://mail.example.com/auth/oidc/login", { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
		expect((await sso.login(json)).status).toBe(400);
		expect(errors[1]!.code).toBe("invalid_request");
	});
});
