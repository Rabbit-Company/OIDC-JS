import { beforeAll, describe, expect, it } from "bun:test";
import { createOidcHandlers, decodeJwt, JwksCache, OidcClient, OidcError, signJwt, verifyJws, type OidcClientOptions } from "../src/oidc.ts";
import { CLIENT_ID, CLIENT_SECRET, FakeProvider, ISSUER, REDIRECT_URI, sign, signingKey, type SigningKey } from "./provider";

const LEVELS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const;
const RFC_KID = "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o";
const keys: Record<string, SigningKey> = {};
let rs256: SigningKey;

beforeAll(async () => {
	for (const alg of LEVELS) keys[alg] = await signingKey(alg);
	rs256 = await signingKey("RS256");
});

function setup(signing: SigningKey[], metadata: Record<string, unknown> = {}, options: Partial<OidcClientOptions> = {}) {
	const provider = new FakeProvider(signing, metadata);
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

function base64url(bytes: ArrayBuffer | Uint8Array): string {
	return Buffer.from(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)).toString("base64url");
}

async function rfcExampleKey(): Promise<SigningKey> {
	const privateKey = await crypto.subtle.importKey("raw-seed" as "raw", new Uint8Array(32), { name: "ML-DSA-44" }, true, ["sign"]);
	const jwk = (await crypto.subtle.exportKey("jwk", privateKey)) as Record<string, unknown>;
	return { alg: "ML-DSA-44", kid: RFC_KID, privateKey, jwk: { kty: "AKP", alg: "ML-DSA-44", pub: jwk.pub, kid: RFC_KID } };
}

describe("ML-DSA ID tokens (RFC 9964)", () => {
	for (const alg of LEVELS) {
		it(`verifies an ${alg} ID token, logout token and signed userinfo`, async () => {
			const { client, provider } = setup([keys[alg]!], { userinfo_signing_alg_values_supported: [alg] });
			provider.userinfoResponse = { sub: "user-123", email: "ana@example.com" };
			const { identity, tokens } = await login(client, provider);
			expect(identity.subject).toBe("user-123");
			expect(decodeJwt(tokens.idToken).header.alg).toBe(alg);
			const logout = await client.verifyLogoutToken(await sign(keys[alg]!, provider.logoutClaims()));
			expect(logout.sessionId).toBe("session-1");
		});
	}

	it("derives the public key of the RFC 9964 example from its seed and matches its thumbprint", async () => {
		const example = await rfcExampleKey();
		const members = JSON.stringify({ alg: example.jwk.alg, kty: example.jwk.kty, pub: example.jwk.pub });
		expect(base64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(members)))).toBe(RFC_KID);
		const { client, provider } = setup([example]);
		const token = await sign(example, provider.idClaims("n"), { kid: RFC_KID });
		expect(Buffer.from(token.split(".")[2]!, "base64url").length).toBe(2420);
		expect((await client.verifyIdToken(token, { nonce: "n" })).subject).toBe("user-123");
	});

	it("refuses ML-DSA when the provider does not advertise it, and keys that do not match the token", async () => {
		const unadvertised = setup([keys["ML-DSA-44"]!], { id_token_signing_alg_values_supported: ["RS256"] });
		expect((await failure(login(unadvertised.client, unadvertised.provider))).message).toContain("not accepted");

		const advertised = { id_token_signing_alg_values_supported: [...LEVELS] };
		const cases: Array<[Record<string, unknown>, string]> = [
			[{ ...keys["ML-DSA-44"]!.jwk, alg: undefined }, "No key"],
			[{ ...keys["ML-DSA-44"]!.jwk, alg: "ML-DSA-65" }, "No key"],
			[{ ...keys["ML-DSA-44"]!.jwk, pub: base64url(new Uint8Array(1311)) }, "No key"],
			[{ ...keys["ML-DSA-44"]!.jwk, pub: keys["ML-DSA-65"]!.jwk.pub }, "No key"],
			[{ ...keys["ML-DSA-44"]!.jwk, pub: base64url(new Uint8Array(1312)) }, "not valid"],
		];
		for (const [jwk, message] of cases) {
			const { client, provider } = setup([keys["ML-DSA-44"]!], advertised);
			provider.keys = [{ ...keys["ML-DSA-44"]!, jwk: Object.fromEntries(Object.entries(jwk).filter(([, value]) => value !== undefined)) }];
			expect((await failure(login(client, provider))).message).toContain(message);
		}
	});

	it("refuses a token whose header names another ML-DSA level than its signature", async () => {
		const { client, provider } = setup([keys["ML-DSA-44"]!, keys["ML-DSA-65"]!]);
		const token = await sign(keys["ML-DSA-44"]!, provider.idClaims("n"));
		const [, payload, signature] = token.split(".");
		const relabelled = `${base64url(new TextEncoder().encode(JSON.stringify({ alg: "ML-DSA-65", kid: keys["ML-DSA-65"]!.kid, typ: "JWT" })))}.${payload}.${signature}`;
		expect((await failure(client.verifyIdToken(relabelled, { nonce: "n" }))).message).toContain("wrong length");
	});

	it("refuses every mutation of an ML-DSA token", async () => {
		const { client, provider } = setup([keys["ML-DSA-65"]!]);
		const token = await sign(keys["ML-DSA-65"]!, provider.idClaims("n"));
		const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
		let accepted = 0;
		for (let round = 0; round < 150; round++) {
			const chars = [...token];
			const index = crypto.getRandomValues(new Uint32Array(1))[0]! % chars.length;
			if (chars[index] === ".") continue;
			chars[index] = alphabet[(alphabet.indexOf(chars[index]!) + 1 + (round % 63)) % 64]!;
			try {
				await client.verifyIdToken(chars.join(""), { nonce: "n" });
				accepted++;
			} catch (error) {
				expect(error).toBeInstanceOf(OidcError);
			}
		}
		expect(accepted).toBe(0);
	});

	it("handles a back-channel logout with an ML-DSA-87 token, the largest kind", async () => {
		const { client, provider } = setup([keys["ML-DSA-87"]!]);
		const logouts: string[] = [];
		const sso = createOidcHandlers({
			client,
			secret: "a cookie sealing secret that is long enough",
			onLogin: () => new Response(),
			onLogout: (l) => void logouts.push(l.sessionId!),
		});
		const token = await sign(keys["ML-DSA-87"]!, provider.logoutClaims());
		expect(token.length).toBeGreaterThan(6000);
		const response = await sso.logout(
			new Request("https://mail.example.com/auth/oidc/logout", {
				method: "POST",
				headers: { "content-type": "application/x-www-form-urlencoded" },
				body: new URLSearchParams({ logout_token: token }),
			}),
		);
		expect(response.status).toBe(200);
		expect(logouts).toEqual(["session-1"]);
	});
});

describe("ML-DSA client keys", () => {
	async function privateJwk(alg: (typeof LEVELS)[number]) {
		const pair = (await crypto.subtle.generateKey({ name: alg }, true, ["sign", "verify"])) as CryptoKeyPair;
		const exported = (await crypto.subtle.exportKey("jwk", pair.privateKey)) as JsonWebKey & { pub: string; priv: string };
		return { ...exported, kid: `client-${alg}` };
	}

	async function verifyAssertion(token: string, jwks: { keys: unknown[] }, alg: (typeof LEVELS)[number]) {
		return verifyJws(token, new JwksCache("https://keys.example.com/jwks", { fetch: async () => Response.json(jwks) }), [alg]);
	}

	for (const alg of LEVELS) {
		it(`signs private_key_jwt assertions with ${alg}`, async () => {
			const { client, provider } = setup([rs256], {}, { clientSecret: undefined, clientPrivateKey: await privateJwk(alg) });
			await login(client, provider);
			const jwks = await client.clientJwks();
			expect(jwks.keys[0]).toEqual({ kty: "AKP", alg, pub: expect.any(String), kid: `client-${alg}`, use: "sig" });
			const { header, payload } = await verifyAssertion(provider.tokenRequests[0]!.body.get("client_assertion")!, jwks, alg);
			expect(header.alg).toBe(alg);
			expect(payload.aud).toBe(ISSUER);
		});
	}

	it("accepts a seed without pub, the RFC 9964 example seed included, and an ML-DSA CryptoKey", async () => {
		const seedOnly = { kty: "AKP", alg: "ML-DSA-44", priv: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", kid: RFC_KID };
		const { client, provider } = setup([rs256], {}, { clientSecret: undefined, clientPrivateKey: seedOnly });
		await login(client, provider);
		const jwks = await client.clientJwks();
		expect(jwks.keys[0]!.pub).toBe((await rfcExampleKey()).jwk.pub as string);
		await verifyAssertion(provider.tokenRequests[0]!.body.get("client_assertion")!, jwks, "ML-DSA-44");

		const pair = (await crypto.subtle.generateKey({ name: "ML-DSA-65" }, false, ["sign", "verify"])) as CryptoKeyPair;
		const locked = setup([rs256], {}, { clientSecret: undefined, clientPrivateKey: pair.privateKey });
		await login(locked.client, locked.provider);
		expect(decodeJwt(locked.provider.tokenRequests[0]!.body.get("client_assertion")!).header.alg).toBe("ML-DSA-65");
	});

	it("refuses ML-DSA client keys that do not follow RFC 9964", async () => {
		const good = await privateJwk("ML-DSA-44");
		const other = await privateJwk("ML-DSA-44");
		const cases: Array<[Record<string, unknown>, string]> = [
			[{ ...good, alg: undefined }, "needs alg"],
			[{ ...good, alg: "EdDSA" }, "needs alg"],
			[{ ...good, priv: base64url(new Uint8Array(64)) }, "32-byte ML-DSA seed"],
			[{ ...good, priv: "not base64!" }, "32-byte ML-DSA seed"],
			[{ ...good, pub: other.pub }, "does not belong to its seed"],
			[{ kty: "AKP", alg: "ML-DSA-44", pub: good.pub }, "private JWK"],
		];
		for (const [key, message] of cases) {
			const { client, provider } = setup([rs256], {}, { clientSecret: undefined, clientPrivateKey: key as JsonWebKey });
			const error = await failure(login(client, provider));
			expect(error.code).toBe("invalid_configuration");
			expect(error.message).toContain(message);
		}
	});

	it("refuses an ML-DSA assertion when the provider lists other assertion algorithms", async () => {
		const { client, provider } = setup(
			[rs256],
			{ token_endpoint_auth_signing_alg_values_supported: ["ES256"] },
			{ clientSecret: undefined, clientPrivateKey: await privateJwk("ML-DSA-87") },
		);
		expect((await failure(login(client, provider))).message).toContain("does not accept ML-DSA-87");
	});

	it("signs any JWT with an ML-DSA key through signJwt", async () => {
		const jwk = await privateJwk("ML-DSA-87");
		const token = await signJwt({ hello: "world" }, jwk);
		const { payload } = await verifyAssertion(token, { keys: [{ kty: "AKP", alg: "ML-DSA-87", pub: jwk.pub, kid: jwk.kid }] }, "ML-DSA-87");
		expect(payload.hello).toBe("world");
	});
});
