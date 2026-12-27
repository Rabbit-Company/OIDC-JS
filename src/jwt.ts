import { OidcError } from "./errors.ts";
import { fromBase64Url, fromUtf8, isRecord, toBase64Url, utf8 } from "./encoding.ts";
import { requestJson, secureUrl, type Fetcher } from "./http.ts";

/**
 * Signature algorithms this package can verify.
 *
 * Symmetric algorithms such as HS256 and the `none` algorithm are never accepted. The post-quantum ML-DSA algorithms of
 * RFC 9964 need a runtime with ML-DSA in Web Crypto, such as Bun 1.5, Node.js 24 or Deno 2.9.
 */
export type JwsAlgorithm =
	"RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" | "ES256" | "ES384" | "ES512" | "EdDSA" | "Ed25519" | "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87";

/** Every algorithm in {@link JwsAlgorithm}. */
export const SUPPORTED_ALGORITHMS: readonly JwsAlgorithm[] = [
	"RS256",
	"RS384",
	"RS512",
	"PS256",
	"PS384",
	"PS512",
	"ES256",
	"ES384",
	"ES512",
	"EdDSA",
	"Ed25519",
	"ML-DSA-44",
	"ML-DSA-65",
	"ML-DSA-87",
];

/** A public key from a JSON Web Key Set. */
export interface PublicJwk {
	/** The key type: `RSA`, `EC`, `OKP` or `AKP`. */
	kty: string;
	/** The key id that tokens name in their header. */
	kid?: string;
	/** What the key is for. Only `sig` keys verify tokens. */
	use?: string;
	/** The algorithm the key is for. */
	alg?: string;
	/** The operations the key may be used for. */
	key_ops?: string[];
	/** The curve of an `EC` or `OKP` key. */
	crv?: string;
	/** The modulus of an `RSA` key. */
	n?: string;
	/** The exponent of an `RSA` key. */
	e?: string;
	/** The x coordinate of an `EC` key, or the public key of an `OKP` key. */
	x?: string;
	/** The y coordinate of an `EC` key. */
	y?: string;
	/** The public key of an `AKP` key, as RFC 9964 describes. */
	pub?: string;
	/** Any other member of the key. */
	[member: string]: unknown;
}

/** A decoded token whose signature has been verified. */
export interface VerifiedJwt {
	/** The decoded protected header. */
	header: Record<string, unknown>;
	/** The decoded claims. */
	payload: Record<string, unknown>;
}

const ML_DSA: Record<string, { publicKey: number; signature: number }> = {
	"ML-DSA-44": { publicKey: 1312, signature: 2420 },
	"ML-DSA-65": { publicKey: 1952, signature: 3309 },
	"ML-DSA-87": { publicKey: 2592, signature: 4627 },
};

function isMlDsa(alg: string): alg is "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" {
	return Object.hasOwn(ML_DSA, alg);
}

let mlDsaSupport: Promise<boolean> | null = null;

/** Whether this runtime has ML-DSA in Web Crypto. */
export function mlDsaSupported(): Promise<boolean> {
	mlDsaSupport ??= crypto.subtle.importKey("raw-seed" as "raw", new Uint8Array(32), { name: "ML-DSA-44" }, false, ["sign"]).then(
		() => true,
		() => false,
	);
	return mlDsaSupport;
}

async function requireMlDsa(alg: string): Promise<void> {
	if (isMlDsa(alg) && !(await mlDsaSupported())) {
		throw new OidcError("invalid_configuration", `${alg} needs a runtime with ML-DSA in Web Crypto, such as Bun 1.5, Node.js 24 or Deno 2.9`);
	}
}

interface AlgorithmSpec {
	kty: "RSA" | "EC" | "OKP" | "AKP";
	crv?: string;
	importParams: RsaHashedImportParams | EcKeyImportParams | Algorithm;
	verifyParams: AlgorithmIdentifier | RsaPssParams | EcdsaParams;
	signatureLength?: number;
}

function spec(alg: JwsAlgorithm): AlgorithmSpec {
	switch (alg) {
		case "RS256":
		case "RS384":
		case "RS512":
			return {
				kty: "RSA",
				importParams: {
					name: "RSASSA-PKCS1-v1_5",
					hash: `SHA-${alg.slice(2)}`,
				},
				verifyParams: { name: "RSASSA-PKCS1-v1_5" },
			};
		case "PS256":
		case "PS384":
		case "PS512":
			return {
				kty: "RSA",
				importParams: { name: "RSA-PSS", hash: `SHA-${alg.slice(2)}` },
				verifyParams: { name: "RSA-PSS", saltLength: Number(alg.slice(2)) / 8 },
			};
		case "ES256":
			return {
				kty: "EC",
				crv: "P-256",
				importParams: { name: "ECDSA", namedCurve: "P-256" },
				verifyParams: { name: "ECDSA", hash: "SHA-256" },
				signatureLength: 64,
			};
		case "ES384":
			return {
				kty: "EC",
				crv: "P-384",
				importParams: { name: "ECDSA", namedCurve: "P-384" },
				verifyParams: { name: "ECDSA", hash: "SHA-384" },
				signatureLength: 96,
			};
		case "ES512":
			return {
				kty: "EC",
				crv: "P-521",
				importParams: { name: "ECDSA", namedCurve: "P-521" },
				verifyParams: { name: "ECDSA", hash: "SHA-512" },
				signatureLength: 132,
			};
		case "EdDSA":
		case "Ed25519":
			return {
				kty: "OKP",
				crv: "Ed25519",
				importParams: { name: "Ed25519" },
				verifyParams: { name: "Ed25519" },
				signatureLength: 64,
			};
		case "ML-DSA-44":
		case "ML-DSA-65":
		case "ML-DSA-87":
			return {
				kty: "AKP",
				importParams: { name: alg },
				verifyParams: { name: alg },
				signatureLength: ML_DSA[alg]!.signature,
			};
	}
}

function isSupported(alg: unknown): alg is JwsAlgorithm {
	return typeof alg === "string" && (SUPPORTED_ALGORITHMS as readonly string[]).includes(alg);
}

function sameFamily(left: string, right: string): boolean {
	const ed = (value: string) => (value === "EdDSA" || value === "Ed25519" ? "EdDSA" : value);
	return ed(left) === ed(right);
}

function invalid(message: string, cause?: unknown): OidcError {
	return new OidcError("invalid_token", message, cause === undefined ? {} : { cause });
}

function decodeSegment(segment: string, what: string): Record<string, unknown> {
	let parsed: unknown;
	try {
		parsed = JSON.parse(fromUtf8(fromBase64Url(segment)));
	} catch (error) {
		throw invalid(`The token ${what} is not valid JSON`, error);
	}
	if (!isRecord(parsed)) {
		throw invalid(`The token ${what} is not a JSON object`);
	}
	return parsed;
}

/**
 * Decodes a compact JWS without verifying it.
 *
 * Use this only to read a token for display or routing. Never trust the claims it returns.
 *
 * @param token - The token in compact serialization.
 * @returns The header and payload.
 * @throws {OidcError} With code `invalid_token` when the token is malformed.
 */
export function decodeJwt(token: string): VerifiedJwt {
	if (typeof token !== "string" || token.length > 64 * 1024) {
		throw invalid("The token is malformed");
	}
	const parts = token.split(".");
	if (parts.length !== 3 || parts.some((part) => part.length === 0)) {
		throw invalid("The token is malformed");
	}
	return {
		header: decodeSegment(parts[0]!, "header"),
		payload: decodeSegment(parts[1]!, "payload"),
	};
}

function publicMembers(jwk: PublicJwk, alg: JwsAlgorithm): JsonWebKey | null {
	const wanted = spec(alg);
	if (jwk.kty !== wanted.kty) return null;
	if (wanted.crv && jwk.crv !== wanted.crv) return null;
	if (wanted.kty === "RSA") {
		if (typeof jwk.n !== "string" || typeof jwk.e !== "string") return null;
		try {
			const modulus = fromBase64Url(jwk.n);
			const leading = modulus.findIndex((byte) => byte !== 0);
			if (leading < 0 || (modulus.length - leading) * 8 < 2048) return null;
		} catch {
			return null;
		}
		return { kty: "RSA", n: jwk.n, e: jwk.e, ext: true };
	}
	if (wanted.kty === "EC") {
		if (typeof jwk.x !== "string" || typeof jwk.y !== "string") return null;
		return { kty: "EC", crv: jwk.crv, x: jwk.x, y: jwk.y, ext: true };
	}
	if (wanted.kty === "AKP") {
		if (jwk.alg !== alg || typeof jwk.pub !== "string") return null;
		try {
			if (fromBase64Url(jwk.pub).length !== ML_DSA[alg]!.publicKey) return null;
		} catch {
			return null;
		}
		return { kty: "AKP", alg, pub: jwk.pub, ext: true } as JsonWebKey;
	}
	if (typeof jwk.x !== "string") return null;
	return { kty: "OKP", crv: jwk.crv, x: jwk.x, ext: true };
}

function usable(jwk: PublicJwk, alg: JwsAlgorithm, kid: string | undefined): boolean {
	if (kid !== undefined && jwk.kid !== kid) return false;
	if (jwk.use !== undefined && jwk.use !== "sig") return false;
	if (jwk.alg !== undefined && !sameFamily(jwk.alg, alg)) return false;
	if (jwk.key_ops !== undefined && !(Array.isArray(jwk.key_ops) && jwk.key_ops.includes("verify"))) return false;
	return publicMembers(jwk, alg) !== null;
}

/**
 * Loads and caches a provider's JSON Web Key Set.
 *
 * Keys are kept for `ttlMs`. When a token names a key id that is not in the cached set, the set is
 * fetched again at once, but such extra fetches happen at most once every `cooldownMs`, so forged key ids cannot make the client
 * hammer the provider. Tokens that came straight from the provider, such as an ID token from the token endpoint, have their own
 * allowance, so forged tokens sent to a public endpoint cannot use it up and delay a key rotation.
 */
export class JwksCache {
	readonly #uri: string;
	readonly #fetcher: Fetcher;
	readonly #ttlMs: number;
	readonly #cooldownMs: number;
	readonly #timeoutMs: number;
	#keys: PublicJwk[] = [];
	#loadedAt = 0;
	#forcedAt = { provider: Number.NEGATIVE_INFINITY, other: Number.NEGATIVE_INFINITY };
	#loading: Promise<PublicJwk[]> | null = null;
	#imported = new Map<string, Promise<CryptoKey>>();

	/**
	 * Creates a cache for one key set. Nothing is fetched until keys are needed.
	 *
	 * @param uri - The `jwks_uri` of the provider.
	 * @param options - Cache timing and the fetch function to use.
	 */
	constructor(
		uri: string,
		options: {
			fetch?: Fetcher;
			ttlMs?: number;
			cooldownMs?: number;
			timeoutMs?: number;
		} = {},
	) {
		this.#uri = secureUrl(uri, "The jwks_uri").href;
		this.#fetcher = options.fetch ?? ((input, init) => fetch(input, init));
		this.#ttlMs = options.ttlMs ?? 10 * 60_000;
		this.#cooldownMs = options.cooldownMs ?? 30_000;
		this.#timeoutMs = options.timeoutMs ?? 10_000;
	}

	async #load(): Promise<PublicJwk[]> {
		const { status, body } = await requestJson(
			this.#fetcher,
			this.#uri,
			{ headers: { accept: "application/json" } },
			this.#timeoutMs,
			"discovery_failed",
			"key set",
		);
		if (status !== 200 || !body || !Array.isArray(body.keys)) {
			throw new OidcError("discovery_failed", "The identity provider's key set could not be loaded", { status });
		}
		const keys = body.keys.filter((key): key is PublicJwk => isRecord(key) && typeof key.kty === "string").slice(0, 100);
		this.#keys = keys;
		this.#loadedAt = Date.now();
		this.#imported.clear();
		return keys;
	}

	async #refresh(): Promise<PublicJwk[]> {
		this.#loading ??= this.#load().finally(() => {
			this.#loading = null;
		});
		return this.#loading;
	}

	/**
	 * Returns the cached keys, loading them when the cache is empty or expired.
	 */
	async keys(): Promise<PublicJwk[]> {
		if (this.#loadedAt === 0 || Date.now() - this.#loadedAt > this.#ttlMs) {
			return this.#refresh();
		}
		return this.#keys;
	}

	/**
	 * Returns the keys that fit a token header, fetching the set again once when a named key is missing.
	 *
	 * @param fromProvider - Whether the token came straight from the provider rather than from a caller.
	 */
	async candidates(alg: JwsAlgorithm, kid: string | undefined, fromProvider = false): Promise<PublicJwk[]> {
		let found = (await this.keys()).filter((jwk) => usable(jwk, alg, kid));
		const source = fromProvider ? "provider" : "other";
		if (found.length === 0 && kid !== undefined && Date.now() - this.#forcedAt[source] >= this.#cooldownMs) {
			this.#forcedAt[source] = Date.now();
			found = (await this.#refresh()).filter((jwk) => usable(jwk, alg, kid));
		}
		return found.slice(0, 10);
	}

	/**
	 * Imports a key for verification, reusing earlier imports of the same key.
	 */
	importKey(jwk: PublicJwk, alg: JwsAlgorithm): Promise<CryptoKey> {
		const members = publicMembers(jwk, alg)!;
		const cacheKey = `${alg}|${JSON.stringify(members)}`;
		let key = this.#imported.get(cacheKey);
		if (!key) {
			key = crypto.subtle.importKey("jwk", members, spec(alg).importParams, false, ["verify"]);
			key.catch(() => this.#imported.delete(cacheKey));
			this.#imported.set(cacheKey, key);
		}
		return key;
	}

	/** Forgets the cached keys. */
	clear(): void {
		this.#keys = [];
		this.#loadedAt = 0;
		this.#imported.clear();
	}
}

/**
 * Verifies the signature of a compact JWS against a provider's key set.
 *
 * Only the header and signature are checked here. Claims such as `iss`, `aud` and `exp` are
 * checked by the caller.
 *
 * @param token - The token in compact serialization.
 * @param keys - The provider's key set.
 * @param algorithms - The algorithms to accept.
 * @param options - Set `fromProvider` when the token came straight from the provider, such as an ID token from the token endpoint.
 * @returns The verified header and payload.
 * @throws {OidcError} With code `invalid_token` when the token is malformed, uses another algorithm or has a bad signature.
 */
export async function verifyJws(
	token: string,
	keys: JwksCache,
	algorithms: readonly JwsAlgorithm[],
	options: { fromProvider?: boolean } = {},
): Promise<VerifiedJwt> {
	const { header, payload } = decodeJwt(token);
	const alg = header.alg;
	if (!isSupported(alg) || !algorithms.includes(alg)) {
		throw invalid(`The token is signed with an algorithm that is not accepted (${typeof alg === "string" ? alg : "none"})`);
	}
	if (header.crit !== undefined) {
		throw invalid("The token has critical header parameters this client does not understand");
	}
	if (header.kid !== undefined && typeof header.kid !== "string") {
		throw invalid("The token key id is not a string");
	}
	const [encodedHeader, encodedPayload, encodedSignature] = token.split(".") as [string, string, string];
	let signature: Uint8Array<ArrayBuffer>;
	try {
		signature = fromBase64Url(encodedSignature);
	} catch (error) {
		throw invalid("The token signature is malformed", error);
	}
	await requireMlDsa(alg);
	const expectedLength = spec(alg).signatureLength;
	if (expectedLength !== undefined && signature.length !== expectedLength) {
		throw invalid("The token signature has the wrong length");
	}
	const candidates = await keys.candidates(alg, header.kid, options.fromProvider === true);
	if (candidates.length === 0) {
		throw invalid("No key of the identity provider fits the token");
	}
	const signingInput = utf8(`${encodedHeader}.${encodedPayload}`);
	for (const jwk of candidates) {
		let key: CryptoKey;
		try {
			key = await keys.importKey(jwk, alg);
		} catch {
			continue;
		}
		if (await crypto.subtle.verify(spec(alg).verifyParams, key, signature, signingInput)) {
			return { header, payload };
		}
	}
	throw invalid("The token signature is not valid");
}

/** A private key ready to sign, with the algorithm it signs with. */
export interface ClientSigningKey {
	/** The private key, imported for signing. */
	key: CryptoKey;
	/** The algorithm it signs with. */
	alg: JwsAlgorithm;
	/** The key id put in the header of signed tokens. */
	kid?: string;
	/** The public half as a JWK, or `null` when it cannot be read from a non-extractable `CryptoKey`. */
	publicJwk: PublicJwk | null;
}

const PRIVATE_MEMBERS = ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"];
const CURVE_ALGORITHMS: Record<string, JwsAlgorithm> = { "P-256": "ES256", "P-384": "ES384", "P-521": "ES512", Ed25519: "EdDSA" };

function keyAlgorithm(key: CryptoKey): JwsAlgorithm | null {
	const algorithm = key.algorithm as KeyAlgorithm & { hash?: { name: string }; namedCurve?: string; modulusLength?: number };
	const bits = algorithm.hash?.name.replace("SHA-", "");
	if (algorithm.name === "RSASSA-PKCS1-v1_5" || algorithm.name === "RSA-PSS") {
		if ((algorithm.modulusLength ?? 0) < 2048 || !["256", "384", "512"].includes(bits ?? "")) return null;
		return `${algorithm.name === "RSA-PSS" ? "PS" : "RS"}${bits}` as JwsAlgorithm;
	}
	if (algorithm.name === "ECDSA") return CURVE_ALGORITHMS[algorithm.namedCurve ?? ""] ?? null;
	if (algorithm.name === "Ed25519") return "EdDSA";
	if (isMlDsa(algorithm.name)) return algorithm.name;
	return null;
}

function jwkAlgorithm(jwk: JsonWebKey): JwsAlgorithm | null {
	if (jwk.kty === "AKP") return typeof jwk.alg === "string" && isMlDsa(jwk.alg) ? jwk.alg : null;
	if (jwk.alg !== undefined) return isSupported(jwk.alg) ? (jwk.alg === "Ed25519" ? "EdDSA" : jwk.alg) : null;
	if (jwk.kty === "RSA") return "RS256";
	return CURVE_ALGORITHMS[jwk.crv ?? ""] ?? null;
}

function publicPart(jwk: Record<string, unknown>, alg: JwsAlgorithm, kid: string | undefined): PublicJwk {
	const copy: Record<string, unknown> = { ...jwk };
	for (const member of [...PRIVATE_MEMBERS, "key_ops", "ext"]) delete copy[member];
	return { ...(copy as PublicJwk), alg, use: "sig", ...(kid === undefined ? {} : { kid }) };
}

type AkpJwk = JsonWebKey & { priv?: string; pub?: string };

async function withMlDsaPublicKey(jwk: AkpJwk, alg: JwsAlgorithm): Promise<AkpJwk> {
	let seed: Uint8Array<ArrayBuffer>;
	try {
		seed = fromBase64Url(jwk.priv ?? "");
	} catch {
		seed = new Uint8Array(0);
	}
	if (seed.length !== 32) throw new OidcError("invalid_configuration", "The signing key priv must be the 32-byte ML-DSA seed of RFC 9964");
	const derived = (await crypto.subtle.exportKey("jwk", await crypto.subtle.importKey("raw-seed" as "raw", seed, { name: alg }, true, ["sign"]))) as AkpJwk;
	if (jwk.pub !== undefined && jwk.pub !== derived.pub) throw new OidcError("invalid_configuration", "The signing key pub does not belong to its seed");
	return { ...jwk, pub: derived.pub };
}

/**
 * Prepares a private key for signing.
 *
 * @param input - A private `CryptoKey` with the `sign` usage, or a private JWK. A JWK without `alg` signs with RS256 for RSA,
 * ES256, ES384 or ES512 for its curve, or EdDSA for Ed25519. An ML-DSA JWK has `kty` AKP, `alg` and the 32-byte seed in `priv`,
 * as RFC 9964 describes, and `pub` may be left out.
 * @param kid - The key id to put in the token header. Default: the `kid` of the JWK.
 * @throws {OidcError} With code `invalid_configuration` when the key cannot sign with a supported algorithm.
 */
export async function importSigningKey(input: CryptoKey | JsonWebKey, kid?: string): Promise<ClientSigningKey> {
	const refuse = (reason: string) => new OidcError("invalid_configuration", `The signing key ${reason}`);
	if (typeof CryptoKey !== "undefined" && input instanceof CryptoKey) {
		if (input.type !== "private" || !input.usages.includes("sign")) throw refuse("must be a private key with the sign usage");
		const alg = keyAlgorithm(input);
		if (!alg) throw refuse("uses an algorithm that is not supported, or an RSA key under 2048 bits");
		let publicJwk: PublicJwk | null = null;
		if (input.extractable) publicJwk = publicPart((await crypto.subtle.exportKey("jwk", input)) as Record<string, unknown>, alg, kid);
		return { key: input, alg, ...(kid === undefined ? {} : { kid }), publicJwk };
	}
	if (!isRecord(input) || typeof (input.kty === "AKP" ? input.priv : input.d) !== "string") throw refuse("must be a private JWK or a CryptoKey");
	const alg = jwkAlgorithm(input);
	if (!alg) throw refuse(input.kty === "AKP" ? "needs alg ML-DSA-44, ML-DSA-65 or ML-DSA-87" : "uses an algorithm that is not supported");
	await requireMlDsa(alg);
	const keyId = kid ?? (typeof input.kid === "string" ? input.kid : undefined);
	if (isMlDsa(alg)) input = await withMlDsaPublicKey(input as AkpJwk, alg);
	if (!publicMembers(input as PublicJwk, alg)) throw refuse(`does not fit ${alg}, or is an RSA key under 2048 bits`);
	const material: Record<string, unknown> = { ...input };
	for (const member of ["key_ops", "ext", "alg", "use", "kid"]) delete material[member];
	if (isMlDsa(alg)) material.alg = alg;
	let key: CryptoKey;
	try {
		key = await crypto.subtle.importKey("jwk", material as JsonWebKey, spec(alg).importParams, false, ["sign"]);
	} catch (error) {
		throw new OidcError("invalid_configuration", "The signing key could not be imported", { cause: error });
	}
	return { key, alg, ...(keyId === undefined ? {} : { kid: keyId }), publicJwk: publicPart(input as Record<string, unknown>, alg, keyId) };
}

/**
 * Signs claims as a compact JWS with a prepared key.
 *
 * @param claims - The token payload.
 * @param signer - A key from {@link importSigningKey}.
 * @param type - The `typ` header. Default: `JWT`.
 */
export async function signWithKey(claims: Record<string, unknown>, signer: ClientSigningKey, type = "JWT"): Promise<string> {
	const header = toBase64Url(utf8(JSON.stringify({ alg: signer.alg, typ: type, ...(signer.kid === undefined ? {} : { kid: signer.kid }) })));
	const payload = toBase64Url(utf8(JSON.stringify(claims)));
	const signature = await crypto.subtle.sign(spec(signer.alg).verifyParams, signer.key, utf8(`${header}.${payload}`));
	return `${header}.${payload}.${toBase64Url(new Uint8Array(signature))}`;
}

/**
 * Signs claims as a compact JWS.
 *
 * Use it for client secrets that are themselves signed tokens, such as the one Sign in with Apple expects.
 *
 * @example
 * ```ts
 * const now = Math.floor(Date.now() / 1000);
 * const secret = await signJwt(
 *   { iss: teamId, sub: servicesId, aud: "https://appleid.apple.com", iat: now, exp: now + 86400 * 180 },
 *   applePrivateKeyJwk,
 *   { keyId },
 * );
 * ```
 *
 * @param claims - The token payload.
 * @param key - A private `CryptoKey` or private JWK, as {@link importSigningKey} accepts.
 * @param options - The key id and the `typ` header.
 */
export async function signJwt(claims: Record<string, unknown>, key: CryptoKey | JsonWebKey, options: { keyId?: string; type?: string } = {}): Promise<string> {
	return signWithKey(claims, await importSigningKey(key, options.keyId), options.type);
}

/**
 * Signs claims with HS256, for `client_secret_jwt` client authentication.
 *
 * @param claims - The token payload.
 * @param secret - The client secret, at least 32 bytes.
 */
export async function signWithSecret(claims: Record<string, unknown>, secret: string): Promise<string> {
	const material = utf8(secret);
	if (material.length < 32) throw new OidcError("invalid_configuration", "client_secret_jwt needs a client secret of at least 32 bytes");
	const key = await crypto.subtle.importKey("raw", material, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
	const header = toBase64Url(utf8(JSON.stringify({ alg: "HS256", typ: "JWT" })));
	const payload = toBase64Url(utf8(JSON.stringify(claims)));
	const signature = await crypto.subtle.sign("HMAC", key, utf8(`${header}.${payload}`));
	return `${header}.${payload}.${toBase64Url(new Uint8Array(signature))}`;
}
