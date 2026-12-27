import { OidcError, type OidcErrorCode } from "./errors.ts";
import { isRecord } from "./encoding.ts";

/** A function with the signature of the global `fetch`, for tests, proxies or custom TLS settings. */
export type Fetcher = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

const MAX_BODY_BYTES = 1024 * 1024;
const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

export function secureUrl(value: string, label: string, allowLoopbackHttp = true): URL {
	let url: URL;
	try {
		url = new URL(value);
	} catch {
		throw new OidcError("invalid_configuration", `${label} is not a valid URL`);
	}
	if (url.protocol !== "https:" && !(allowLoopbackHttp && url.protocol === "http:" && LOOPBACK.has(url.hostname))) {
		throw new OidcError("invalid_configuration", `${label} must use https`);
	}
	if (url.username || url.password) {
		throw new OidcError("invalid_configuration", `${label} must not contain credentials`);
	}
	return url;
}

export function safeReturnTo(value: string | null): string {
	if (!value || value.length > 1024 || !value.startsWith("/") || value.startsWith("//") || value.startsWith("/\\") || /[\u0000-\u001f\u007f\\]/u.test(value)) {
		return "/";
	}
	return value;
}

export async function readLimited(body: ReadableStream<Uint8Array> | null, limit: number): Promise<string | null> {
	if (!body) return "";
	const reader = body.getReader();
	const chunks: Uint8Array[] = [];
	let size = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		size += value.byteLength;
		if (size > limit) {
			await reader.cancel().catch(() => undefined);
			return null;
		}
		chunks.push(value);
	}
	const bytes = new Uint8Array(size);
	let offset = 0;
	for (const chunk of chunks) {
		bytes.set(chunk, offset);
		offset += chunk.byteLength;
	}
	return new TextDecoder().decode(bytes);
}

export async function requestJson(
	fetcher: Fetcher,
	url: string,
	init: RequestInit,
	timeoutMs: number,
	code: OidcErrorCode,
	what: string,
): Promise<{
	status: number;
	body: Record<string, unknown> | null;
	contentType: string;
	text: string;
}> {
	let response: Response;
	try {
		response = await fetcher(url, {
			...init,
			redirect: "manual",
			signal: AbortSignal.timeout(timeoutMs),
		});
	} catch (error) {
		throw new OidcError(code, `Could not reach the identity provider's ${what}`, { cause: error });
	}
	const contentType = (response.headers.get("content-type") ?? "").split(";")[0]!.trim().toLowerCase();
	const declared = Number(response.headers.get("content-length") ?? "0");
	if (declared > MAX_BODY_BYTES) {
		await response.body?.cancel();
		throw new OidcError(code, `The identity provider's ${what} sent too much data`, { status: response.status });
	}
	let text: string | null;
	try {
		text = await readLimited(response.body, MAX_BODY_BYTES);
	} catch (error) {
		throw new OidcError(code, `Could not read the answer of the identity provider's ${what}`, { cause: error, status: response.status });
	}
	if (text === null) {
		throw new OidcError(code, `The identity provider's ${what} sent too much data`, { status: response.status });
	}
	let body: Record<string, unknown> | null = null;
	if (contentType === "application/json" || contentType.endsWith("+json") || (!contentType && text.startsWith("{"))) {
		try {
			const parsed: unknown = JSON.parse(text);
			body = isRecord(parsed) ? parsed : null;
		} catch {
			body = null;
		}
	}
	return { status: response.status, body, contentType, text };
}
