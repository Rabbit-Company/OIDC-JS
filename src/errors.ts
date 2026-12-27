/**
 * Why an OpenID Connect operation failed.
 *
 * - `invalid_configuration`: the client options or the provider metadata are not usable.
 * - `discovery_failed`: the provider's discovery document or key set could not be loaded.
 * - `provider_error`: the provider sent the user back with an error, such as `access_denied`.
 * - `invalid_callback`: the callback did not match the pending login, or it had no code.
 * - `login_expired`: the pending login is older than its maximum age.
 * - `token_request_failed`: the token endpoint refused the request or sent an unusable answer.
 * - `invalid_token`: an ID token or logout token failed signature or claim checks.
 * - `replayed_token`: a logout token was already used.
 * - `userinfo_failed`: the userinfo endpoint refused the request or sent an unusable answer.
 */
export type OidcErrorCode =
	| "invalid_configuration"
	| "discovery_failed"
	| "provider_error"
	| "invalid_callback"
	| "login_expired"
	| "token_request_failed"
	| "invalid_token"
	| "replayed_token"
	| "userinfo_failed"
	| "authorization_request_failed"
	| "revocation_failed"
	| "invalid_request";

/**
 * Error thrown by every operation of this package.
 *
 * The message is written by this package and is safe to show to users. Text that came from the
 * identity provider is kept apart in `providerError` and `providerDescription`, because a provider
 * can put anything there.
 */
export class OidcError extends Error {
	/** Why the operation failed. */
	readonly code: OidcErrorCode;
	/** The `error` value sent by the provider, when there was one. */
	readonly providerError?: string;
	/** The `error_description` value sent by the provider, when there was one. */
	readonly providerDescription?: string;
	/** The HTTP status of the provider's answer, when there was one. */
	readonly status?: number;

	/**
	 * Creates an error with a code and, when the provider answered, what it said.
	 *
	 * @param code - What kind of failure this is.
	 * @param message - A message written by this package, safe to show to users.
	 * @param details - The provider's error, its description, the HTTP status and the underlying cause.
	 */
	constructor(
		code: OidcErrorCode,
		message: string,
		details: {
			providerError?: string;
			providerDescription?: string;
			status?: number;
			cause?: unknown;
		} = {},
	) {
		super(message, details.cause === undefined ? undefined : { cause: details.cause });
		this.name = "OidcError";
		this.code = code;
		if (details.providerError !== undefined) this.providerError = details.providerError;
		if (details.providerDescription !== undefined) this.providerDescription = details.providerDescription;
		if (details.status !== undefined) this.status = details.status;
	}
}
