/**
 * OAuth 2.1 authorization-code client with PKCE for a remote MCP server
 * (SYSTEM_ARCHITECTURE Target 1, Phase 13-03).
 *
 * - PKCE `S256` only, with a random `state` per authorization.
 * - The redirect target is a loopback listener on `127.0.0.1` that accepts one
 *   `GET /callback`. Duplicate query parameters, an OAuth `error`, a wrong
 *   `state` and a missing or different RFC 9207 `iss` all abort the flow.
 * - Token and refresh requests use `node:https` over a socket this module
 *   opens itself. There is no `fetch`, no ambient proxy agent, no redirect
 *   following and the response is capped at 1 MiB. With a `TlsPinConfig` the
 *   connection is pinned as in `tls-pin.ts`.
 * - Tokens live only in the sealed vault. Refreshes are single-flight per
 *   `token_key` inside this process.
 *
 * Every failure is an `OAuthClientError` with a stable code and a fixed
 * message. Messages never include codes, verifiers or tokens.
 */
import { randomBytes } from "node:crypto";
import {
	createServer,
	type IncomingMessage,
	type Server,
	type ServerResponse,
} from "node:http";
import { request as httpsRequest } from "node:https";
import { isIP } from "node:net";
import { connect as tlsConnect } from "node:tls";
import {
	LIMITS,
	validateOAuthClientProfile,
} from "../../core/src/artifacts.js";
import { parseBounded } from "../../core/src/canonical.js";
import type {
	Clock,
	OAuthClientProfile,
	TlsPinConfig,
} from "../../core/src/contracts.js";
import {
	base64urlEncode,
	constantTimeEqual,
	sha256Bytes,
} from "../../core/src/crypto.js";
import { buildTlsConnectionOptions } from "./tls-pin.js";
import {
	deriveTokenKey,
	type OAuthTokenSet,
	type OAuthTokenVault,
	type TokenScopeBinding,
} from "./token-vault.js";

const ERROR_MESSAGES = {
	INVALID_PROFILE: "OAuth client profile or TLS pin is invalid",
	INVALID_STATE: "callback state is missing, malformed or does not match",
	ISSUER_MISMATCH: "callback issuer is missing or does not match the profile",
	DUPLICATE_CALLBACK_PARAM: "callback contains a repeated query parameter",
	CALLBACK_ERROR: "authorization callback failed or could not be received",
	CALLBACK_TIMEOUT: "authorization callback did not arrive in time",
	TOKEN_EXCHANGE_FAILED: "authorization code exchange failed",
	TOKEN_REFRESH_FAILED: "token refresh failed",
	TOKEN_EXPIRED_NO_REFRESH: "token is expired and has no refresh token",
	SCOPE_MISMATCH: "granted scope does not cover the required scope",
	REDIRECT_REJECTED: "token endpoint redirects are not followed",
} as const;

export type OAuthClientErrorCode = keyof typeof ERROR_MESSAGES;

export class OAuthClientError extends Error {
	readonly code: OAuthClientErrorCode;

	constructor(code: OAuthClientErrorCode, options?: ErrorOptions) {
		super(`${code}: ${ERROR_MESSAGES[code]}`, options);
		this.name = "OAuthClientError";
		this.code = code;
	}
}

/** Largest token endpoint response body accepted. */
export const MAX_TOKEN_RESPONSE_BYTES = 1_048_576;
export const DEFAULT_CALLBACK_TIMEOUT_MS = 120_000;
export const DEFAULT_HTTP_TIMEOUT_MS = 15_000;
export const DEFAULT_REFRESH_SKEW_MS = 30_000;
export const CALLBACK_PATH = "/callback";

const MAX_EXPIRES_IN_SECONDS = 31_536_000;
const MAX_TOKEN_CHARS = 8192;
const SUCCESS_PAGE = "Authorization complete. You can close this window.\n";
const FAILURE_PAGE = "Authorization failed. You can close this window.\n";

/* ------------------------------------------------------------------ */
/* PKCE and authorization URL                                          */
/* ------------------------------------------------------------------ */

export interface PkcePair {
	codeVerifier: string;
	codeChallenge: string;
	codeChallengeMethod: "S256";
}

/** 48 random bytes give a 64 character verifier. */
export async function createPkcePair(): Promise<PkcePair> {
	const codeVerifier = base64urlEncode(randomBytes(48));
	const digest = await sha256Bytes(new TextEncoder().encode(codeVerifier));
	return {
		codeVerifier,
		codeChallenge: base64urlEncode(digest),
		codeChallengeMethod: "S256",
	};
}

/** 32 random bytes give a 43 character state. */
export function createState(): string {
	return base64urlEncode(randomBytes(32));
}

export function redirectUriFor(port: number): string {
	return `http://127.0.0.1:${port}${CALLBACK_PATH}`;
}

export function buildAuthorizationUrl(
	profile: OAuthClientProfile,
	params: { redirectUri: string; state: string; codeChallenge: string },
): string {
	const url = new URL(profile.authorizationEndpoint);
	url.searchParams.set("response_type", "code");
	url.searchParams.set("client_id", profile.clientId);
	url.searchParams.set("redirect_uri", params.redirectUri);
	url.searchParams.set("scope", profile.scopes.join(" "));
	url.searchParams.set("state", params.state);
	url.searchParams.set("code_challenge", params.codeChallenge);
	url.searchParams.set("code_challenge_method", "S256");
	url.searchParams.set("resource", profile.audience);
	url.searchParams.set("audience", profile.audience);
	return url.toString();
}

function checkedProfile(profile: OAuthClientProfile): OAuthClientProfile {
	const result = validateOAuthClientProfile(profile);
	if (!result.ok) {
		throw new OAuthClientError("INVALID_PROFILE");
	}
	return result.value;
}

function bindingFor(profile: OAuthClientProfile): TokenScopeBinding {
	return {
		tokenKey: deriveTokenKey(
			profile.serverId,
			profile.issuerUri,
			profile.audience,
		),
		serverId: profile.serverId,
		issuerUri: profile.issuerUri,
		audience: profile.audience,
	};
}

/* ------------------------------------------------------------------ */
/* Callback parsing                                                    */
/* ------------------------------------------------------------------ */

export interface CallbackParams {
	code: string;
}

/**
 * Validates the raw request target of the loopback callback. Checks run in a
 * fixed order: repeated parameters, OAuth `error`, `state`, `iss`, `code`.
 */
export function parseCallbackTarget(
	target: string,
	expectedState: string,
	issuerUri: string,
): CallbackParams {
	if (target.length > LIMITS.maxUriChars) {
		throw new OAuthClientError("INVALID_STATE");
	}
	const queryStart = target.indexOf("?");
	const raw = queryStart < 0 ? "" : target.slice(queryStart + 1);
	const values = new Map<string, string>();
	for (const [name, value] of new URLSearchParams(raw)) {
		if (values.has(name)) {
			throw new OAuthClientError("DUPLICATE_CALLBACK_PARAM");
		}
		values.set(name, value);
	}
	if (values.has("error")) {
		throw new OAuthClientError("CALLBACK_ERROR");
	}
	const state = values.get("state");
	if (state === undefined || !constantTimeEqual(state, expectedState)) {
		throw new OAuthClientError("INVALID_STATE");
	}
	const iss = values.get("iss");
	if (iss === undefined || !constantTimeEqual(iss, issuerUri)) {
		throw new OAuthClientError("ISSUER_MISMATCH");
	}
	const code = values.get("code");
	if (
		code === undefined ||
		code.length === 0 ||
		code.length > MAX_TOKEN_CHARS
	) {
		throw new OAuthClientError("CALLBACK_ERROR");
	}
	return { code };
}

/* ------------------------------------------------------------------ */
/* Loopback listener                                                   */
/* ------------------------------------------------------------------ */

interface CallbackListener {
	readonly port: number;
	readonly result: Promise<CallbackParams>;
	close(): Promise<void>;
}

function startCallbackListener(
	listenPort: number,
	expectedState: string,
	issuerUri: string,
	timeoutMs: number,
): Promise<CallbackListener> {
	return new Promise((resolveListener, rejectListener) => {
		let resolveResult: (value: CallbackParams) => void = () => undefined;
		let rejectResult: (error: unknown) => void = () => undefined;
		const result = new Promise<CallbackParams>((resolve, reject) => {
			resolveResult = resolve;
			rejectResult = reject;
		});
		let settled = false;
		let boundPort = listenPort;

		const reply = (
			response: ServerResponse,
			status: number,
			body: string,
		): void => {
			response.writeHead(status, {
				"content-type": "text/plain; charset=utf-8",
				"cache-control": "no-store",
				connection: "close",
			});
			response.end(body);
		};

		const server: Server = createServer(
			(request: IncomingMessage, response: ServerResponse) => {
				const target = request.url ?? "";
				const pathOnly = target.split("?", 1)[0];
				if (request.method !== "GET" || pathOnly !== CALLBACK_PATH) {
					reply(response, 404, "Not found\n");
					return;
				}
				if (request.headers.host !== `127.0.0.1:${boundPort}`) {
					reply(response, 400, FAILURE_PAGE);
					return;
				}
				if (settled) {
					reply(response, 409, FAILURE_PAGE);
					return;
				}
				settled = true;
				try {
					resolveResult(parseCallbackTarget(target, expectedState, issuerUri));
					reply(response, 200, SUCCESS_PAGE);
				} catch (error) {
					rejectResult(error);
					reply(response, 400, FAILURE_PAGE);
				}
			},
		);

		const timer = setTimeout(() => {
			if (!settled) {
				settled = true;
				rejectResult(new OAuthClientError("CALLBACK_TIMEOUT"));
			}
		}, timeoutMs);

		const close = (): Promise<void> =>
			new Promise((resolveClose) => {
				clearTimeout(timer);
				server.closeAllConnections();
				server.close(() => resolveClose());
			});

		server.once("error", (cause) => {
			clearTimeout(timer);
			rejectListener(new OAuthClientError("CALLBACK_ERROR", { cause }));
		});
		server.listen(listenPort, "127.0.0.1", () => {
			const address = server.address();
			if (typeof address !== "object" || address === null) {
				clearTimeout(timer);
				server.close();
				rejectListener(new OAuthClientError("CALLBACK_ERROR"));
				return;
			}
			boundPort = address.port;
			resolveListener({ port: address.port, result, close });
		});
	});
}

/* ------------------------------------------------------------------ */
/* Token endpoint transport                                            */
/* ------------------------------------------------------------------ */

interface HttpResult {
	status: number;
	text: string;
}

function assertPinCoversEndpoint(
	endpoint: URL,
	tlsPin: TlsPinConfig | undefined,
): void {
	if (tlsPin === undefined) {
		return;
	}
	let pinOrigin: string;
	try {
		pinOrigin = new URL(tlsPin.origin).origin;
	} catch (cause) {
		throw new OAuthClientError("INVALID_PROFILE", { cause });
	}
	if (pinOrigin !== endpoint.origin) {
		throw new OAuthClientError("INVALID_PROFILE");
	}
}

function postForm(
	endpoint: URL,
	form: URLSearchParams,
	tlsPin: TlsPinConfig | undefined,
	timeoutMs: number,
	failure: "TOKEN_EXCHANGE_FAILED" | "TOKEN_REFRESH_FAILED",
): Promise<HttpResult> {
	assertPinCoversEndpoint(endpoint, tlsPin);
	const host = endpoint.hostname.replace(/^\[|\]$/g, "");
	const port = endpoint.port === "" ? 443 : Number(endpoint.port);
	const body = form.toString();
	let tlsOptions: ReturnType<typeof buildTlsConnectionOptions>;
	try {
		tlsOptions =
			tlsPin === undefined
				? {
						rejectUnauthorized: true,
						minVersion: "TLSv1.2",
						ALPNProtocols: ["http/1.1"],
					}
				: buildTlsConnectionOptions(tlsPin);
	} catch (cause) {
		throw new OAuthClientError("INVALID_PROFILE", { cause });
	}

	return new Promise((resolve, reject) => {
		let done = false;
		const socket = tlsConnect({
			...tlsOptions,
			host,
			port,
			...(isIP(host) === 0 ? { servername: host } : {}),
		});

		const finish = (settle: () => void): void => {
			if (done) {
				return;
			}
			done = true;
			clearTimeout(timer);
			settle();
		};
		const fail = (cause?: unknown): void => {
			finish(() => {
				socket.destroy();
				reject(
					new OAuthClientError(
						failure,
						cause === undefined ? undefined : { cause },
					),
				);
			});
		};
		const timer = setTimeout(() => fail(), timeoutMs);

		socket.once("error", fail);
		socket.once("secureConnect", () => {
			const outgoing = httpsRequest({
				createConnection: () => socket,
				host,
				port,
				path: `${endpoint.pathname}${endpoint.search}`,
				method: "POST",
				headers: {
					accept: "application/json",
					"content-type": "application/x-www-form-urlencoded",
					"content-length": String(Buffer.byteLength(body)),
					connection: "close",
				},
			});
			outgoing.on("error", fail);
			outgoing.on("response", (response) => {
				const declared = Number(response.headers["content-length"] ?? 0);
				if (declared > MAX_TOKEN_RESPONSE_BYTES) {
					fail();
					return;
				}
				const status = response.statusCode ?? 0;
				if (status >= 300 && status < 400) {
					finish(() => {
						socket.destroy();
						resolve({ status, text: "" });
					});
					return;
				}
				const chunks: Buffer[] = [];
				let size = 0;
				response.on("data", (chunk: Buffer) => {
					size += chunk.length;
					if (size > MAX_TOKEN_RESPONSE_BYTES) {
						fail();
						return;
					}
					chunks.push(chunk);
				});
				response.on("error", fail);
				response.on("aborted", () => fail());
				response.on("end", () => {
					finish(() => {
						socket.destroy();
						resolve({ status, text: Buffer.concat(chunks).toString("utf8") });
					});
				});
			});
			outgoing.end(body);
		});
	});
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

interface TokenResponse {
	accessToken: string;
	refreshToken: string | null;
	scope: string | null;
	expiresInSeconds: number;
}

function parseTokenResponse(
	text: string,
	failure: "TOKEN_EXCHANGE_FAILED" | "TOKEN_REFRESH_FAILED",
): TokenResponse {
	let parsed: unknown;
	try {
		parsed = parseBounded(text, MAX_TOKEN_RESPONSE_BYTES);
	} catch {
		throw new OAuthClientError(failure);
	}
	if (!isRecord(parsed)) {
		throw new OAuthClientError(failure);
	}
	const { access_token, token_type, expires_in, refresh_token, scope } = parsed;
	if (
		typeof access_token !== "string" ||
		access_token.length === 0 ||
		access_token.length > MAX_TOKEN_CHARS ||
		typeof token_type !== "string" ||
		token_type.toLowerCase() !== "bearer" ||
		typeof expires_in !== "number" ||
		!Number.isFinite(expires_in) ||
		expires_in <= 0 ||
		expires_in > MAX_EXPIRES_IN_SECONDS ||
		(refresh_token !== undefined &&
			(typeof refresh_token !== "string" ||
				refresh_token.length === 0 ||
				refresh_token.length > MAX_TOKEN_CHARS)) ||
		(scope !== undefined && typeof scope !== "string")
	) {
		throw new OAuthClientError(failure);
	}
	return {
		accessToken: access_token,
		refreshToken: refresh_token ?? null,
		scope: scope ?? null,
		expiresInSeconds: expires_in,
	};
}

function coversScopes(granted: string | null, required: string[]): boolean {
	if (required.length === 0) {
		return true;
	}
	if (granted === null) {
		return false;
	}
	const grantedSet = new Set(granted.split(" ").filter((s) => s.length > 0));
	return required.every((scope) => grantedSet.has(scope));
}

/* ------------------------------------------------------------------ */
/* Client                                                              */
/* ------------------------------------------------------------------ */

export interface OAuthClientOptions {
	vault: OAuthTokenVault;
	clock: Pick<Clock, "nowUtc">;
	/** Pins the token endpoint connection. Its origin must equal the endpoint origin. */
	tlsPin?: TlsPinConfig;
	httpTimeoutMs?: number;
	callbackTimeoutMs?: number;
	refreshSkewMs?: number;
}

export interface AuthorizeOptions {
	/** Receives the authorization URL. The caller sends the user's browser there. */
	onAuthorizationUrl(url: string): Promise<void> | void;
	/** Bind port 0 and use the assigned port in `redirect_uri`. */
	ephemeralRedirectPort?: boolean;
}

export interface AuthorizationResult {
	tokenKey: string;
	expiresAtUtc: string;
	scope: string | null;
	hasRefreshToken: boolean;
}

export interface OAuthClient {
	authorize(
		profile: OAuthClientProfile,
		options: AuthorizeOptions,
	): Promise<AuthorizationResult>;
	getValidAccessToken(profile: OAuthClientProfile): Promise<string>;
}

export function createOAuthClient(options: OAuthClientOptions): OAuthClient {
	const { vault, clock, tlsPin } = options;
	const httpTimeoutMs = options.httpTimeoutMs ?? DEFAULT_HTTP_TIMEOUT_MS;
	const callbackTimeoutMs =
		options.callbackTimeoutMs ?? DEFAULT_CALLBACK_TIMEOUT_MS;
	const refreshSkewMs = options.refreshSkewMs ?? DEFAULT_REFRESH_SKEW_MS;
	const flights = new Map<string, Promise<OAuthTokenSet>>();

	const expiryFrom = (seconds: number): string =>
		new Date(Date.parse(clock.nowUtc()) + seconds * 1000).toISOString();

	async function exchangeCode(
		profile: OAuthClientProfile,
		code: string,
		codeVerifier: string,
		redirectUri: string,
	): Promise<OAuthTokenSet> {
		const form = new URLSearchParams({
			grant_type: "authorization_code",
			code,
			redirect_uri: redirectUri,
			client_id: profile.clientId,
			code_verifier: codeVerifier,
			resource: profile.audience,
		});
		const response = await postForm(
			new URL(profile.tokenEndpoint),
			form,
			tlsPin,
			httpTimeoutMs,
			"TOKEN_EXCHANGE_FAILED",
		);
		if (response.status >= 300 && response.status < 400) {
			throw new OAuthClientError("REDIRECT_REJECTED");
		}
		if (response.status !== 200) {
			throw new OAuthClientError("TOKEN_EXCHANGE_FAILED");
		}
		const parsed = parseTokenResponse(response.text, "TOKEN_EXCHANGE_FAILED");
		const scope =
			parsed.scope ??
			(profile.scopes.length > 0 ? profile.scopes.join(" ") : null);
		if (!coversScopes(scope, profile.scopes)) {
			throw new OAuthClientError("SCOPE_MISMATCH");
		}
		return {
			accessToken: parsed.accessToken,
			refreshToken: parsed.refreshToken,
			tokenType: "Bearer",
			scope,
			expiresAtUtc: expiryFrom(parsed.expiresInSeconds),
		};
	}

	async function refresh(
		profile: OAuthClientProfile,
		binding: TokenScopeBinding,
		current: OAuthTokenSet,
		refreshToken: string,
	): Promise<OAuthTokenSet> {
		const form = new URLSearchParams({
			grant_type: "refresh_token",
			refresh_token: refreshToken,
			client_id: profile.clientId,
			resource: profile.audience,
		});
		const response = await postForm(
			new URL(profile.tokenEndpoint),
			form,
			tlsPin,
			httpTimeoutMs,
			"TOKEN_REFRESH_FAILED",
		);
		if (response.status >= 300 && response.status < 400) {
			throw new OAuthClientError("REDIRECT_REJECTED");
		}
		if (response.status !== 200) {
			throw new OAuthClientError("TOKEN_REFRESH_FAILED");
		}
		const parsed = parseTokenResponse(response.text, "TOKEN_REFRESH_FAILED");
		const scope = parsed.scope ?? current.scope;
		if (!coversScopes(scope, profile.scopes)) {
			throw new OAuthClientError("SCOPE_MISMATCH");
		}
		const next: OAuthTokenSet = {
			accessToken: parsed.accessToken,
			refreshToken: parsed.refreshToken ?? refreshToken,
			tokenType: "Bearer",
			scope,
			expiresAtUtc: expiryFrom(parsed.expiresInSeconds),
		};
		await vault.put(binding, next);
		return next;
	}

	async function loadFresh(
		profile: OAuthClientProfile,
		binding: TokenScopeBinding,
	): Promise<OAuthTokenSet> {
		const stored = await vault.get(binding);
		if (!coversScopes(stored.scope, profile.scopes)) {
			throw new OAuthClientError("SCOPE_MISMATCH");
		}
		const remainingMs =
			Date.parse(stored.expiresAtUtc) - Date.parse(clock.nowUtc());
		if (remainingMs > refreshSkewMs) {
			return stored;
		}
		if (stored.refreshToken === null) {
			throw new OAuthClientError("TOKEN_EXPIRED_NO_REFRESH");
		}
		return refresh(profile, binding, stored, stored.refreshToken);
	}

	return {
		async authorize(rawProfile, authorizeOptions) {
			const profile = checkedProfile(rawProfile);
			const binding = bindingFor(profile);
			const pkce = await createPkcePair();
			const state = createState();
			const listener = await startCallbackListener(
				authorizeOptions.ephemeralRedirectPort === true
					? 0
					: profile.redirectPort,
				state,
				profile.issuerUri,
				callbackTimeoutMs,
			);
			try {
				const redirectUri = redirectUriFor(listener.port);
				const outcome = listener.result.then(
					(value) => ({ ok: true as const, value }),
					(error: unknown) => ({ ok: false as const, error }),
				);
				await authorizeOptions.onAuthorizationUrl(
					buildAuthorizationUrl(profile, {
						redirectUri,
						state,
						codeChallenge: pkce.codeChallenge,
					}),
				);
				const callback = await outcome;
				if (!callback.ok) {
					throw callback.error;
				}
				const tokenSet = await exchangeCode(
					profile,
					callback.value.code,
					pkce.codeVerifier,
					redirectUri,
				);
				await vault.put(binding, tokenSet);
				return {
					tokenKey: binding.tokenKey,
					expiresAtUtc: tokenSet.expiresAtUtc,
					scope: tokenSet.scope,
					hasRefreshToken: tokenSet.refreshToken !== null,
				};
			} finally {
				await listener.close();
			}
		},

		async getValidAccessToken(rawProfile) {
			const profile = checkedProfile(rawProfile);
			const binding = bindingFor(profile);
			const existing = flights.get(binding.tokenKey);
			if (existing !== undefined) {
				return (await existing).accessToken;
			}
			const created = loadFresh(profile, binding);
			flights.set(binding.tokenKey, created);
			try {
				return (await created).accessToken;
			} finally {
				if (flights.get(binding.tokenKey) === created) {
					flights.delete(binding.tokenKey);
				}
			}
		},
	};
}
