/**
 * Sealed OAuth token storage (SYSTEM_ARCHITECTURE Target 1, Phase 13-03).
 *
 * Token sets are encrypted with AES-256-GCM before they reach SQLite. The row
 * in `oauth_tokens` holds only a JSON envelope `{ v, alg, iv, tag, ct }`, so
 * neither the access token nor the refresh token is ever stored in clear text.
 *
 * The GCM additional authenticated data is the exact UTF-8 string
 * `${tokenKey}|${serverId}|${issuerUri}|${audience}`. A row copied to another
 * server, issuer, audience or key therefore fails authentication, and so does
 * a row whose ciphertext or tag has been altered.
 *
 * Every failure is a `TokenVaultError` with a stable code and a fixed message.
 * Messages never include tokens, keys, ciphertext or SQL text.
 */
import {
	createCipheriv,
	createDecipheriv,
	createHash,
	randomBytes,
} from "node:crypto";
import type { DatabaseSync, StatementSync } from "node:sqlite";
import { parseBounded } from "../../core/src/canonical.js";
import type { Clock } from "../../core/src/contracts.js";
import { base64urlDecode, base64urlEncode } from "../../core/src/crypto.js";

const ERROR_MESSAGES = {
	INVALID_KEY: "sealing key must be exactly 32 bytes",
	INVALID_RECORD: "token record or binding is invalid",
	TAMPERED_OR_MISMATCH: "sealed token failed authentication or binding checks",
	STORAGE_ERROR: "token storage operation failed",
	NOT_FOUND: "no token is stored for this binding",
} as const;

export type TokenVaultErrorCode = keyof typeof ERROR_MESSAGES;

export class TokenVaultError extends Error {
	readonly code: TokenVaultErrorCode;

	constructor(code: TokenVaultErrorCode) {
		super(`${code}: ${ERROR_MESSAGES[code]}`);
		this.name = "TokenVaultError";
		this.code = code;
	}
}

export interface OAuthTokenSet {
	accessToken: string;
	refreshToken: string | null;
	tokenType: "Bearer";
	scope: string | null;
	expiresAtUtc: string;
}

export interface TokenScopeBinding {
	tokenKey: string;
	serverId: string;
	issuerUri: string;
	audience: string;
}

export interface SealingKeyProvider {
	getSealingKey(): Promise<Uint8Array> | Uint8Array;
}

export interface OAuthTokenVault {
	put(binding: TokenScopeBinding, tokenSet: OAuthTokenSet): Promise<void>;
	get(binding: TokenScopeBinding): Promise<OAuthTokenSet>;
	delete(binding: TokenScopeBinding): Promise<boolean>;
}

export interface OAuthTokenVaultOptions {
	db: DatabaseSync;
	clock: Pick<Clock, "nowUtc">;
	keyProvider: SealingKeyProvider;
}

const KEY_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const MAX_ENVELOPE_BYTES = 1_048_576;
const MAX_FIELD_CHARS = 8192;

/** Deterministic row key for one server, issuer and audience triple. */
export function deriveTokenKey(
	serverId: string,
	issuerUri: string,
	audience: string,
): string {
	return createHash("sha256")
		.update(JSON.stringify([serverId, issuerUri, audience]), "utf8")
		.digest("hex");
}

function isNonEmptyString(value: unknown): value is string {
	return (
		typeof value === "string" &&
		value.length > 0 &&
		value.length <= MAX_FIELD_CHARS
	);
}

function assertBinding(binding: TokenScopeBinding): void {
	const candidate: unknown = binding;
	if (typeof candidate !== "object" || candidate === null) {
		throw new TokenVaultError("INVALID_RECORD");
	}
	const { tokenKey, serverId, issuerUri, audience } = binding;
	if (
		!isNonEmptyString(tokenKey) ||
		!isNonEmptyString(serverId) ||
		!isNonEmptyString(issuerUri) ||
		!isNonEmptyString(audience) ||
		tokenKey !== deriveTokenKey(serverId, issuerUri, audience)
	) {
		throw new TokenVaultError("INVALID_RECORD");
	}
}

function isTokenSet(value: unknown): value is OAuthTokenSet {
	if (typeof value !== "object" || value === null || Array.isArray(value)) {
		return false;
	}
	const record = value as Record<string, unknown>;
	const keys = Object.keys(record).sort().join(",");
	return (
		keys === "accessToken,expiresAtUtc,refreshToken,scope,tokenType" &&
		isNonEmptyString(record.accessToken) &&
		(record.refreshToken === null || isNonEmptyString(record.refreshToken)) &&
		record.tokenType === "Bearer" &&
		(record.scope === null || typeof record.scope === "string") &&
		typeof record.expiresAtUtc === "string" &&
		!Number.isNaN(Date.parse(record.expiresAtUtc))
	);
}

function aadFor(binding: TokenScopeBinding): Buffer {
	return Buffer.from(
		`${binding.tokenKey}|${binding.serverId}|${binding.issuerUri}|${binding.audience}`,
		"utf8",
	);
}

async function loadKey(provider: SealingKeyProvider): Promise<Uint8Array> {
	let key: Uint8Array;
	try {
		key = await provider.getSealingKey();
	} catch {
		throw new TokenVaultError("INVALID_KEY");
	}
	if (!(key instanceof Uint8Array) || key.byteLength !== KEY_BYTES) {
		throw new TokenVaultError("INVALID_KEY");
	}
	return key;
}

function seal(
	key: Uint8Array,
	binding: TokenScopeBinding,
	tokenSet: OAuthTokenSet,
): string {
	const iv = randomBytes(IV_BYTES);
	const cipher = createCipheriv("aes-256-gcm", key, iv, {
		authTagLength: TAG_BYTES,
	});
	cipher.setAAD(aadFor(binding));
	const ct = Buffer.concat([
		cipher.update(JSON.stringify(tokenSet), "utf8"),
		cipher.final(),
	]);
	return JSON.stringify({
		v: 1,
		alg: "A256GCM",
		iv: base64urlEncode(iv),
		tag: base64urlEncode(cipher.getAuthTag()),
		ct: base64urlEncode(ct),
	});
}

function unseal(
	key: Uint8Array,
	binding: TokenScopeBinding,
	sealedJson: string,
): OAuthTokenSet {
	let envelope: ReturnType<typeof parseBounded>;
	try {
		envelope = parseBounded(sealedJson, MAX_ENVELOPE_BYTES);
	} catch {
		throw new TokenVaultError("INVALID_RECORD");
	}
	if (
		typeof envelope !== "object" ||
		envelope === null ||
		Array.isArray(envelope) ||
		Object.keys(envelope).sort().join(",") !== "alg,ct,iv,tag,v" ||
		envelope.v !== 1 ||
		envelope.alg !== "A256GCM" ||
		typeof envelope.iv !== "string" ||
		typeof envelope.tag !== "string" ||
		typeof envelope.ct !== "string"
	) {
		throw new TokenVaultError("INVALID_RECORD");
	}
	let plaintext: Buffer;
	try {
		const iv = base64urlDecode(envelope.iv);
		const tag = base64urlDecode(envelope.tag);
		const ct = base64urlDecode(envelope.ct);
		if (iv.byteLength !== IV_BYTES || tag.byteLength !== TAG_BYTES) {
			throw new TokenVaultError("TAMPERED_OR_MISMATCH");
		}
		const decipher = createDecipheriv("aes-256-gcm", key, iv, {
			authTagLength: TAG_BYTES,
		});
		decipher.setAAD(aadFor(binding));
		decipher.setAuthTag(tag);
		plaintext = Buffer.concat([decipher.update(ct), decipher.final()]);
	} catch (error) {
		if (error instanceof TokenVaultError) {
			throw error;
		}
		throw new TokenVaultError("TAMPERED_OR_MISMATCH");
	}
	let parsed: unknown;
	try {
		parsed = parseBounded(plaintext.toString("utf8"), MAX_ENVELOPE_BYTES);
	} catch {
		throw new TokenVaultError("INVALID_RECORD");
	}
	if (!isTokenSet(parsed)) {
		throw new TokenVaultError("INVALID_RECORD");
	}
	return parsed;
}

interface Statements {
	upsert: StatementSync;
	select: StatementSync;
	remove: StatementSync;
}

function prepare(db: DatabaseSync): Statements {
	try {
		return {
			upsert: db.prepare(
				"INSERT INTO oauth_tokens (token_key, server_id, issuer_uri, audience, sealed_payload_json, expires_at_utc, updated_at_utc) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(token_key) DO UPDATE SET server_id = excluded.server_id, issuer_uri = excluded.issuer_uri, audience = excluded.audience, sealed_payload_json = excluded.sealed_payload_json, expires_at_utc = excluded.expires_at_utc, updated_at_utc = excluded.updated_at_utc",
			),
			select: db.prepare(
				"SELECT server_id, issuer_uri, audience, sealed_payload_json FROM oauth_tokens WHERE token_key = ?",
			),
			remove: db.prepare("DELETE FROM oauth_tokens WHERE token_key = ?"),
		};
	} catch {
		throw new TokenVaultError("STORAGE_ERROR");
	}
}

function inTransaction<T>(db: DatabaseSync, work: () => T): T {
	try {
		db.exec("BEGIN IMMEDIATE");
	} catch {
		throw new TokenVaultError("STORAGE_ERROR");
	}
	try {
		const result = work();
		db.exec("COMMIT");
		return result;
	} catch (error) {
		if (db.isTransaction) {
			db.exec("ROLLBACK");
		}
		throw error instanceof TokenVaultError
			? error
			: new TokenVaultError("STORAGE_ERROR");
	}
}

export function createOAuthTokenVault(
	options: OAuthTokenVaultOptions,
): OAuthTokenVault {
	const { db, clock, keyProvider } = options;
	const statements = prepare(db);

	return {
		async put(binding, tokenSet) {
			assertBinding(binding);
			if (!isTokenSet(tokenSet)) {
				throw new TokenVaultError("INVALID_RECORD");
			}
			const key = await loadKey(keyProvider);
			const sealed = seal(key, binding, tokenSet);
			const now = clock.nowUtc();
			inTransaction(db, () => {
				statements.upsert.run(
					binding.tokenKey,
					binding.serverId,
					binding.issuerUri,
					binding.audience,
					sealed,
					tokenSet.expiresAtUtc,
					now,
				);
			});
		},

		async get(binding) {
			assertBinding(binding);
			const key = await loadKey(keyProvider);
			let row: Record<string, unknown> | undefined;
			try {
				row = statements.select.get(binding.tokenKey);
			} catch {
				throw new TokenVaultError("STORAGE_ERROR");
			}
			if (row === undefined) {
				throw new TokenVaultError("NOT_FOUND");
			}
			if (
				row.server_id !== binding.serverId ||
				row.issuer_uri !== binding.issuerUri ||
				row.audience !== binding.audience ||
				typeof row.sealed_payload_json !== "string"
			) {
				throw new TokenVaultError("TAMPERED_OR_MISMATCH");
			}
			return unseal(key, binding, row.sealed_payload_json);
		},

		async delete(binding) {
			assertBinding(binding);
			return inTransaction(
				db,
				() => Number(statements.remove.run(binding.tokenKey).changes) > 0,
			);
		},
	};
}
