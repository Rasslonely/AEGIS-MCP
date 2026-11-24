/**
 * WebCrypto-only primitives (SYSTEM_ARCHITECTURE §3.4, §3.7): SHA-256,
 * HMAC-SHA256, Ed25519, strict unpadded base64url and domain-separated
 * signing. Browser-safe: no Node built-in imports, only `globalThis.crypto`
 * (or an injected `SubtleCrypto`), `TextEncoder` and sibling modules.
 *
 * Fail closed: when WebCrypto or Ed25519 is unavailable every operation
 * throws `CryptoError("UNSUPPORTED_CRYPTO")`. There is no alternate
 * algorithm and no software fallback, so a browser verifier can report
 * `UNSUPPORTED_CRYPTO` instead of a verdict.
 *
 * This module never selects or merges key roles. Callers pass the exact key
 * for the role at hand, and the verification key always arrives from an
 * operator-pinned registry outside the object being verified. HMAC keys are
 * imported non-extractable and are never exported.
 *
 * Errors carry a stable `code` and a fixed message. They never include key
 * material, payload content or signature bytes.
 */
import type { Signature } from "./artifacts.js";
import { CanonicalError, canonicalBytes, sha256 } from "./canonical.js";
import type { JsonValue } from "./contracts.js";

/** Domain separation tags (§3.4). The value is the exact signed prefix. */
export const DOMAINS = Object.freeze({
	PUBLISHER: "AEGIS-PUBLISHER-v1",
	LOCK: "AEGIS-LOCK-v1",
	APPROVAL: "AEGIS-APPROVAL-v1",
	RECEIPT: "AEGIS-RECEIPT-v1",
	LAUNCH: "AEGIS-LAUNCH-v1",
	POLICY: "AEGIS-POLICY-v1",
} as const);

export type SignatureDomain = (typeof DOMAINS)[keyof typeof DOMAINS];

const ERROR_MESSAGES = {
	UNSUPPORTED_CRYPTO: "WebCrypto or Ed25519 is unavailable",
	INVALID_BASE64URL: "value is not strict unpadded base64url",
	INVALID_KEY: "key material is invalid or unusable",
	INVALID_KEY_ID: "keyId must be 64 lower-case hex characters",
	INVALID_DOMAIN: "signature domain is not recognized",
	INVALID_DATA: "input must be a Uint8Array",
	OPERATION_FAILED: "cryptographic operation failed",
} as const;

export type CryptoErrorCode = keyof typeof ERROR_MESSAGES;

export class CryptoError extends Error {
	readonly code: CryptoErrorCode;

	constructor(code: CryptoErrorCode, options?: { cause?: unknown }) {
		super(`${code}: ${ERROR_MESSAGES[code]}`, options);
		this.name = "CryptoError";
		this.code = code;
	}
}

/* ------------------------------------------------------------------ */
/* WebCrypto access                                                    */
/* ------------------------------------------------------------------ */

const SUBTLE_METHODS = [
	"digest",
	"importKey",
	"exportKey",
	"generateKey",
	"sign",
	"verify",
] as const;

/**
 * Returns the injected `SubtleCrypto`, or the runtime's. Throws
 * `UNSUPPORTED_CRYPTO` when none is usable. Injection exists so callers and
 * tests can exercise the unsupported path without altering globals.
 */
function resolveSubtle(subtle: SubtleCrypto | undefined): SubtleCrypto {
	const candidate = subtle ?? globalThis.crypto?.subtle;
	if (typeof candidate !== "object" || candidate === null) {
		throw new CryptoError("UNSUPPORTED_CRYPTO");
	}
	for (const method of SUBTLE_METHODS) {
		if (typeof candidate[method] !== "function") {
			throw new CryptoError("UNSUPPORTED_CRYPTO");
		}
	}
	return candidate;
}

function isNotSupported(error: unknown): boolean {
	return error instanceof Error && error.name === "NotSupportedError";
}

/**
 * Runs a WebCrypto operation and maps every failure to a `CryptoError`:
 * `NotSupportedError` means the runtime lacks the algorithm, anything else
 * becomes `failureCode`.
 */
async function guarded<T>(
	failureCode: CryptoErrorCode,
	operation: () => Promise<T>,
): Promise<T> {
	try {
		return await operation();
	} catch (error) {
		if (error instanceof CryptoError) {
			throw error;
		}
		if (isNotSupported(error)) {
			throw new CryptoError("UNSUPPORTED_CRYPTO", { cause: error });
		}
		throw new CryptoError(failureCode, { cause: error });
	}
}

function requireBytes(value: unknown, code: CryptoErrorCode): Uint8Array {
	if (!(value instanceof Uint8Array)) {
		throw new CryptoError(code);
	}
	return value;
}

/* ------------------------------------------------------------------ */
/* Strict unpadded base64url                                           */
/* ------------------------------------------------------------------ */

const B64URL_ALPHABET =
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

const B64URL_DECODE: Int8Array = (() => {
	const table = new Int8Array(128).fill(-1);
	for (let index = 0; index < B64URL_ALPHABET.length; index += 1) {
		table[B64URL_ALPHABET.charCodeAt(index)] = index;
	}
	return table;
})();

/** Unpadded base64url. The empty byte string encodes to `""`. */
export function base64urlEncode(bytes: Uint8Array): string {
	const byteAt = (index: number): number => bytes[index] ?? 0;
	let out = "";
	let index = 0;
	for (; index + 2 < bytes.length; index += 3) {
		const word =
			(byteAt(index) << 16) | (byteAt(index + 1) << 8) | byteAt(index + 2);
		out +=
			B64URL_ALPHABET.charAt((word >> 18) & 63) +
			B64URL_ALPHABET.charAt((word >> 12) & 63) +
			B64URL_ALPHABET.charAt((word >> 6) & 63) +
			B64URL_ALPHABET.charAt(word & 63);
	}
	const remaining = bytes.length - index;
	if (remaining === 1) {
		const word = byteAt(index) << 16;
		out +=
			B64URL_ALPHABET.charAt((word >> 18) & 63) +
			B64URL_ALPHABET.charAt((word >> 12) & 63);
	} else if (remaining === 2) {
		const word = (byteAt(index) << 16) | (byteAt(index + 1) << 8);
		out +=
			B64URL_ALPHABET.charAt((word >> 18) & 63) +
			B64URL_ALPHABET.charAt((word >> 12) & 63) +
			B64URL_ALPHABET.charAt((word >> 6) & 63);
	}
	return out;
}

/**
 * Strict decode core. Returns `undefined` for non-strings, the empty string,
 * characters outside `[A-Za-z0-9_-]` (including `=` and whitespace),
 * lengths with `len % 4 === 1`, and non-zero trailing padding bits.
 */
function decodeBase64url(text: unknown): Uint8Array | undefined {
	if (typeof text !== "string" || text.length === 0) {
		return undefined;
	}
	const remainder = text.length % 4;
	if (remainder === 1) {
		return undefined;
	}
	const out = new Uint8Array(
		Math.floor(text.length / 4) * 3 + (remainder === 0 ? 0 : remainder - 1),
	);
	let accumulator = 0;
	let bits = 0;
	let written = 0;
	for (let index = 0; index < text.length; index += 1) {
		const code = text.charCodeAt(index);
		const value = code < 128 ? (B64URL_DECODE[code] ?? -1) : -1;
		if (value < 0) {
			return undefined;
		}
		accumulator = (accumulator << 6) | value;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			out[written] = (accumulator >> bits) & 0xff;
			written += 1;
			accumulator &= (1 << bits) - 1;
		}
	}
	return accumulator === 0 ? out : undefined;
}

/** Strict unpadded base64url decode. Throws `INVALID_BASE64URL`. */
export function base64urlDecode(text: string): Uint8Array {
	const decoded = decodeBase64url(text);
	if (decoded === undefined) {
		throw new CryptoError("INVALID_BASE64URL");
	}
	return decoded;
}

/* ------------------------------------------------------------------ */
/* Constant-time comparison                                            */
/* ------------------------------------------------------------------ */

/**
 * Equality without data-dependent early exit: the loop always covers the
 * longer input and the length difference is folded into the result. Strings
 * are compared per UTF-16 code unit, so no encoding step can equate two
 * different strings. A string never equals a byte array.
 */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean;
export function constantTimeEqual(a: string, b: string): boolean;
export function constantTimeEqual(
	a: Uint8Array | string,
	b: Uint8Array | string,
): boolean {
	if (typeof a === "string" && typeof b === "string") {
		let diff = a.length ^ b.length;
		const length = Math.max(a.length, b.length);
		for (let index = 0; index < length; index += 1) {
			diff |= a.charCodeAt(index) ^ b.charCodeAt(index);
		}
		return diff === 0;
	}
	if (a instanceof Uint8Array && b instanceof Uint8Array) {
		let diff = a.length ^ b.length;
		const length = Math.max(a.length, b.length);
		for (let index = 0; index < length; index += 1) {
			diff |= (a[index] ?? 0) ^ (b[index] ?? 0);
		}
		return diff === 0;
	}
	return false;
}

/* ------------------------------------------------------------------ */
/* SHA-256 and HMAC-SHA256                                             */
/* ------------------------------------------------------------------ */

/** Raw 32-byte SHA-256 digest of `bytes`. */
export async function sha256Bytes(
	bytes: Uint8Array,
	subtle?: SubtleCrypto,
): Promise<Uint8Array> {
	const provider = resolveSubtle(subtle);
	const input = requireBytes(bytes, "INVALID_DATA").slice();
	return guarded("OPERATION_FAILED", async () => {
		return new Uint8Array(await provider.digest("SHA-256", input));
	});
}

/**
 * HMAC-SHA256 of `data` under the raw `key`. The key is imported
 * non-extractable with only the `sign` usage and is never exported.
 */
export async function hmacSha256(
	key: Uint8Array,
	data: Uint8Array,
	subtle?: SubtleCrypto,
): Promise<Uint8Array> {
	const provider = resolveSubtle(subtle);
	const keyBytes = requireBytes(key, "INVALID_KEY");
	if (keyBytes.length === 0) {
		throw new CryptoError("INVALID_KEY");
	}
	const message = requireBytes(data, "INVALID_DATA").slice();
	const imported = await guarded("INVALID_KEY", () =>
		provider.importKey(
			"raw",
			keyBytes.slice(),
			{ name: "HMAC", hash: "SHA-256" },
			false,
			["sign"],
		),
	);
	return guarded("OPERATION_FAILED", async () => {
		return new Uint8Array(await provider.sign("HMAC", imported, message));
	});
}

/* ------------------------------------------------------------------ */
/* Ed25519 key encodings                                               */
/* ------------------------------------------------------------------ */

const ED25519 = { name: "Ed25519" } as const;
const ED25519_SIGNATURE_BYTES = 64;

/** RFC 8410 SubjectPublicKeyInfo header for a 32-byte Ed25519 key. */
const SPKI_PREFIX = Uint8Array.of(
	0x30,
	0x2a,
	0x30,
	0x05,
	0x06,
	0x03,
	0x2b,
	0x65,
	0x70,
	0x03,
	0x21,
	0x00,
);
/** RFC 8410 PKCS8 PrivateKeyInfo header (version 0, no attributes). */
const PKCS8_PREFIX = Uint8Array.of(
	0x30,
	0x2e,
	0x02,
	0x01,
	0x00,
	0x30,
	0x05,
	0x06,
	0x03,
	0x2b,
	0x65,
	0x70,
	0x04,
	0x22,
	0x04,
	0x20,
);
const ED25519_KEY_BYTES = 32;

function hasExactPrefix(bytes: Uint8Array, prefix: Uint8Array): boolean {
	if (bytes.length !== prefix.length + ED25519_KEY_BYTES) {
		return false;
	}
	for (let index = 0; index < prefix.length; index += 1) {
		if (bytes[index] !== prefix[index]) {
			return false;
		}
	}
	return true;
}

function assertSpki(bytes: unknown): Uint8Array {
	const checked = requireBytes(bytes, "INVALID_KEY");
	if (!hasExactPrefix(checked, SPKI_PREFIX)) {
		throw new CryptoError("INVALID_KEY");
	}
	return checked;
}

function assertPkcs8(bytes: unknown): Uint8Array {
	const checked = requireBytes(bytes, "INVALID_KEY");
	if (!hasExactPrefix(checked, PKCS8_PREFIX)) {
		throw new CryptoError("INVALID_KEY");
	}
	return checked;
}

function assertEd25519Key(
	key: CryptoKey,
	type: "public" | "private",
): CryptoKey {
	if (
		typeof key !== "object" ||
		key === null ||
		key.type !== type ||
		key.algorithm?.name !== "Ed25519"
	) {
		throw new CryptoError("INVALID_KEY");
	}
	return key;
}

/**
 * Imports an Ed25519 public key from exactly 44 bytes of SPKI DER. Other
 * lengths, other OIDs, trailing bytes and non-DER inputs are rejected.
 */
export async function importPublicKeySpki(
	spki: Uint8Array,
	subtle?: SubtleCrypto,
): Promise<CryptoKey> {
	const provider = resolveSubtle(subtle);
	const bytes = assertSpki(spki).slice();
	return guarded("INVALID_KEY", () =>
		provider.importKey("spki", bytes, ED25519, true, ["verify"]),
	);
}

/**
 * Imports an Ed25519 private key from exactly 48 bytes of PKCS8 DER. The
 * key is non-extractable unless `extractable` is set, which key generation
 * and `init` flows need in order to persist it.
 */
export async function importPrivateKeyPkcs8(
	pkcs8: Uint8Array,
	subtle?: SubtleCrypto,
	extractable = false,
): Promise<CryptoKey> {
	const provider = resolveSubtle(subtle);
	const bytes = assertPkcs8(pkcs8).slice();
	return guarded("INVALID_KEY", () =>
		provider.importKey("pkcs8", bytes, ED25519, extractable, ["sign"]),
	);
}

/** Exports an Ed25519 public key as 44 bytes of SPKI DER. */
export async function exportPublicKeySpki(
	publicKey: CryptoKey,
	subtle?: SubtleCrypto,
): Promise<Uint8Array> {
	const provider = resolveSubtle(subtle);
	const key = assertEd25519Key(publicKey, "public");
	const exported = await guarded("INVALID_KEY", () =>
		provider.exportKey("spki", key),
	);
	return assertSpki(new Uint8Array(exported));
}

/**
 * Exports an Ed25519 private key as 48 bytes of PKCS8 DER. Fails with
 * `INVALID_KEY` for non-extractable keys.
 */
export async function exportPrivateKeyPkcs8(
	privateKey: CryptoKey,
	subtle?: SubtleCrypto,
): Promise<Uint8Array> {
	const provider = resolveSubtle(subtle);
	const key = assertEd25519Key(privateKey, "private");
	if (!key.extractable) {
		throw new CryptoError("INVALID_KEY");
	}
	const exported = await guarded("INVALID_KEY", () =>
		provider.exportKey("pkcs8", key),
	);
	return assertPkcs8(new Uint8Array(exported));
}

/**
 * Generates an extractable Ed25519 key pair for explicit key initialization.
 * Key-role placement and secure storage are the caller's responsibility.
 */
export async function generateEd25519KeyPair(
	subtle?: SubtleCrypto,
): Promise<{ publicKey: CryptoKey; privateKey: CryptoKey }> {
	const provider = resolveSubtle(subtle);
	const pair = await guarded("OPERATION_FAILED", () =>
		provider.generateKey(ED25519, true, ["sign", "verify"]),
	);
	return { publicKey: pair.publicKey, privateKey: pair.privateKey };
}

/**
 * Feature probe. Resolves `true` only when this runtime can generate, sign
 * and verify with Ed25519. Callers that get `false` must refuse the
 * operation and report `UNSUPPORTED_CRYPTO`.
 */
export async function isEd25519Supported(
	subtle?: SubtleCrypto,
): Promise<boolean> {
	try {
		const provider = resolveSubtle(subtle);
		const pair = await generateEd25519KeyPair(provider);
		const probe = Uint8Array.of(0x41);
		const signature = await signEd25519(pair.privateKey, probe, provider);
		return await verifyEd25519(pair.publicKey, probe, signature, provider);
	} catch (error) {
		if (error instanceof CryptoError) {
			return false;
		}
		throw error;
	}
}

/* ------------------------------------------------------------------ */
/* Ed25519 sign / verify                                               */
/* ------------------------------------------------------------------ */

/** Raw Ed25519 signature (64 bytes) over `message`. */
export async function signEd25519(
	privateKey: CryptoKey,
	message: Uint8Array,
	subtle?: SubtleCrypto,
): Promise<Uint8Array> {
	const provider = resolveSubtle(subtle);
	const key = assertEd25519Key(privateKey, "private");
	const data = requireBytes(message, "INVALID_DATA").slice();
	const signature = await guarded("OPERATION_FAILED", () =>
		provider.sign(ED25519, key, data),
	);
	return new Uint8Array(signature);
}

/**
 * Raw Ed25519 verification. Resolves `false` for any signature that is not
 * exactly 64 bytes or does not verify. Throws only for unusable keys and
 * `UNSUPPORTED_CRYPTO`.
 */
export async function verifyEd25519(
	publicKey: CryptoKey,
	message: Uint8Array,
	signature: Uint8Array,
	subtle?: SubtleCrypto,
): Promise<boolean> {
	const provider = resolveSubtle(subtle);
	const key = assertEd25519Key(publicKey, "public");
	const data = requireBytes(message, "INVALID_DATA").slice();
	const sig = requireBytes(signature, "INVALID_DATA");
	if (sig.length !== ED25519_SIGNATURE_BYTES) {
		return false;
	}
	return guarded("OPERATION_FAILED", () =>
		provider.verify(ED25519, key, sig.slice(), data),
	);
}

/* ------------------------------------------------------------------ */
/* keyId                                                               */
/* ------------------------------------------------------------------ */

const KEY_ID_PATTERN = /^[0-9a-f]{64}$/;

/**
 * `keyId = sha256(SPKI bytes)` as 64 lower-case hex characters. Accepts
 * only a well-formed Ed25519 SPKI, so a raw key or another encoding cannot
 * produce a fingerprint that later matches a pinned registry entry.
 */
export async function computeKeyId(spkiBytes: Uint8Array): Promise<string> {
	const checked = assertSpki(spkiBytes);
	try {
		return await sha256(checked);
	} catch (error) {
		if (
			error instanceof CanonicalError &&
			error.code === "UNSUPPORTED_CRYPTO"
		) {
			throw new CryptoError("UNSUPPORTED_CRYPTO", { cause: error });
		}
		throw error;
	}
}

/* ------------------------------------------------------------------ */
/* Domain-separated signing                                            */
/* ------------------------------------------------------------------ */

const DOMAIN_VALUES: readonly string[] = Object.values(DOMAINS);

function assertDomain(domain: unknown): SignatureDomain {
	if (typeof domain !== "string" || !DOMAIN_VALUES.includes(domain)) {
		throw new CryptoError("INVALID_DOMAIN");
	}
	return domain as SignatureDomain;
}

/**
 * The signed bytes: `UTF8(domain + "\n") || JCS(payload)`. Payload errors
 * surface as `CanonicalError` from `canonicalBytes`.
 */
export function domainMessage(
	domain: SignatureDomain,
	payload: JsonValue,
): Uint8Array {
	const checked = assertDomain(domain);
	const prefix = new TextEncoder().encode(`${checked}\n`);
	const body = canonicalBytes(payload);
	const message = new Uint8Array(prefix.length + body.length);
	message.set(prefix, 0);
	message.set(body, prefix.length);
	return message;
}

/**
 * Signs `payload` under `domain`. `keyId` must be the lower-case hex
 * sha256 of the signer's SPKI (see `computeKeyId`); it is recorded in the
 * result and re-derived from the pinned key on verification.
 */
export async function signDomainPayload(
	domain: SignatureDomain,
	payload: JsonValue,
	privateKey: CryptoKey,
	keyId: string,
	subtle?: SubtleCrypto,
): Promise<Signature> {
	if (typeof keyId !== "string" || !KEY_ID_PATTERN.test(keyId)) {
		throw new CryptoError("INVALID_KEY_ID");
	}
	const message = domainMessage(domain, payload);
	const raw = await signEd25519(privateKey, message, subtle);
	return {
		algorithm: "Ed25519",
		keyId,
		valueBase64url: base64urlEncode(raw),
	};
}

export type VerificationFailure =
	| "MALFORMED_SIGNATURE"
	| "ALGORITHM"
	| "KEY_ID_MISMATCH"
	| "BAD_SIGNATURE";

export type DomainVerification =
	| { readonly ok: true }
	| { readonly ok: false; readonly reason: VerificationFailure };

const failed = (reason: VerificationFailure): DomainVerification => ({
	ok: false,
	reason,
});

/**
 * Verifies `signature` over `payload` under `domain` with the pinned
 * `publicSpki`, which must come from outside the verified object.
 *
 * Resolves `{ ok: false, reason }` for malformed or non-Ed25519 signatures,
 * a `signature.keyId` that differs from `sha256(publicSpki)`, and bad
 * signatures. Throws `CryptoError` for an unknown domain, a malformed pinned
 * key (`INVALID_KEY`) and `UNSUPPORTED_CRYPTO`, so a missing capability is
 * never mistaken for a verdict.
 */
export async function verifyDomainPayload(
	domain: SignatureDomain,
	payload: JsonValue,
	signature: Signature,
	publicSpki: Uint8Array,
	subtle?: SubtleCrypto,
): Promise<DomainVerification> {
	const provider = resolveSubtle(subtle);
	const message = domainMessage(domain, payload);
	const publicKey = await importPublicKeySpki(publicSpki, provider);
	if (
		typeof signature !== "object" ||
		signature === null ||
		typeof signature.keyId !== "string" ||
		typeof signature.valueBase64url !== "string"
	) {
		return failed("MALFORMED_SIGNATURE");
	}
	if (signature.algorithm !== "Ed25519") {
		return failed("ALGORITHM");
	}
	const expectedKeyId = await computeKeyId(publicSpki);
	if (!constantTimeEqual(signature.keyId, expectedKeyId)) {
		return failed("KEY_ID_MISMATCH");
	}
	const raw = decodeBase64url(signature.valueBase64url);
	if (raw === undefined || raw.length !== ED25519_SIGNATURE_BYTES) {
		return failed("MALFORMED_SIGNATURE");
	}
	const valid = await verifyEd25519(publicKey, message, raw, provider);
	return valid ? { ok: true } : failed("BAD_SIGNATURE");
}
