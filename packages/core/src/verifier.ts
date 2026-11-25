/**
 * Independent public receipt verifier (SYSTEM_ARCHITECTURE §3.7, §5.2,
 * execution unit 09-03).
 *
 * Browser-safe: no Node built-ins, only WebCrypto through `crypto.ts` and the
 * shared artifact validators. It never receives or derives a private chain
 * key, so it cannot confirm anything about the private ledger.
 *
 * Trust model:
 * - The verification key comes ONLY from `trustedKeys`, a record of
 *   `keyId -> SPKI (unpadded base64url)` that the caller pinned independently
 *   of the receipt. The receipt schema is closed, so a key embedded in the
 *   receipt is rejected as an unknown field and is never consulted.
 * - A pinned entry is accepted only when `sha256(SPKI)` equals the
 *   checkpoint `keyId`. Unknown, malformed and swapped entries are
 *   `UNTRUSTED_KEY`. Role and revocation filtering happens when the caller
 *   builds `trustedKeys`: a key that is revoked or registered for another
 *   role must not be in the record.
 *
 * Checks, in order, each failing closed:
 * 1. Ed25519 feature probe, else `UNSUPPORTED_CRYPTO` (no alternate algorithm).
 * 2. Closed schema and cross-field rules (contiguous `seq` from 1, count and
 *    `lastSeq` agree, same `logId`, `signature.keyId === checkpoint.keyId`),
 *    plus `genesisDigest` being the 32-zero-byte genesis.
 * 3. Pinned key resolution for `checkpoint.keyId`.
 * 4. Ed25519 signature over `UTF8("AEGIS-RECEIPT-v1\n") || JCS(checkpoint)`.
 * 5. Recomputation of `d_i = SHA256(raw(d_(i-1)) || JCS(event_i))` from 32
 *    zero bytes, constant-time compared with `checkpoint.headDigest`.
 *
 * A passing verdict is limited. The signature binds the checkpoint to the
 * signer, and the chain binds the events to the checkpoint. Neither proves
 * the receipt is recent, that later events were not withheld, or that a
 * compromised signing host did not fabricate the statements. `freshness` is
 * therefore always `NOT_EXTERNALLY_ANCHORED`.
 */
import { type VerificationReport, validatePublicReceipt } from "./artifacts.js";
import { CanonicalError, canonicalBytes } from "./canonical.js";
import {
	base64urlDecode,
	CryptoError,
	computeKeyId,
	constantTimeEqual,
	DOMAINS,
	isEd25519Supported,
	sha256Bytes,
	verifyDomainPayload,
} from "./crypto.js";

const GENESIS_DIGEST = "0".repeat(64);
const DIGEST_BYTES = 32;
const MAX_REASON_CHARS = 256;

const VALID_REASON =
	"signature and chain valid under a pinned trusted key; recency, completeness and signer honesty are not established";

type Status = VerificationReport["status"];

function report(
	status: Status,
	reason: string,
	verifiedEvents: number,
	keyId: string | null,
): VerificationReport {
	return {
		schemaVersion: 1,
		status,
		reason: reason.slice(0, MAX_REASON_CHARS),
		verifiedEvents,
		keyId,
		freshness: "NOT_EXTERNALLY_ANCHORED",
	};
}

const invalid = (reason: string): VerificationReport =>
	report("INVALID", reason, 0, null);

const untrusted = (reason: string): VerificationReport =>
	report("UNTRUSTED_KEY", reason, 0, null);

const unsupported = (): VerificationReport =>
	report(
		"UNSUPPORTED_CRYPTO",
		"WebCrypto Ed25519 is unavailable; no verdict was produced",
		0,
		null,
	);

function toHex(bytes: Uint8Array): string {
	return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
		"",
	);
}

/** `raw(previous) || body`. */
function chainInput(previous: Uint8Array, body: Uint8Array): Uint8Array {
	const out = new Uint8Array(previous.length + body.length);
	out.set(previous, 0);
	out.set(body, previous.length);
	return out;
}

type PinnedKey =
	| { readonly ok: true; readonly spki: Uint8Array }
	| { readonly ok: false; readonly reason: string };

const pinFailure = (reason: string): PinnedKey => ({ ok: false, reason });

/**
 * Resolves the SPKI pinned for `keyId`. Only own properties count, so a
 * `keyId` such as `constructor` cannot reach an inherited value, and the
 * fingerprint of the pinned bytes must equal `keyId`.
 */
async function resolvePinned(
	trustedKeys: Readonly<Record<string, string>>,
	keyId: string,
): Promise<PinnedKey> {
	if (
		typeof trustedKeys !== "object" ||
		trustedKeys === null ||
		!Object.hasOwn(trustedKeys, keyId)
	) {
		return pinFailure("checkpoint keyId is not among the pinned trusted keys");
	}
	const entry: unknown = trustedKeys[keyId];
	if (typeof entry !== "string") {
		return pinFailure("pinned key entry is not a base64url string");
	}
	let spki: Uint8Array;
	try {
		spki = base64urlDecode(entry);
	} catch (error) {
		if (error instanceof CryptoError && error.code === "INVALID_BASE64URL") {
			return pinFailure("pinned key entry is not strict base64url");
		}
		throw error;
	}
	let fingerprint: string;
	try {
		fingerprint = await computeKeyId(spki);
	} catch (error) {
		if (error instanceof CryptoError && error.code === "INVALID_KEY") {
			return pinFailure("pinned key entry is not an Ed25519 SPKI");
		}
		throw error;
	}
	if (!constantTimeEqual(fingerprint, keyId)) {
		return pinFailure(
			"pinned key fingerprint does not match the checkpoint keyId",
		);
	}
	return { ok: true, spki };
}

async function evaluate(
	receipt: unknown,
	trustedKeys: Readonly<Record<string, string>>,
	subtle: SubtleCrypto | undefined,
): Promise<VerificationReport> {
	if (!(await isEd25519Supported(subtle))) {
		return unsupported();
	}

	const checked = validatePublicReceipt(receipt);
	if (!checked.ok) {
		return invalid(`receipt is malformed: ${checked.reason}`);
	}
	const { checkpoint, events, signature } = checked.value;
	if (!constantTimeEqual(checkpoint.genesisDigest, GENESIS_DIGEST)) {
		return invalid("checkpoint genesisDigest is not the 32-zero-byte genesis");
	}
	if (checkpoint.lastSeq !== events.length) {
		return invalid("checkpoint lastSeq differs from the number of events");
	}

	const pinned = await resolvePinned(trustedKeys, checkpoint.keyId);
	if (!pinned.ok) {
		return untrusted(pinned.reason);
	}

	let signed: Awaited<ReturnType<typeof verifyDomainPayload>>;
	try {
		signed = await verifyDomainPayload(
			DOMAINS.RECEIPT,
			{ ...checkpoint },
			signature,
			pinned.spki,
			subtle,
		);
	} catch (error) {
		if (error instanceof CryptoError && error.code === "INVALID_KEY") {
			return untrusted("pinned key could not be imported");
		}
		throw error;
	}
	if (!signed.ok) {
		return invalid(`signature rejected: ${signed.reason}`);
	}

	let link: Uint8Array = new Uint8Array(DIGEST_BYTES);
	for (const event of events) {
		link = await sha256Bytes(
			chainInput(link, canonicalBytes({ ...event })),
			subtle,
		);
	}
	if (!constantTimeEqual(toHex(link), checkpoint.headDigest)) {
		return invalid("recomputed head digest differs from checkpoint headDigest");
	}

	return report(
		"SIGNATURE_AND_CHAIN_VALID",
		VALID_REASON,
		events.length,
		checkpoint.keyId,
	);
}

/**
 * Verifies a public receipt against independently pinned keys. Never throws
 * for hostile input: malformed receipts are `INVALID`, unpinned or mismatched
 * keys are `UNTRUSTED_KEY`, and a runtime without Ed25519 is
 * `UNSUPPORTED_CRYPTO`. Only `SIGNATURE_AND_CHAIN_VALID` names a key.
 *
 * @param receipt Untrusted receipt, normally parsed with `parseBounded`.
 * @param trustedKeys `keyId -> SPKI base64url`, supplied out of band.
 * @param subtle Optional `SubtleCrypto` override for capability probing.
 */
export async function verifyReceipt(
	receipt: unknown,
	trustedKeys: Readonly<Record<string, string>>,
	subtle?: SubtleCrypto,
): Promise<VerificationReport> {
	try {
		return await evaluate(receipt, trustedKeys, subtle);
	} catch (error) {
		if (error instanceof CryptoError && error.code === "UNSUPPORTED_CRYPTO") {
			return unsupported();
		}
		if (error instanceof CryptoError || error instanceof CanonicalError) {
			return invalid(`verification could not complete: ${error.code}`);
		}
		throw error;
	}
}
