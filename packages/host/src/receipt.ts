/**
 * Signed public receipt export (SYSTEM_ARCHITECTURE §3.7, execution unit
 * 09-03).
 *
 * The host turns the verified, redacted log prefix from `AuditChain` into a
 * `PublicReceipt`:
 *
 * - Only a FULL prefix is receipted: `firstSeq = 1`, `lastSeq = eventCount`,
 *   `genesisDigest` is the 32-zero-byte genesis and `headDigest` is the public
 *   digest of the final event. An empty log is refused, and so is a log larger
 *   than one receipt can carry, because partial segments are not a v1 format.
 * - The Ed25519 signature covers the checkpoint only:
 *   `UTF8("AEGIS-RECEIPT-v1\n") || JCS(checkpoint)`. The events are bound to it
 *   through `headDigest` and the count.
 * - The signing key is `trust/receipt.pkcs8`, read only after the home, the
 *   trust directory and the key file prove owner-only access. Its keyId is
 *   derived from the key itself and must be TRUSTED with role `receipt` in the
 *   public key registry, so a revoked or wrong-role key never signs.
 * - Nothing private is exported. This module never reads the private chain
 *   key, and the public chain export it consumes already carries no private
 *   chain value. The receipt is built from the redacted events alone.
 * - Before returning, the receipt is checked with the independent core
 *   verifier under the registry key, so the host cannot emit a receipt that
 *   the verifier would reject.
 *
 * A valid receipt proves the signer attested to this prefix. It does not prove
 * freshness, completeness of later history, or an uncompromised host.
 */
import { join } from "node:path";
import {
	type Checkpoint,
	LIMITS,
	type PublicReceipt,
	validateCheckpoint,
	validatePublicReceipt,
} from "../../core/src/artifacts.js";
import type { Clock } from "../../core/src/contracts.js";
import {
	base64urlEncode,
	CryptoError,
	computeKeyId,
	constantTimeEqual,
	DOMAINS,
	exportPublicKeySpki,
	importPrivateKeyPkcs8,
	signDomainPayload,
} from "../../core/src/crypto.js";
import { verifyReceipt } from "../../core/src/verifier.js";
import {
	type AuditChain,
	GENESIS_HEX,
	type LogKeyOptions,
	type PublicChainExport,
} from "./audit.js";
import {
	createNodeFsProvider,
	createOsPermissionProvider,
	KeysError,
	KeyTrustStore,
	type PathKind,
	type PermissionProvider,
} from "./keys.js";
import { StoreError } from "./store.js";

/** Trust-storage file name of the receipt signing key, inside `AEGIS_HOME/trust`. */
export const RECEIPT_KEY_FILE = "receipt.pkcs8";
const RECEIPT_KEY_BYTES = 48;
const RECEIPT_ID_RANDOM_BYTES = 16;

export interface ReceiptExportOptions extends LogKeyOptions {
	/** Source of `createdAtUtc`. Defaults to the system clock. */
	clock?: Clock;
	/** Injected WebCrypto provider. Defaults to the runtime's. */
	subtle?: SubtleCrypto;
}

/** The only capability the signer needs from the audit chain. */
export type PublicChainSource = Pick<AuditChain, "exportPublic">;

const systemClock: Clock = {
	nowUtc: () => new Date().toISOString(),
	monotonicMs: () => performance.now(),
};

function invalid(message: string): never {
	throw new StoreError("INVALID_INPUT", message);
}

function corrupt(message: string): never {
	throw new StoreError("STORE_CORRUPT", message);
}

function pathKey(path: string): string {
	return process.platform === "linux" ? path : path.toLowerCase();
}

function randomReceiptId(): string {
	const bytes = globalThis.crypto.getRandomValues(
		new Uint8Array(RECEIPT_ID_RANDOM_BYTES),
	);
	return `rcpt-${Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("")}`;
}

function resolveSubtle(subtle: SubtleCrypto | undefined): SubtleCrypto {
	const provider = subtle ?? globalThis.crypto?.subtle;
	if (typeof provider !== "object" || provider === null) {
		throw new CryptoError("UNSUPPORTED_CRYPTO");
	}
	return provider;
}

/* ------------------------------------------------------------------ */
/* Receipt signing key                                                 */
/* ------------------------------------------------------------------ */

interface ReceiptSigner {
	readonly privateKey: CryptoKey;
	readonly keyId: string;
	readonly spkiBase64url: string;
}

function guardIo<T>(operation: () => T): T {
	try {
		return operation();
	} catch (error) {
		if (error instanceof KeysError) {
			throw error;
		}
		throw new KeysError("IO_FAILED", { cause: error });
	}
}

function verifyOwnerOnly(
	permissions: PermissionProvider,
	path: string,
	kind: PathKind,
): void {
	try {
		permissions.verifyOwnerOnly(path, kind);
	} catch (error) {
		throw error instanceof KeysError
			? error
			: new KeysError("PERMISSION_UNVERIFIED", { cause: error });
	}
}

/** Reads the PKCS8 bytes of `trust/receipt.pkcs8` after proving owner-only access. */
function readReceiptKeyBytes(options: ReceiptExportOptions): Uint8Array {
	const fs = options.fs ?? createNodeFsProvider();
	const permissions = options.permissions ?? createOsPermissionProvider();
	const store = KeyTrustStore.open({
		aegisHome: options.aegisHome,
		fs,
		permissions,
		...(options.repoRoots === undefined
			? {}
			: { repoRoots: options.repoRoots }),
	});
	const homeDir = store.home;
	const trustDir = join(homeDir, "trust");
	const keyPath = join(trustDir, RECEIPT_KEY_FILE);

	guardIo(() => {
		if (!fs.exists(homeDir) || !fs.exists(trustDir) || !fs.exists(keyPath)) {
			throw new KeysError("NOT_INITIALIZED", { detail: RECEIPT_KEY_FILE });
		}
		const realHome = fs.realpath(homeDir);
		const realTrust = fs.realpath(trustDir);
		const realKey = fs.realpath(keyPath);
		if (
			pathKey(realHome) !== pathKey(homeDir) ||
			pathKey(realTrust) !== pathKey(join(realHome, "trust")) ||
			pathKey(realKey) !== pathKey(join(realTrust, RECEIPT_KEY_FILE))
		) {
			throw new KeysError("INVALID_HOME", {
				detail: "key location resolves outside AEGIS_HOME",
			});
		}
	});
	verifyOwnerOnly(permissions, homeDir, "directory");
	verifyOwnerOnly(permissions, trustDir, "directory");
	verifyOwnerOnly(permissions, keyPath, "file");
	return guardIo(() => fs.readFile(keyPath, RECEIPT_KEY_BYTES));
}

/** SPKI of the public half of an Ed25519 private key, via its public JWK member. */
async function publicSpkiOf(
	privateKey: CryptoKey,
	subtle: SubtleCrypto,
): Promise<Uint8Array> {
	try {
		const jwk = await subtle.exportKey("jwk", privateKey);
		if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || jwk.x === undefined) {
			throw new CryptoError("INVALID_KEY");
		}
		const publicKey = await subtle.importKey(
			"jwk",
			{ kty: "OKP", crv: "Ed25519", x: jwk.x },
			{ name: "Ed25519" },
			true,
			["verify"],
		);
		return await exportPublicKeySpki(publicKey, subtle);
	} catch (error) {
		if (error instanceof CryptoError) {
			throw error;
		}
		throw new CryptoError("OPERATION_FAILED", { cause: error });
	}
}

/**
 * Loads the signer and proves it is the registry's TRUSTED `receipt` key.
 * Throws `KeysError` (`NOT_INITIALIZED`, `UNKNOWN_KEY`, `KEY_REVOKED`,
 * `ROLE_MISMATCH`, permission errors) and `CryptoError`.
 */
async function loadReceiptSigner(
	options: ReceiptExportOptions,
	subtle: SubtleCrypto,
): Promise<ReceiptSigner> {
	const bytes = readReceiptKeyBytes(options);
	try {
		const probe = await importPrivateKeyPkcs8(bytes, subtle, true);
		const keyId = await computeKeyId(await publicSpkiOf(probe, subtle));
		const privateKey = await importPrivateKeyPkcs8(bytes, subtle);
		const store = KeyTrustStore.open({
			aegisHome: options.aegisHome,
			...(options.fs === undefined ? {} : { fs: options.fs }),
			...(options.permissions === undefined
				? {}
				: { permissions: options.permissions }),
			...(options.repoRoots === undefined
				? {}
				: { repoRoots: options.repoRoots }),
			subtle,
		});
		const trusted = await store.resolve(keyId, "receipt");
		return {
			privateKey,
			keyId,
			spkiBase64url: base64urlEncode(trusted.spki),
		};
	} finally {
		bytes.fill(0);
	}
}

/* ------------------------------------------------------------------ */
/* Full-prefix checks                                                  */
/* ------------------------------------------------------------------ */

/** The export must be one complete prefix of one log, or nothing is signed. */
function assertFullPrefix(prefix: PublicChainExport): void {
	const count = prefix.events.length;
	if (count === 0) {
		invalid("an empty log cannot be receipted");
	}
	if (count > LIMITS.maxReceiptEvents) {
		invalid("log exceeds one receipt; partial receipts are not supported");
	}
	if (
		prefix.firstSeq !== 1 ||
		prefix.lastSeq !== count ||
		prefix.eventCount !== count
	) {
		corrupt("exported prefix does not start at 1 and end at its event count");
	}
	if (!constantTimeEqual(prefix.genesisDigest, GENESIS_HEX)) {
		corrupt("exported prefix does not start from the genesis digest");
	}
	prefix.events.forEach((entry, index) => {
		if (entry.event.logId !== prefix.logId || entry.event.seq !== index + 1) {
			corrupt(`exported event ${index + 1} is not contiguous in its log`);
		}
	});
	const last = prefix.events[count - 1];
	if (
		last === undefined ||
		!constantTimeEqual(last.publicDigest, prefix.headDigest)
	) {
		corrupt("exported head digest differs from the final event digest");
	}
}

/* ------------------------------------------------------------------ */
/* Public API                                                          */
/* ------------------------------------------------------------------ */

/**
 * Signs the full redacted log prefix and returns the public receipt.
 *
 * Fails closed with `StoreError` (`INVALID_INPUT` for an empty or oversized
 * log or a bad clock value, `STORE_CORRUPT` when the audit chain or ledger does
 * not verify), `KeysError` for an unusable, missing, revoked or wrong-role
 * signing key, and `CryptoError` (`UNSUPPORTED_CRYPTO`) without Ed25519.
 */
export async function exportSignedReceipt(
	source: PublicChainSource,
	options: ReceiptExportOptions,
): Promise<PublicReceipt> {
	const subtle = resolveSubtle(options.subtle);
	const clock = options.clock ?? systemClock;
	const signer = await loadReceiptSigner(options, subtle);

	const prefix = await source.exportPublic();
	assertFullPrefix(prefix);

	const checked = validateCheckpoint({
		schemaVersion: 1,
		receiptId: randomReceiptId(),
		logId: prefix.logId,
		firstSeq: 1,
		lastSeq: prefix.lastSeq,
		eventCount: prefix.eventCount,
		genesisDigest: prefix.genesisDigest,
		headDigest: prefix.headDigest,
		createdAtUtc: clock.nowUtc(),
		keyId: signer.keyId,
	});
	if (!checked.ok) {
		return invalid(`checkpoint is invalid: ${checked.reason}`);
	}
	const checkpoint: Checkpoint = checked.value;

	const signature = await signDomainPayload(
		DOMAINS.RECEIPT,
		{ ...checkpoint },
		signer.privateKey,
		signer.keyId,
		subtle,
	);
	const receipt: PublicReceipt = {
		schemaVersion: 1,
		checkpoint,
		events: prefix.events.map((entry) => entry.event),
		signature,
	};

	const shape = validatePublicReceipt(receipt);
	if (!shape.ok) {
		return corrupt(`signed receipt is malformed: ${shape.reason}`);
	}
	if (
		new TextEncoder().encode(JSON.stringify(receipt)).length >
		LIMITS.maxReceiptBytes
	) {
		invalid("receipt exceeds the export size limit");
	}
	const verdict = await verifyReceipt(
		receipt,
		{ [signer.keyId]: signer.spkiBase64url },
		subtle,
	);
	if (verdict.status !== "SIGNATURE_AND_CHAIN_VALID") {
		corrupt(`signed receipt failed self-verification: ${verdict.status}`);
	}
	return receipt;
}

/**
 * The verification pin set for receipts: `keyId -> SPKI base64url` for every
 * registry record that is TRUSTED with role `receipt`. Revoked keys and keys
 * of any other role are left out, which is how `verifyReceipt` learns to
 * reject them.
 */
export async function trustedReceiptKeys(
	store: KeyTrustStore,
): Promise<Record<string, string>> {
	const pins: Record<string, string> = {};
	for (const record of await store.load()) {
		if (record.role === "receipt" && record.status === "TRUSTED") {
			pins[record.keyId] = record.spkiBase64url;
		}
	}
	return pins;
}
