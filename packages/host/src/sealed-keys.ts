/**
 * Opt-in OS-keychain sealing for Ed25519 role private keys (`operator.pkcs8`,
 * `receipt.pkcs8`, `approval.pkcs8`).
 *
 * - Default (`AUTO` / `FILE_ACL`): loads raw 48-byte PKCS8 files protected by
 *   owner-only ACLs (`0600` POSIX / single-owner DACL Windows).
 * - Opt-in (`AEGIS_KEYCHAIN_BACKEND=OS_KEYCHAIN`): seals PKCS8 bytes with AES-256-GCM
 *   via `KeychainSealer` (`Windows DPAPI` / `macOS Keychain` / `Linux secret-tool`)
 *   bound to AAD `{ purpose: "aegis-role-key", keyName: role }`.
 */

import { renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { parseBounded } from "../../core/src/canonical.js";
import {
	computeKeyId,
	exportPublicKeySpki,
	importPrivateKeyPkcs8,
} from "../../core/src/crypto.js";
import {
	createKeychainSealer,
	KeychainError,
	type KeychainMode,
	type OsKeychainDriver,
	resolveKeychainMode,
	type SealedBlob,
} from "./keychain.js";
import {
	createNodeFsProvider,
	createOsPermissionProvider,
	type KeyRole,
	KeysError,
	KeyTrustStore,
	type PermissionProvider,
} from "./keys.js";

const PKCS8_BYTES = 48;
const MAX_SEALED_KEY_BYTES = 64 * 1024;

function isSealedBlobText(bytes: Uint8Array): boolean {
	return bytes.length > PKCS8_BYTES && bytes[0] === 0x7b;
}

function keyFileName(role: Exclude<KeyRole, "publisher">): string {
	return `${role}.pkcs8`;
}

export interface RoleKeySealingOptions {
	readonly aegisHome: string;
	readonly mode?: KeychainMode;
	readonly driver?: OsKeychainDriver;
	readonly permissions?: PermissionProvider;
}

/**
 * Seals an existing raw 48-byte `<role>.pkcs8` key in-place using `KeychainSealer`.
 */
export async function sealRolePrivateKey(
	role: Exclude<KeyRole, "publisher">,
	options: RoleKeySealingOptions,
): Promise<void> {
	const permissions = options.permissions ?? createOsPermissionProvider();
	const fs = createNodeFsProvider();
	const store = KeyTrustStore.open({
		aegisHome: options.aegisHome,
		fs,
		permissions,
	});
	const trustDir = join(store.home, "trust");
	const keyPath = join(trustDir, keyFileName(role));
	permissions.verifyOwnerOnly(store.home, "directory");
	permissions.verifyOwnerOnly(trustDir, "directory");
	permissions.verifyOwnerOnly(keyPath, "file");

	const raw = fs.readFile(keyPath, MAX_SEALED_KEY_BYTES);
	try {
		if (isSealedBlobText(raw)) {
			// Already sealed.
			return;
		}
		if (raw.length !== PKCS8_BYTES) {
			throw new KeysError("IO_FAILED", {
				detail: `${keyFileName(role)} has unexpected length`,
			});
		}
		const mode = options.mode ?? resolveKeychainMode();
		const sealer = await createKeychainSealer({
			storageDir: join(store.home, "sealing"),
			mode,
			permissions,
			...(options.driver === undefined ? {} : { driver: options.driver }),
		});
		const sealed = await sealer.seal(raw, {
			purpose: "aegis-role-key",
			keyName: role,
		});
		const tempPath = `${keyPath}.tmp.${process.pid}`;
		try {
			writeFileSync(tempPath, `${JSON.stringify(sealed)}\n`, { mode: 0o600 });
			permissions.enforceOwnerOnly(tempPath, "file");
			renameSync(tempPath, keyPath);
			permissions.verifyOwnerOnly(keyPath, "file");
		} catch (error) {
			rmSync(tempPath, { force: true });
			throw error;
		}
	} finally {
		raw.fill(0);
	}
}

export interface LoadedSigningKey {
	readonly keyId: string;
	readonly privateKey: CryptoKey;
}

/**
 * Loads a role signing key (`operator`, `receipt`, or `approval`), proving
 * owner-only permissions, unsealing via `KeychainSealer` when sealed, and
 * verifying membership in the pinned public key registry.
 */
export async function loadRolePrivateKey(
	aegisHome: string,
	role: Exclude<KeyRole, "publisher">,
	options: {
		readonly env?: Readonly<Record<string, string | undefined>>;
		readonly subtle?: SubtleCrypto;
		readonly driver?: OsKeychainDriver;
		readonly permissions?: PermissionProvider;
	} = {},
): Promise<LoadedSigningKey> {
	const subtle = options.subtle;
	const provider = subtle ?? globalThis.crypto.subtle;
	const fs = createNodeFsProvider();
	const permissions = options.permissions ?? createOsPermissionProvider();
	const store = KeyTrustStore.open({
		aegisHome,
		fs,
		permissions,
		...(subtle === undefined ? {} : { subtle }),
	});
	const trustDir = join(store.home, "trust");
	const keyPath = join(trustDir, keyFileName(role));
	permissions.verifyOwnerOnly(store.home, "directory");
	permissions.verifyOwnerOnly(trustDir, "directory");
	permissions.verifyOwnerOnly(keyPath, "file");

	const stored = fs.readFile(keyPath, MAX_SEALED_KEY_BYTES);
	let pkcs8: Uint8Array;
	if (isSealedBlobText(stored)) {
		const mode = resolveKeychainMode(options.env);
		const sealer = await createKeychainSealer({
			storageDir: join(store.home, "sealing"),
			mode,
			permissions,
			...(options.driver === undefined ? {} : { driver: options.driver }),
		});
		const text = new TextDecoder("utf-8", {
			fatal: true,
			ignoreBOM: true,
		}).decode(stored);
		const parsed = parseBounded(
			text,
			MAX_SEALED_KEY_BYTES,
		) as unknown as SealedBlob;
		pkcs8 = await sealer.unseal(parsed, {
			purpose: "aegis-role-key",
			keyName: role,
		});
	} else {
		if (stored.length !== PKCS8_BYTES) {
			throw new KeychainError("INVALID_SEALED_BLOB", {
				detail: "key file is neither raw PKCS8 nor a sealed keychain envelope",
			});
		}
		pkcs8 = stored;
	}

	try {
		const probe = await importPrivateKeyPkcs8(pkcs8, subtle, true);
		const jwk = await provider.exportKey("jwk", probe);
		if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || jwk.x === undefined) {
			throw new KeysError("IO_FAILED", { detail: "not an Ed25519 JWK" });
		}
		const publicKey = await provider.importKey(
			"jwk",
			{ kty: "OKP", crv: "Ed25519", x: jwk.x },
			{ name: "Ed25519" },
			true,
			["verify"],
		);
		const keyId = await computeKeyId(
			await exportPublicKeySpki(publicKey, subtle),
		);
		await store.resolve(keyId, role);
		const privateKey = await importPrivateKeyPkcs8(pkcs8, subtle);
		return { keyId, privateKey };
	} finally {
		stored.fill(0);
		pkcs8.fill(0);
	}
}
