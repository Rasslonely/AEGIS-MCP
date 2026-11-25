/**
 * TLS pinning for the real remote MCP client (SYSTEM_ARCHITECTURE Target 1,
 * Phase 13-02). A `TlsPinConfig` is signed policy data: an https origin, an
 * optional custom CA bundle, one to sixteen SPKI SHA-256 pins and an optional
 * mTLS client certificate and key.
 *
 * Trust is the conjunction of three checks and none of them is optional:
 * the chain validates (`rejectUnauthorized: true`, against the custom CA when
 * one is configured, else the system roots), the certificate matches the
 * hostname (`tls.checkServerIdentity`), and the leaf SPKI SHA-256 equals one
 * of the pins. A valid chain from the custom CA never replaces the pin.
 *
 * Nothing here reads `NODE_TLS_REJECT_UNAUTHORIZED` or ever turns
 * verification off. The minimum protocol version is TLS 1.2.
 *
 * Every rejection is a `TlsPinError` with a stable code and a fixed message.
 * Messages never include paths, certificate bytes or key material.
 */
import { createHash, X509Certificate } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import {
	type ConnectionOptions,
	createSecureContext,
	checkServerIdentity as nodeCheckServerIdentity,
	type PeerCertificate,
	type SecureContext,
} from "node:tls";
import { validateTlsPinConfig } from "../../core/src/artifacts.js";
import type { TlsPinConfig } from "../../core/src/contracts.js";
import { constantTimeEqual } from "../../core/src/crypto.js";

const ERROR_MESSAGES = {
	INVALID_CONFIG: "TLS pin configuration is invalid",
	UNSUPPORTED_SCHEME: "TLS pin origin must use https",
	CA_READ_FAILED: "CA bundle could not be read",
	MTLS_PARTIAL_CONFIG: "mTLS needs both a client certificate and a client key",
	MTLS_READ_FAILED: "mTLS client certificate or key could not be read",
	CERT_MISSING: "peer certificate is missing or unreadable",
	SPKI_PIN_MISMATCH: "peer certificate SPKI does not match any pin",
	HOSTNAME_MISMATCH: "peer certificate does not match the hostname",
} as const;

export type TlsPinErrorCode = keyof typeof ERROR_MESSAGES;

export class TlsPinError extends Error {
	readonly code: TlsPinErrorCode;

	constructor(code: TlsPinErrorCode, options?: ErrorOptions) {
		super(`${code}: ${ERROR_MESSAGES[code]}`, options);
		this.name = "TlsPinError";
		this.code = code;
	}
}

/** Largest CA bundle, client certificate or client key file accepted. */
export const MAX_TLS_FILE_BYTES = 262_144;

/** Lowest protocol version a pinned connection may negotiate. */
export const TLS_MIN_VERSION = "TLSv1.2";

/**
 * Validates the closed `TlsPinConfig` shape and refuses a half-configured
 * mTLS pair. Returns the same object when it is acceptable.
 */
export function assertTlsPinConfig(config: TlsPinConfig): TlsPinConfig {
	const candidate: unknown = config;
	if (typeof candidate === "object" && candidate !== null) {
		const origin = (candidate as { origin?: unknown }).origin;
		if (typeof origin === "string" && !/^https:\/\//i.test(origin)) {
			throw new TlsPinError("UNSUPPORTED_SCHEME");
		}
	}
	const checked = validateTlsPinConfig(candidate);
	if (!checked.ok) {
		throw new TlsPinError("INVALID_CONFIG");
	}
	const value = checked.value;
	if ((value.clientCertPath === null) !== (value.clientKeyPath === null)) {
		throw new TlsPinError("MTLS_PARTIAL_CONFIG");
	}
	return value;
}

function readBounded(
	path: string,
	failure: "CA_READ_FAILED" | "MTLS_READ_FAILED",
) {
	try {
		const size = statSync(path).size;
		if (size === 0 || size > MAX_TLS_FILE_BYTES) {
			throw new TlsPinError(failure);
		}
		return readFileSync(path);
	} catch (error) {
		if (error instanceof TlsPinError) {
			throw error;
		}
		throw new TlsPinError(failure, { cause: error });
	}
}

function toX509(input: Uint8Array | string | X509Certificate): X509Certificate {
	if (input instanceof X509Certificate) {
		return input;
	}
	try {
		return new X509Certificate(input);
	} catch (error) {
		throw new TlsPinError("CERT_MISSING", { cause: error });
	}
}

/** Lowercase 64-hex SHA-256 of the certificate's DER SubjectPublicKeyInfo. */
export function computeSpkiSha256(
	certDerOrPem: Uint8Array | string | X509Certificate,
): string {
	const certificate = toX509(certDerOrPem);
	const spki = certificate.publicKey.export({ type: "spki", format: "der" });
	return createHash("sha256").update(spki).digest("hex");
}

/**
 * True when the certificate's SPKI SHA-256 equals one of the pins. Every pin
 * is compared, so the time taken does not reveal which one matched.
 */
export function verifyCertificateSpkiPin(
	certDer: Uint8Array,
	pinnedSpkiSha256: readonly string[],
): boolean {
	if (certDer.byteLength === 0) {
		throw new TlsPinError("CERT_MISSING");
	}
	const actual = computeSpkiSha256(certDer);
	let matched = false;
	for (const pin of pinnedSpkiSha256) {
		matched = constantTimeEqual(actual, pin.toLowerCase()) || matched;
	}
	return matched;
}

/** Trust anchors and optional client identity for one pinned origin. */
export function buildTlsSecureContext(config: TlsPinConfig): SecureContext {
	const checked = assertTlsPinConfig(config);
	const ca =
		checked.caBundlePemPath === null
			? undefined
			: readBounded(checked.caBundlePemPath, "CA_READ_FAILED");
	const cert =
		checked.clientCertPath === null
			? undefined
			: readBounded(checked.clientCertPath, "MTLS_READ_FAILED");
	const key =
		checked.clientKeyPath === null
			? undefined
			: readBounded(checked.clientKeyPath, "MTLS_READ_FAILED");
	return createSecureContext({
		...(ca === undefined ? {} : { ca }),
		...(cert === undefined ? {} : { cert }),
		...(key === undefined ? {} : { key }),
		minVersion: TLS_MIN_VERSION,
	});
}

/**
 * Options for `tls.connect`. `checkServerIdentity` first runs the standard
 * hostname check and then the SPKI pin. It returns the error instead of
 * throwing, which is the contract Node's TLS socket expects.
 */
export function buildTlsConnectionOptions(
	config: TlsPinConfig,
	servername?: string,
): ConnectionOptions {
	const checked = assertTlsPinConfig(config);
	const pins = [...checked.pinnedSpkiSha256];
	const secureContext = buildTlsSecureContext(checked);
	const checkServerIdentity = (
		host: string,
		cert: PeerCertificate,
	): Error | undefined => {
		const hostnameError = nodeCheckServerIdentity(host, cert);
		if (hostnameError !== undefined) {
			return new TlsPinError("HOSTNAME_MISMATCH", { cause: hostnameError });
		}
		if (!(cert.raw instanceof Uint8Array) || cert.raw.byteLength === 0) {
			return new TlsPinError("CERT_MISSING");
		}
		try {
			return verifyCertificateSpkiPin(cert.raw, pins)
				? undefined
				: new TlsPinError("SPKI_PIN_MISMATCH");
		} catch (error) {
			return error instanceof TlsPinError
				? error
				: new TlsPinError("CERT_MISSING", { cause: error });
		}
	};
	return {
		secureContext,
		rejectUnauthorized: true,
		minVersion: TLS_MIN_VERSION,
		ALPNProtocols: ["http/1.1"],
		checkServerIdentity,
		...(servername === undefined ? {} : { servername }),
	};
}
