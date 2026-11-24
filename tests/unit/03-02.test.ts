import {
	createHash,
	createPrivateKey,
	createPublicKey,
	sign as nodeSign,
	verify as nodeVerify,
} from "node:crypto";
import { readFileSync } from "node:fs";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import type { Signature } from "../../packages/core/src/artifacts.js";
import { canonicalBytes } from "../../packages/core/src/canonical.js";
import type { JsonValue } from "../../packages/core/src/contracts.js";
import {
	base64urlDecode,
	base64urlEncode,
	CryptoError,
	computeKeyId,
	constantTimeEqual,
	DOMAINS,
	domainMessage,
	exportPrivateKeyPkcs8,
	exportPublicKeySpki,
	generateEd25519KeyPair,
	hmacSha256,
	importPrivateKeyPkcs8,
	importPublicKeySpki,
	isEd25519Supported,
	sha256Bytes,
	signDomainPayload,
	signEd25519,
	verifyDomainPayload,
	verifyEd25519,
} from "../../packages/core/src/crypto.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const ALL_DOMAINS = [
	"AEGIS-PUBLISHER-v1",
	"AEGIS-LOCK-v1",
	"AEGIS-APPROVAL-v1",
	"AEGIS-RECEIPT-v1",
	"AEGIS-LAUNCH-v1",
	"AEGIS-POLICY-v1",
] as const;

function hex(bytes: Uint8Array): string {
	return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
		"",
	);
}

function fromHex(text: string): Uint8Array {
	const out = new Uint8Array(text.length / 2);
	for (let index = 0; index < out.length; index += 1) {
		out[index] = Number.parseInt(text.slice(index * 2, index * 2 + 2), 16);
	}
	return out;
}

function concat(...parts: Uint8Array[]): Uint8Array {
	const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
	let offset = 0;
	for (const part of parts) {
		out.set(part, offset);
		offset += part.length;
	}
	return out;
}

async function codeOf(operation: () => Promise<unknown>): Promise<string> {
	try {
		await operation();
	} catch (error) {
		if (error instanceof CryptoError) {
			return error.code;
		}
		throw error;
	}
	return "NO_ERROR";
}

function codeOfSync(operation: () => unknown): string {
	try {
		operation();
	} catch (error) {
		if (error instanceof CryptoError) {
			return error.code;
		}
		throw error;
	}
	return "NO_ERROR";
}

/* RFC 8032 section 7.1, TEST 1 (empty message). */
const RFC8032_SECRET =
	"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const RFC8032_PUBLIC =
	"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const RFC8032_SIGNATURE =
	"e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

const SPKI_PREFIX = "302a300506032b6570032100";
const PKCS8_PREFIX = "302e020100300506032b657004220420";

const FIXTURE_SPKI = fromHex(SPKI_PREFIX + RFC8032_PUBLIC);
const FIXTURE_PKCS8 = fromHex(PKCS8_PREFIX + RFC8032_SECRET);
const FIXTURE_KEY_ID = createHash("sha256").update(FIXTURE_SPKI).digest("hex");

const PAYLOAD: JsonValue = {
	schemaVersion: 1,
	keyId: FIXTURE_KEY_ID,
	scope: { serverId: "srv-é-😀", seq: 7 },
	flags: [true, null, 1.5],
};

async function fixtureSigner() {
	return importPrivateKeyPkcs8(FIXTURE_PKCS8);
}

async function signedBy(domain: (typeof ALL_DOMAINS)[number]) {
	return signDomainPayload(
		domain,
		PAYLOAD,
		await fixtureSigner(),
		FIXTURE_KEY_ID,
	);
}

/**
 * A SubtleCrypto that behaves like an older browser: digest and HMAC work,
 * but every Ed25519 operation throws NotSupportedError.
 */
function subtleWithoutEd25519(): SubtleCrypto {
	const real = globalThis.crypto.subtle;
	const isEd25519 = (algorithm: unknown): boolean =>
		algorithm === "Ed25519" ||
		(typeof algorithm === "object" &&
			algorithm !== null &&
			"name" in algorithm &&
			algorithm.name === "Ed25519");
	const unsupported = (): never => {
		throw new DOMException("Unrecognized name.", "NotSupportedError");
	};
	return {
		digest: real.digest.bind(real),
		importKey: async (
			format: KeyFormat,
			keyData: BufferSource,
			algorithm: AlgorithmIdentifier | HmacImportParams,
			extractable: boolean,
			usages: KeyUsage[],
		) => {
			if (isEd25519(algorithm)) {
				return unsupported();
			}
			return real.importKey(
				format as "raw",
				keyData,
				algorithm as HmacImportParams,
				extractable,
				usages,
			);
		},
		generateKey: async () => unsupported(),
		exportKey: async () => unsupported(),
		sign: async (
			algorithm: AlgorithmIdentifier,
			key: CryptoKey,
			data: BufferSource,
		) => {
			if (isEd25519(algorithm)) {
				return unsupported();
			}
			return real.sign(algorithm, key, data);
		},
		verify: async () => unsupported(),
	} as unknown as SubtleCrypto;
}

describe("03-02 source hygiene", () => {
	const source = readFileSync(
		new URL("../../packages/core/src/crypto.ts", import.meta.url),
		"utf8",
	);

	it("is browser-safe: only relative imports, no Node built-ins", () => {
		const specifiers = [
			...source.matchAll(/(?:from|import)\s*\(?\s*["']([^"']+)["']/g),
		].map((match) => match[1] ?? "");
		expect(specifiers.length).toBeGreaterThan(0);
		for (const specifier of specifiers) {
			expect(specifier.startsWith("./")).toBe(true);
		}
		expect(source).not.toMatch(/node:/);
		expect(source).not.toMatch(/\brequire\s*\(/);
		expect(source).not.toMatch(/\bBuffer\b/);
		expect(source).not.toMatch(/\bprocess\./);
	});

	it("contains no insecure algorithm fallback", () => {
		expect(source).not.toMatch(/SHA-1|MD5|RSA|ECDSA|HS256|"none"/);
	});
});

describe("03-02 domain constants", () => {
	it("exposes exactly the six normative domains", () => {
		expect(Object.values(DOMAINS).sort()).toEqual([...ALL_DOMAINS].sort());
		expect(DOMAINS.PUBLISHER).toBe("AEGIS-PUBLISHER-v1");
		expect(DOMAINS.LOCK).toBe("AEGIS-LOCK-v1");
		expect(DOMAINS.APPROVAL).toBe("AEGIS-APPROVAL-v1");
		expect(DOMAINS.RECEIPT).toBe("AEGIS-RECEIPT-v1");
		expect(DOMAINS.LAUNCH).toBe("AEGIS-LAUNCH-v1");
		expect(DOMAINS.POLICY).toBe("AEGIS-POLICY-v1");
		expect(Object.isFrozen(DOMAINS)).toBe(true);
	});
});

describe("03-02 base64url (strict, unpadded)", () => {
	const vectors: [string, string][] = [
		["", ""],
		["f", "Zg"],
		["fo", "Zm8"],
		["foo", "Zm9v"],
		["foob", "Zm9vYg"],
		["fooba", "Zm9vYmE"],
		["foobar", "Zm9vYmFy"],
	];

	it("encodes RFC 4648 vectors without padding", () => {
		for (const [plain, encoded] of vectors) {
			expect(base64urlEncode(encoder.encode(plain))).toBe(encoded);
		}
	});

	it("decodes RFC 4648 vectors", () => {
		for (const [plain, encoded] of vectors) {
			if (encoded === "") {
				continue;
			}
			expect(decoder.decode(base64urlDecode(encoded))).toBe(plain);
		}
	});

	it("uses the URL-safe alphabet", () => {
		expect(base64urlEncode(Uint8Array.of(0xfb, 0xff, 0xfe))).toBe("-__-");
		expect(Array.from(base64urlDecode("-__-"))).toEqual([0xfb, 0xff, 0xfe]);
	});

	it("round-trips arbitrary bytes", () => {
		fc.assert(
			fc.property(fc.uint8Array({ minLength: 1, maxLength: 200 }), (bytes) => {
				const encoded = base64urlEncode(bytes);
				expect(encoded).toMatch(/^[A-Za-z0-9_-]+$/);
				expect(Array.from(base64urlDecode(encoded))).toEqual(Array.from(bytes));
			}),
			{ numRuns: 200, seed: 3002 },
		);
	});

	it("rejects padding, foreign characters, whitespace and empty input", () => {
		const rejected = [
			"Zg==",
			"Zm8=",
			"Zg=",
			"=",
			"Zm9v+A",
			"Zm9v/A",
			"Zm 9v",
			"Zm9v\n",
			" Zm9v",
			"Zm9v\u00e9",
			"Zm9v\u{1f600}",
			"Zm9v\0",
			"",
		];
		for (const text of rejected) {
			expect(codeOfSync(() => base64urlDecode(text))).toBe("INVALID_BASE64URL");
		}
	});

	it("rejects impossible lengths (len % 4 === 1)", () => {
		for (const text of ["A", "Zm9vY", "Zm9vYmFyZ"]) {
			expect(codeOfSync(() => base64urlDecode(text))).toBe("INVALID_BASE64URL");
		}
	});

	it("rejects non-zero trailing padding bits", () => {
		// "Zg" is canonical for 0x66; "Zh" would decode to the same byte.
		expect(codeOfSync(() => base64urlDecode("Zh"))).toBe("INVALID_BASE64URL");
		expect(codeOfSync(() => base64urlDecode("Zm9"))).toBe("INVALID_BASE64URL");
		expect(codeOfSync(() => base64urlDecode("Zm8"))).toBe("NO_ERROR");
	});

	it("rejects non-string input", () => {
		expect(codeOfSync(() => base64urlDecode(42 as unknown as string))).toBe(
			"INVALID_BASE64URL",
		);
	});
});

describe("03-02 SHA-256", () => {
	it("matches FIPS 180-4 vectors and returns 32 raw bytes", async () => {
		const abc = await sha256Bytes(encoder.encode("abc"));
		expect(abc).toBeInstanceOf(Uint8Array);
		expect(abc.length).toBe(32);
		expect(hex(abc)).toBe(
			"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
		);
		expect(hex(await sha256Bytes(new Uint8Array(0)))).toBe(
			"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		);
	});

	it("does not mutate or retain the caller's buffer", async () => {
		const input = encoder.encode("abc");
		const before = Array.from(input);
		await sha256Bytes(input);
		expect(Array.from(input)).toEqual(before);
	});
});

describe("03-02 HMAC-SHA256", () => {
	it("matches RFC 4231 test case 1", async () => {
		const tag = await hmacSha256(
			new Uint8Array(20).fill(0x0b),
			encoder.encode("Hi There"),
		);
		expect(hex(tag)).toBe(
			"b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
		);
	});

	it("matches RFC 4231 test case 2", async () => {
		const tag = await hmacSha256(
			encoder.encode("Jefe"),
			encoder.encode("what do ya want for nothing?"),
		);
		expect(hex(tag)).toBe(
			"5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
		);
	});

	it("depends on both key and data, and rejects an empty key", async () => {
		const data = encoder.encode("payload");
		const a = await hmacSha256(new Uint8Array(32).fill(1), data);
		const b = await hmacSha256(new Uint8Array(32).fill(2), data);
		const c = await hmacSha256(
			new Uint8Array(32).fill(1),
			encoder.encode("payload!"),
		);
		expect(hex(a)).not.toBe(hex(b));
		expect(hex(a)).not.toBe(hex(c));
		expect(await codeOf(() => hmacSha256(new Uint8Array(0), data))).toBe(
			"INVALID_KEY",
		);
	});
});

describe("03-02 Ed25519 key encodings", () => {
	it("imports the RFC 8032 fixture and reproduces the RFC signature", async () => {
		const signature = await signEd25519(
			await fixtureSigner(),
			new Uint8Array(0),
		);
		expect(signature.length).toBe(64);
		expect(hex(signature)).toBe(RFC8032_SIGNATURE);
		const publicKey = await importPublicKeySpki(FIXTURE_SPKI);
		expect(
			await verifyEd25519(
				publicKey,
				new Uint8Array(0),
				fromHex(RFC8032_SIGNATURE),
			),
		).toBe(true);
		expect(
			await verifyEd25519(
				publicKey,
				Uint8Array.of(0),
				fromHex(RFC8032_SIGNATURE),
			),
		).toBe(false);
	});

	it("round-trips SPKI DER and PKCS8 DER byte-for-byte", async () => {
		const publicKey = await importPublicKeySpki(FIXTURE_SPKI);
		expect(hex(await exportPublicKeySpki(publicKey))).toBe(
			SPKI_PREFIX + RFC8032_PUBLIC,
		);
		const generated = await generateEd25519KeyPair();
		const spki = await exportPublicKeySpki(generated.publicKey);
		const pkcs8 = await exportPrivateKeyPkcs8(generated.privateKey);
		expect(spki.length).toBe(44);
		expect(pkcs8.length).toBe(48);
		expect(hex(spki).startsWith(SPKI_PREFIX)).toBe(true);
		expect(hex(pkcs8).startsWith(PKCS8_PREFIX)).toBe(true);
		const reimported = await importPrivateKeyPkcs8(pkcs8);
		expect(await signEd25519(reimported, Uint8Array.of(1, 2, 3))).toEqual(
			await signEd25519(generated.privateKey, Uint8Array.of(1, 2, 3)),
		);
	});

	it("imports private keys as non-extractable", async () => {
		const imported = await fixtureSigner();
		expect(imported.extractable).toBe(false);
		expect(await codeOf(() => exportPrivateKeyPkcs8(imported))).toBe(
			"INVALID_KEY",
		);
	});

	it("rejects malformed SPKI", async () => {
		const bad: Uint8Array[] = [
			new Uint8Array(0),
			FIXTURE_SPKI.slice(0, 43),
			concat(FIXTURE_SPKI, Uint8Array.of(0)),
			fromHex(`302a300506032b656e032100${RFC8032_PUBLIC}`),
			fromHex(`302a300506032b6571032100${RFC8032_PUBLIC}`),
			fromHex(RFC8032_PUBLIC),
			FIXTURE_PKCS8,
		];
		for (const candidate of bad) {
			expect(await codeOf(() => importPublicKeySpki(candidate))).toBe(
				"INVALID_KEY",
			);
		}
	});

	it("rejects malformed PKCS8", async () => {
		const bad: Uint8Array[] = [
			new Uint8Array(0),
			FIXTURE_PKCS8.slice(0, 47),
			concat(FIXTURE_PKCS8, Uint8Array.of(0)),
			fromHex(`302e020100300506032b656e04220420${RFC8032_SECRET}`),
			fromHex(RFC8032_SECRET),
			FIXTURE_SPKI,
		];
		for (const candidate of bad) {
			expect(await codeOf(() => importPrivateKeyPkcs8(candidate))).toBe(
				"INVALID_KEY",
			);
		}
	});

	it("rejects non-Uint8Array key material", async () => {
		expect(
			await codeOf(() =>
				importPublicKeySpki("not bytes" as unknown as Uint8Array),
			),
		).toBe("INVALID_KEY");
	});

	it("rejects a public key used as a signer and vice versa", async () => {
		const publicKey = await importPublicKeySpki(FIXTURE_SPKI);
		expect(await codeOf(() => signEd25519(publicKey, Uint8Array.of(1)))).toBe(
			"INVALID_KEY",
		);
		const privateKey = await fixtureSigner();
		expect(
			await codeOf(() =>
				verifyEd25519(privateKey, Uint8Array.of(1), new Uint8Array(64)),
			),
		).toBe("INVALID_KEY");
	});
});

describe("03-02 keyId", () => {
	it("is lower-case hex sha256 of the SPKI bytes", async () => {
		const keyId = await computeKeyId(FIXTURE_SPKI);
		expect(keyId).toMatch(/^[0-9a-f]{64}$/);
		expect(keyId).toBe(FIXTURE_KEY_ID);
		expect(keyId).toBe(hex(await sha256Bytes(FIXTURE_SPKI)));
	});

	it("differs for a different key and for a raw (non-SPKI) fingerprint", async () => {
		const generated = await generateEd25519KeyPair();
		const otherId = await computeKeyId(
			await exportPublicKeySpki(generated.publicKey),
		);
		expect(otherId).not.toBe(FIXTURE_KEY_ID);
		expect(FIXTURE_KEY_ID).not.toBe(
			createHash("sha256").update(fromHex(RFC8032_PUBLIC)).digest("hex"),
		);
	});

	it("rejects bytes that are not an Ed25519 SPKI", async () => {
		expect(await codeOf(() => computeKeyId(fromHex(RFC8032_PUBLIC)))).toBe(
			"INVALID_KEY",
		);
	});
});

describe("03-02 domain message layout", () => {
	it("is UTF8(domain + LF) || JCS(payload) for every domain", () => {
		const payload: JsonValue = { b: [true, null], a: 1, "\u00e9": "x" };
		for (const domain of ALL_DOMAINS) {
			const message = domainMessage(domain, payload);
			expect(decoder.decode(message)).toBe(
				`${domain}\n{"a":1,"b":[true,null],"\u00e9":"x"}`,
			);
			expect(Array.from(message)).toEqual(
				Array.from(
					concat(encoder.encode(`${domain}\n`), canonicalBytes(payload)),
				),
			);
		}
	});

	it("is independent of key order via JCS", () => {
		expect(domainMessage("AEGIS-LOCK-v1", { a: 1, b: 2 })).toEqual(
			domainMessage("AEGIS-LOCK-v1", { b: 2, a: 1 }),
		);
	});

	it("rejects every domain string outside the normative six", () => {
		const bad = [
			"",
			"AEGIS-RECEIPT-v2",
			"aegis-receipt-v1",
			"AEGIS-RECEIPT-v1\n",
			" AEGIS-RECEIPT-v1",
			"AEGIS-RECEIPT",
			"AEGIS-RELEASE-v1",
		];
		for (const domain of bad) {
			expect(
				codeOfSync(() => domainMessage(domain as "AEGIS-LOCK-v1", {})),
			).toBe("INVALID_DOMAIN");
		}
	});
});

describe("03-02 domain-separated Ed25519 signatures", () => {
	it("signs the exact domain message (verified by node:crypto as independent oracle)", async () => {
		const nodePublic = createPublicKey({
			key: Buffer.from(FIXTURE_SPKI),
			format: "der",
			type: "spki",
		});
		for (const domain of ALL_DOMAINS) {
			const signature = await signedBy(domain);
			expect(signature.algorithm).toBe("Ed25519");
			expect(signature.keyId).toBe(FIXTURE_KEY_ID);
			expect(signature.valueBase64url).toMatch(/^[A-Za-z0-9_-]{86}$/);
			const literal = Buffer.concat([
				Buffer.from(`${domain}\n`, "utf8"),
				Buffer.from(canonicalBytes(PAYLOAD)),
			]);
			expect(
				nodeVerify(
					null,
					literal,
					nodePublic,
					Buffer.from(base64urlDecode(signature.valueBase64url)),
				),
			).toBe(true);
		}
	});

	it("verifies signatures produced independently by node:crypto", async () => {
		const nodePrivate = createPrivateKey({
			key: Buffer.from(FIXTURE_PKCS8),
			format: "der",
			type: "pkcs8",
		});
		const literal = Buffer.from(
			`AEGIS-RECEIPT-v1\n${decoder.decode(canonicalBytes(PAYLOAD))}`,
			"utf8",
		);
		const external: Signature = {
			algorithm: "Ed25519",
			keyId: FIXTURE_KEY_ID,
			valueBase64url: base64urlEncode(nodeSign(null, literal, nodePrivate)),
		};
		expect(
			await verifyDomainPayload(
				"AEGIS-RECEIPT-v1",
				PAYLOAD,
				external,
				FIXTURE_SPKI,
			),
		).toEqual({ ok: true });
	});

	it("is deterministic for a fixed key and message", async () => {
		const a = await signedBy("AEGIS-LOCK-v1");
		const b = await signedBy("AEGIS-LOCK-v1");
		expect(a).toEqual(b);
	});

	it("verifies under its own domain for all six domains", async () => {
		for (const domain of ALL_DOMAINS) {
			const signature = await signedBy(domain);
			expect(
				await verifyDomainPayload(domain, PAYLOAD, signature, FIXTURE_SPKI),
			).toEqual({ ok: true });
		}
	});

	it("rejects every cross-domain replay", async () => {
		for (const signedDomain of ALL_DOMAINS) {
			const signature = await signedBy(signedDomain);
			for (const verifyDomain of ALL_DOMAINS) {
				if (verifyDomain === signedDomain) {
					continue;
				}
				expect(
					await verifyDomainPayload(
						verifyDomain,
						PAYLOAD,
						signature,
						FIXTURE_SPKI,
					),
				).toEqual({ ok: false, reason: "BAD_SIGNATURE" });
			}
		}
	});

	it("rejects a bare (non-domain) signature over the JCS payload", async () => {
		const bare = base64urlEncode(
			await signEd25519(await fixtureSigner(), canonicalBytes(PAYLOAD)),
		);
		expect(
			await verifyDomainPayload(
				"AEGIS-RECEIPT-v1",
				PAYLOAD,
				{ algorithm: "Ed25519", keyId: FIXTURE_KEY_ID, valueBase64url: bare },
				FIXTURE_SPKI,
			),
		).toEqual({ ok: false, reason: "BAD_SIGNATURE" });
	});

	it("rejects tampered payloads, including keyId and scope bindings", async () => {
		const signature = await signedBy("AEGIS-APPROVAL-v1");
		const tampered: JsonValue[] = [
			{ ...(PAYLOAD as object), schemaVersion: 2 },
			{ ...(PAYLOAD as object), keyId: "0".repeat(64) },
			{ ...(PAYLOAD as object), scope: { serverId: "srv-é-😀", seq: 8 } },
			{ ...(PAYLOAD as object), extra: true },
			[PAYLOAD],
			null,
		];
		for (const payload of tampered) {
			expect(
				await verifyDomainPayload(
					"AEGIS-APPROVAL-v1",
					payload,
					signature,
					FIXTURE_SPKI,
				),
			).toEqual({ ok: false, reason: "BAD_SIGNATURE" });
		}
	});

	it("accepts the same payload with reordered keys (JCS)", async () => {
		const signature = await signDomainPayload(
			"AEGIS-LOCK-v1",
			{ a: 1, b: 2 },
			await fixtureSigner(),
			FIXTURE_KEY_ID,
		);
		expect(
			await verifyDomainPayload(
				"AEGIS-LOCK-v1",
				{ b: 2, a: 1 },
				signature,
				FIXTURE_SPKI,
			),
		).toEqual({ ok: true });
	});

	it("rejects a tampered signature.keyId", async () => {
		const signature = await signedBy("AEGIS-POLICY-v1");
		for (const keyId of [
			"0".repeat(64),
			FIXTURE_KEY_ID.toUpperCase(),
			`${FIXTURE_KEY_ID}0`,
			FIXTURE_KEY_ID.slice(1),
			"",
		]) {
			expect(
				await verifyDomainPayload(
					"AEGIS-POLICY-v1",
					PAYLOAD,
					{ ...signature, keyId },
					FIXTURE_SPKI,
				),
			).toEqual({ ok: false, reason: "KEY_ID_MISMATCH" });
		}
	});

	it("rejects a signature checked against a different pinned key", async () => {
		const signature = await signedBy("AEGIS-LAUNCH-v1");
		const other = await generateEd25519KeyPair();
		const otherSpki = await exportPublicKeySpki(other.publicKey);
		expect(
			await verifyDomainPayload(
				"AEGIS-LAUNCH-v1",
				PAYLOAD,
				signature,
				otherSpki,
			),
		).toEqual({ ok: false, reason: "KEY_ID_MISMATCH" });
		// Even if the attacker rewrites keyId to the pinned key's id.
		expect(
			await verifyDomainPayload(
				"AEGIS-LAUNCH-v1",
				PAYLOAD,
				{ ...signature, keyId: await computeKeyId(otherSpki) },
				otherSpki,
			),
		).toEqual({ ok: false, reason: "BAD_SIGNATURE" });
	});

	it("rejects non-Ed25519 algorithms", async () => {
		const signature = await signedBy("AEGIS-PUBLISHER-v1");
		for (const algorithm of [
			"RS256",
			"ES256",
			"HS256",
			"none",
			"ed25519",
			"",
		]) {
			expect(
				await verifyDomainPayload(
					"AEGIS-PUBLISHER-v1",
					PAYLOAD,
					{ ...signature, algorithm } as unknown as Signature,
					FIXTURE_SPKI,
				),
			).toEqual({ ok: false, reason: "ALGORITHM" });
		}
	});

	it("rejects corrupted, truncated, padded and malformed signature values", async () => {
		const signature = await signedBy("AEGIS-RECEIPT-v1");
		const raw = base64urlDecode(signature.valueBase64url);
		const flipped = raw.slice();
		flipped[10] = (flipped[10] ?? 0) ^ 0x01;
		const lastBitFlipped = raw.slice();
		lastBitFlipped[63] = (lastBitFlipped[63] ?? 0) ^ 0x80;

		const bad: [string, string][] = [
			[base64urlEncode(flipped), "BAD_SIGNATURE"],
			[base64urlEncode(lastBitFlipped), "BAD_SIGNATURE"],
			[base64urlEncode(new Uint8Array(64)), "BAD_SIGNATURE"],
			[base64urlEncode(raw.slice(0, 63)), "MALFORMED_SIGNATURE"],
			[base64urlEncode(concat(raw, Uint8Array.of(0))), "MALFORMED_SIGNATURE"],
			[`${signature.valueBase64url}==`, "MALFORMED_SIGNATURE"],
			[`${signature.valueBase64url}A`, "MALFORMED_SIGNATURE"],
			[
				signature.valueBase64url.replace(/[A-Za-z0-9]/, "+"),
				"MALFORMED_SIGNATURE",
			],
			["", "MALFORMED_SIGNATURE"],
		];
		for (const [valueBase64url, reason] of bad) {
			expect(
				await verifyDomainPayload(
					"AEGIS-RECEIPT-v1",
					PAYLOAD,
					{ ...signature, valueBase64url },
					FIXTURE_SPKI,
				),
			).toEqual({ ok: false, reason });
		}
	});

	it("rejects a non-canonical S component (signature malleability)", async () => {
		const signature = await signedBy("AEGIS-RECEIPT-v1");
		const raw = base64urlDecode(signature.valueBase64url);
		const group = 2n ** 252n + 27742317777372353535851937790883648493n;
		let s = 0n;
		for (let index = 63; index >= 32; index -= 1) {
			s = (s << 8n) | BigInt(raw[index] ?? 0);
		}
		const malleated = raw.slice();
		let sPlusL = s + group;
		for (let index = 32; index < 64; index += 1) {
			malleated[index] = Number(sPlusL & 0xffn);
			sPlusL >>= 8n;
		}
		expect(
			await verifyDomainPayload(
				"AEGIS-RECEIPT-v1",
				PAYLOAD,
				{ ...signature, valueBase64url: base64urlEncode(malleated) },
				FIXTURE_SPKI,
			),
		).toEqual({ ok: false, reason: "BAD_SIGNATURE" });
	});

	it("rejects structurally malformed signature objects", async () => {
		for (const candidate of [
			null,
			undefined,
			"sig",
			{ algorithm: "Ed25519" },
			{ algorithm: "Ed25519", keyId: 1, valueBase64url: "AA" },
		]) {
			const outcome = await verifyDomainPayload(
				"AEGIS-LOCK-v1",
				PAYLOAD,
				candidate as unknown as Signature,
				FIXTURE_SPKI,
			);
			expect(outcome.ok).toBe(false);
		}
	});

	it("throws INVALID_KEY for a malformed pinned SPKI and INVALID_DOMAIN for unknown domains", async () => {
		const signature = await signedBy("AEGIS-LOCK-v1");
		expect(
			await codeOf(() =>
				verifyDomainPayload(
					"AEGIS-LOCK-v1",
					PAYLOAD,
					signature,
					FIXTURE_SPKI.slice(0, 40),
				),
			),
		).toBe("INVALID_KEY");
		expect(
			await codeOf(() =>
				verifyDomainPayload(
					"AEGIS-OTHER-v1" as "AEGIS-LOCK-v1",
					PAYLOAD,
					signature,
					FIXTURE_SPKI,
				),
			),
		).toBe("INVALID_DOMAIN");
		expect(
			await codeOf(
				async () =>
					await signDomainPayload(
						"AEGIS-OTHER-v1" as "AEGIS-LOCK-v1",
						PAYLOAD,
						await fixtureSigner(),
						FIXTURE_KEY_ID,
					),
			),
		).toBe("INVALID_DOMAIN");
	});

	it("refuses to sign with a malformed keyId", async () => {
		for (const keyId of [
			"",
			"abc",
			FIXTURE_KEY_ID.toUpperCase(),
			"z".repeat(64),
		]) {
			expect(
				await codeOf(
					async () =>
						await signDomainPayload(
							"AEGIS-LOCK-v1",
							PAYLOAD,
							await fixtureSigner(),
							keyId,
						),
				),
			).toBe("INVALID_KEY_ID");
		}
	});

	it("round-trips with a freshly generated key pair", async () => {
		const pair = await generateEd25519KeyPair();
		const spki = await exportPublicKeySpki(pair.publicKey);
		const keyId = await computeKeyId(spki);
		const signature = await signDomainPayload(
			"AEGIS-APPROVAL-v1",
			PAYLOAD,
			pair.privateKey,
			keyId,
		);
		expect(
			await verifyDomainPayload("AEGIS-APPROVAL-v1", PAYLOAD, signature, spki),
		).toEqual({ ok: true });
	});

	it("keeps signing keys and HMAC keys in separate roles", async () => {
		// An Ed25519 seed used as an HMAC key yields a tag that never verifies
		// as a signature: the primitives do not merge key roles.
		const tag = await hmacSha256(
			fromHex(RFC8032_SECRET),
			domainMessage("AEGIS-RECEIPT-v1", PAYLOAD),
		);
		expect(tag.length).toBe(32);
		expect(
			await verifyDomainPayload(
				"AEGIS-RECEIPT-v1",
				PAYLOAD,
				{
					algorithm: "Ed25519",
					keyId: FIXTURE_KEY_ID,
					valueBase64url: base64urlEncode(tag),
				},
				FIXTURE_SPKI,
			),
		).toEqual({ ok: false, reason: "MALFORMED_SIGNATURE" });
	});
});

describe("03-02 constantTimeEqual", () => {
	it("compares bytes", () => {
		expect(
			constantTimeEqual(Uint8Array.of(1, 2, 3), Uint8Array.of(1, 2, 3)),
		).toBe(true);
		expect(constantTimeEqual(new Uint8Array(0), new Uint8Array(0))).toBe(true);
		expect(
			constantTimeEqual(Uint8Array.of(1, 2, 3), Uint8Array.of(1, 2, 4)),
		).toBe(false);
		expect(constantTimeEqual(Uint8Array.of(1, 2, 3), Uint8Array.of(1, 2))).toBe(
			false,
		);
		expect(constantTimeEqual(Uint8Array.of(1, 2), Uint8Array.of(1, 2, 3))).toBe(
			false,
		);
		expect(constantTimeEqual(new Uint8Array(0), Uint8Array.of(0))).toBe(false);
	});

	it("compares strings by UTF-16 code unit", () => {
		expect(constantTimeEqual("abc", "abc")).toBe(true);
		expect(constantTimeEqual("", "")).toBe(true);
		expect(constantTimeEqual("abc", "abd")).toBe(false);
		expect(constantTimeEqual("abc", "ab")).toBe(false);
		expect(constantTimeEqual("ab", "abc")).toBe(false);
		expect(constantTimeEqual("\ud800", "\ufffd")).toBe(false);
		expect(constantTimeEqual("\u00e9", "e\u0301")).toBe(false);
	});

	it("never equates a string with bytes", () => {
		expect(
			constantTimeEqual("a" as unknown as Uint8Array, Uint8Array.of(0x61)),
		).toBe(false);
	});

	it("agrees with === on random strings", () => {
		fc.assert(
			fc.property(fc.string(), fc.string(), (a, b) => {
				expect(constantTimeEqual(a, b)).toBe(a === b);
			}),
			{ numRuns: 200, seed: 3002 },
		);
	});
});

describe("03-02 UNSUPPORTED_CRYPTO (fail closed, no fallback)", () => {
	const missing = {} as unknown as SubtleCrypto;
	const payload = Uint8Array.of(1, 2, 3);

	it("reports a probe result for the real runtime and for degraded runtimes", async () => {
		expect(await isEd25519Supported()).toBe(true);
		expect(await isEd25519Supported(missing)).toBe(false);
		expect(await isEd25519Supported(subtleWithoutEd25519())).toBe(false);
	});

	it("throws UNSUPPORTED_CRYPTO when SubtleCrypto is absent", async () => {
		expect(await codeOf(() => sha256Bytes(payload, missing))).toBe(
			"UNSUPPORTED_CRYPTO",
		);
		expect(await codeOf(() => hmacSha256(payload, payload, missing))).toBe(
			"UNSUPPORTED_CRYPTO",
		);
		expect(await codeOf(() => generateEd25519KeyPair(missing))).toBe(
			"UNSUPPORTED_CRYPTO",
		);
		expect(await codeOf(() => importPublicKeySpki(FIXTURE_SPKI, missing))).toBe(
			"UNSUPPORTED_CRYPTO",
		);
		expect(
			await codeOf(() => importPrivateKeyPkcs8(FIXTURE_PKCS8, missing)),
		).toBe("UNSUPPORTED_CRYPTO");
		expect(
			await codeOf(() =>
				verifyDomainPayload(
					"AEGIS-LOCK-v1",
					PAYLOAD,
					{ algorithm: "Ed25519", keyId: FIXTURE_KEY_ID, valueBase64url: "AA" },
					FIXTURE_SPKI,
					missing,
				),
			),
		).toBe("UNSUPPORTED_CRYPTO");
	});

	it("throws UNSUPPORTED_CRYPTO, not a verdict, when Ed25519 is unavailable", async () => {
		const legacy = subtleWithoutEd25519();
		const signature = await signedBy("AEGIS-RECEIPT-v1");
		expect(await codeOf(() => generateEd25519KeyPair(legacy))).toBe(
			"UNSUPPORTED_CRYPTO",
		);
		expect(await codeOf(() => importPublicKeySpki(FIXTURE_SPKI, legacy))).toBe(
			"UNSUPPORTED_CRYPTO",
		);
		expect(
			await codeOf(() => importPrivateKeyPkcs8(FIXTURE_PKCS8, legacy)),
		).toBe("UNSUPPORTED_CRYPTO");
		expect(
			await codeOf(() =>
				verifyDomainPayload(
					"AEGIS-RECEIPT-v1",
					PAYLOAD,
					signature,
					FIXTURE_SPKI,
					legacy,
				),
			),
		).toBe("UNSUPPORTED_CRYPTO");
	});

	it("still serves SHA-256 on a runtime without Ed25519", async () => {
		const legacy = subtleWithoutEd25519();
		expect(hex(await sha256Bytes(encoder.encode("abc"), legacy))).toBe(
			"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
		);
	});

	it("exposes CryptoError with a stable code and a content-free message", () => {
		const error = new CryptoError("UNSUPPORTED_CRYPTO");
		expect(error).toBeInstanceOf(Error);
		expect(error.name).toBe("CryptoError");
		expect(error.code).toBe("UNSUPPORTED_CRYPTO");
		expect(error.message.startsWith("UNSUPPORTED_CRYPTO:")).toBe(true);
	});
});
