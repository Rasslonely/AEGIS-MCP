import {
	mkdirSync,
	mkdtempSync,
	readdirSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
	type LockEntry,
	type LockFile,
	type PublisherClaim,
	type Signature,
	validateLockEntry,
	validateLockFile,
} from "../../packages/core/src/artifacts.js";
import { canonicalBytes, sha256 } from "../../packages/core/src/canonical.js";
import type {
	Clock,
	JsonValue,
	Revision,
} from "../../packages/core/src/contracts.js";
import {
	base64urlDecode,
	base64urlEncode,
	computeKeyId,
	DOMAINS,
	domainMessage,
	exportPublicKeySpki,
	generateEd25519KeyPair,
	importPrivateKeyPkcs8,
	importPublicKeySpki,
	type SignatureDomain,
	signDomainPayload,
	verifyDomainPayload,
	verifyEd25519,
} from "../../packages/core/src/crypto.js";
import {
	createNodeFsProvider,
	type FsProvider,
	type KeyRole,
	KeysError,
	KeyTrustStore,
	type TrustedKey,
} from "../../packages/host/src/keys.js";
import {
	type KeyResolver,
	LOCK_MAX_BYTES,
	LockAttestor,
	type LockDraft,
	LockError,
	type LockPolicy,
	type LockVerdict,
	signPublisherClaim,
} from "../../packages/host/src/lockfile.js";

const encoder = new TextEncoder();
const realFs = createNodeFsProvider();

const NOW_UTC = "2026-07-28T00:00:00.000Z";
const APPROVED_UTC = "2026-07-27T23:00:00.000Z";
const SERVER = "srv-a";
const OTHER_SERVER = "srv-b";
const REVISION: Revision = "2026-07-28";
const ARTIFACT_VERSION = "1.4.2";

const STRICT: LockPolicy = { mode: "STRICT", tofuConsoleOptIn: false };
const REVIEW: LockPolicy = { mode: "REVIEW", tofuConsoleOptIn: false };
const TOFU_OFF: LockPolicy = { mode: "TOFU", tofuConsoleOptIn: false };
const TOFU_ON: LockPolicy = { mode: "TOFU", tofuConsoleOptIn: true };

/* ------------------------------------------------------------------ */
/* Helpers (real Ed25519 keys, real registry, real disk)               */
/* ------------------------------------------------------------------ */

const created: string[] = [];

afterEach(() => {
	for (const dir of created.splice(0)) {
		rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
	}
});

function tempDir(): string {
	const dir = mkdtempSync(join(tmpdir(), "aegis-06-03-"));
	created.push(dir);
	return dir;
}

class TestClock implements Clock {
	nowUtc(): string {
		return NOW_UTC;
	}

	monotonicMs(): number {
		return 1_000;
	}
}

interface KeyPair {
	privateKey: CryptoKey;
	spki: Uint8Array;
	spkiBase64url: string;
	keyId: string;
}

async function newKey(): Promise<KeyPair> {
	const pair = await generateEd25519KeyPair();
	const spki = await exportPublicKeySpki(pair.publicKey);
	return {
		privateKey: pair.privateKey,
		spki,
		spkiBase64url: base64urlEncode(spki),
		keyId: await computeKeyId(spki),
	};
}

/** Pinned-key registry with the same trust semantics as KeyTrustStore. */
class PinnedRegistry implements KeyResolver {
	readonly #records = new Map<
		string,
		{ role: KeyRole; status: "TRUSTED" | "REVOKED"; spki: Uint8Array }
	>();

	pin(key: KeyPair, role: KeyRole): void {
		this.#records.set(key.keyId, { role, status: "TRUSTED", spki: key.spki });
	}

	revoke(keyId: string): void {
		const record = this.#records.get(keyId);
		if (record === undefined) {
			throw new Error("cannot revoke an unpinned key");
		}
		record.status = "REVOKED";
	}

	async resolve(keyId: string, role: KeyRole): Promise<TrustedKey> {
		const record = this.#records.get(keyId);
		if (record === undefined) {
			throw new KeysError("UNKNOWN_KEY");
		}
		if (record.status !== "TRUSTED") {
			throw new KeysError("KEY_REVOKED");
		}
		if (record.role !== role) {
			throw new KeysError("ROLE_MISMATCH");
		}
		return {
			keyId,
			role,
			approvedAtUtc: APPROVED_UTC,
			spki: record.spki,
			publicKey: await importPublicKeySpki(record.spki),
		};
	}
}

async function digestOf(label: string): Promise<string> {
	return sha256(encoder.encode(label));
}

interface World {
	operator: KeyPair;
	publisher: KeyPair;
	registry: PinnedRegistry;
	attestor: LockAttestor;
	lockPath: string;
	workspace: string;
	digests: {
		manifest: string;
		schema: string;
		launch: string;
		auth: string;
	};
}

async function newWorld(fs: FsProvider = realFs): Promise<World> {
	const operator = await newKey();
	const publisher = await newKey();
	const registry = new PinnedRegistry();
	registry.pin(operator, "operator");
	registry.pin(publisher, "publisher");
	const workspace = tempDir();
	const lockPath = join(workspace, ".kiro", "settings", "mcp-lock.json");
	return {
		operator,
		publisher,
		registry,
		lockPath,
		workspace,
		attestor: new LockAttestor({
			keys: registry,
			clock: new TestClock(),
			lockPath,
			fs,
		}),
		digests: {
			manifest: await digestOf("manifest"),
			schema: await digestOf("effective-schema"),
			launch: await digestOf("launch-profile"),
			auth: await digestOf("auth-partition"),
		},
	};
}

function attestorFor(w: World, fs: FsProvider): LockAttestor {
	return new LockAttestor({
		keys: w.registry,
		clock: new TestClock(),
		lockPath: w.lockPath,
		fs,
	});
}

function claimFor(w: World, overrides: Partial<PublisherClaim> = {}) {
	const claim: PublisherClaim = {
		schemaVersion: 1,
		serverId: SERVER,
		protocolVersion: REVISION,
		manifestDigest: w.digests.manifest,
		launchProfileDigest: w.digests.launch,
		artifactVersion: ARTIFACT_VERSION,
		keyId: w.publisher.keyId,
		...overrides,
	};
	return claim;
}

/** Plain JSON copy so the test never shares the implementation's payload builder. */
function plain(value: unknown): JsonValue {
	return JSON.parse(JSON.stringify(value)) as JsonValue;
}

type Unsigned = Omit<LockEntry, "operatorSignature">;

async function signRaw(
	unsigned: Unsigned,
	key: KeyPair,
	domain: SignatureDomain = DOMAINS.LOCK,
) {
	return signDomainPayload(domain, plain(unsigned), key.privateKey, key.keyId);
}

interface EntryOptions {
	status?: "VERIFIED" | "UNVERIFIED";
	/** UNVERIFIED entries normally carry no claim. */
	withClaim?: boolean;
	claim?: Partial<PublisherClaim>;
	publisherKey?: KeyPair;
	publisherDomain?: SignatureDomain;
	operatorKey?: KeyPair;
	operatorDomain?: SignatureDomain;
	serverId?: string;
	approvedAtUtc?: string;
}

/** Hand-assembled, independently signed entry (bypasses LockAttestor.approve). */
async function buildEntry(w: World, o: EntryOptions = {}): Promise<LockEntry> {
	const status = o.status ?? "VERIFIED";
	const publisherKey = o.publisherKey ?? w.publisher;
	const operatorKey = o.operatorKey ?? w.operator;
	const serverId = o.serverId ?? SERVER;
	let claim: PublisherClaim | null = null;
	let signature: LockEntry["operatorSignature"] | null = null;
	if (status === "VERIFIED" || o.withClaim === true) {
		claim = claimFor(w, { keyId: publisherKey.keyId, ...o.claim });
		signature = await signDomainPayload(
			o.publisherDomain ?? DOMAINS.PUBLISHER,
			plain(claim),
			publisherKey.privateKey,
			publisherKey.keyId,
		);
	}
	const unsigned: Unsigned = {
		schemaVersion: 1,
		serverId,
		protocolVersion: REVISION,
		manifestDigest: w.digests.manifest,
		effectiveSchemaDigest: w.digests.schema,
		launchProfileDigest: w.digests.launch,
		catalogVersion: 3,
		ttlMs: 60_000,
		cacheScope: "private",
		authFingerprint: w.digests.auth,
		publisherIdentity: { status, claim, signature },
		operatorApproval: {
			approvalStatus: "APPROVED",
			approvedAtUtc: o.approvedAtUtc ?? APPROVED_UTC,
			keyId: operatorKey.keyId,
		},
	};
	return {
		...unsigned,
		operatorSignature: await signRaw(unsigned, operatorKey, o.operatorDomain),
	};
}

async function resign(
	w: World,
	entry: LockEntry,
	key: KeyPair = w.operator,
): Promise<LockEntry> {
	const { operatorSignature: _dropped, ...unsigned } = entry;
	return { ...unsigned, operatorSignature: await signRaw(unsigned, key) };
}

function rejection(verdict: LockVerdict) {
	if (verdict.ok) {
		throw new Error("expected the entry to be rejected");
	}
	return verdict;
}

function acceptance(verdict: LockVerdict) {
	if (!verdict.ok) {
		throw new Error(`expected acceptance: ${verdict.code} ${verdict.reason}`);
	}
	return verdict;
}

async function lockErrorOf(operation: () => Promise<unknown>) {
	try {
		await operation();
	} catch (error) {
		expect(error).toBeInstanceOf(LockError);
		return error as LockError;
	}
	throw new Error("expected the operation to reject");
}

function lockOf(...entries: LockEntry[]): LockFile {
	return { schemaVersion: 1, entries };
}

function draftOf(
	w: World,
	status: "VERIFIED" | "UNVERIFIED",
	claim: PublisherClaim | null = null,
	signature: LockEntry["operatorSignature"] | null = null,
): LockDraft {
	return {
		schemaVersion: 1,
		serverId: SERVER,
		protocolVersion: REVISION,
		manifestDigest: w.digests.manifest,
		effectiveSchemaDigest: w.digests.schema,
		launchProfileDigest: w.digests.launch,
		catalogVersion: 3,
		ttlMs: 60_000,
		cacheScope: "private",
		authFingerprint: w.digests.auth,
		publisherIdentity: { status, claim, signature },
	};
}

/* ------------------------------------------------------------------ */
/* Closed runtime schema                                               */
/* ------------------------------------------------------------------ */

describe("06-03 closed LockEntry / LockFile validation", () => {
	it("accepts a complete independently signed entry and returns the typed value", async () => {
		const w = await newWorld();
		const entry = await buildEntry(w);
		expect(validateLockEntry(entry).ok).toBe(true);
		const verdict = acceptance(await w.attestor.verifyEntry(entry, STRICT));
		expect(verdict.entry).toEqual(entry);
		expect(verdict.publisherVerified).toBe(true);
		expect(verdict.mode).toBe("STRICT");
		expect(verdict.warnings).toEqual([]);
	});

	it("rejects extra properties at every nesting level", async () => {
		const w = await newWorld();
		const entry = await buildEntry(w);
		const variants: unknown[] = [
			{ ...entry, capabilities: ["shell"] },
			{ ...entry, publisherIdentity: { ...entry.publisherIdentity, x: 1 } },
			{
				...entry,
				publisherIdentity: {
					...entry.publisherIdentity,
					claim: { ...entry.publisherIdentity.claim, extra: true },
				},
			},
			{ ...entry, operatorApproval: { ...entry.operatorApproval, note: "" } },
			{
				...entry,
				operatorSignature: { ...entry.operatorSignature, spkiBase64url: "AA" },
			},
		];
		for (const variant of variants) {
			const verdict = rejection(await w.attestor.verifyEntry(variant, REVIEW));
			expect(verdict.code).toBe("MALFORMED_ENTRY");
		}
	});

	it("rejects non-object, missing-field and wrong-version entries", async () => {
		const w = await newWorld();
		const entry = await buildEntry(w);
		const { serverId: _missing, ...withoutServer } = entry;
		for (const value of [
			null,
			"entry",
			[],
			42,
			withoutServer,
			{ ...entry, schemaVersion: 2 },
			{ ...entry, schemaVersion: 0 },
			{ ...entry, protocolVersion: "2024-11-05" },
			{ ...entry, catalogVersion: 0 },
			{ ...entry, ttlMs: -1 },
			{ ...entry, cacheScope: "shared" },
		]) {
			const verdict = rejection(await w.attestor.verifyEntry(value, REVIEW));
			expect(verdict.code).toBe("MALFORMED_ENTRY");
		}
	});

	it("rejects every digest field that is not 64 lower-case hex characters", async () => {
		const w = await newWorld();
		const entry = await buildEntry(w);
		const bad = [
			entry.manifestDigest.toUpperCase(),
			entry.manifestDigest.slice(0, 63),
			`${entry.manifestDigest}0`,
			`sha256:${entry.manifestDigest.slice(7)}`,
			`${entry.manifestDigest.slice(0, 63)}g`,
			"",
		];
		for (const field of [
			"manifestDigest",
			"effectiveSchemaDigest",
			"launchProfileDigest",
			"authFingerprint",
		] as const) {
			for (const value of bad) {
				const verdict = rejection(
					await w.attestor.verifyEntry({ ...entry, [field]: value }, REVIEW),
				);
				expect(verdict.code).toBe("MALFORMED_ENTRY");
			}
		}
		const claim = entry.publisherIdentity.claim as PublisherClaim;
		for (const field of ["manifestDigest", "launchProfileDigest"] as const) {
			const verdict = rejection(
				await w.attestor.verifyEntry(
					{
						...entry,
						publisherIdentity: {
							...entry.publisherIdentity,
							claim: { ...claim, [field]: claim[field].toUpperCase() },
						},
					},
					REVIEW,
				),
			);
			expect(verdict.code).toBe("MALFORMED_ENTRY");
		}
	});

	it("rejects malformed base64url signatures on both signature slots", async () => {
		const w = await newWorld();
		const entry = await buildEntry(w);
		const good = entry.operatorSignature.valueBase64url;
		const values = [
			`${good}==`,
			good.includes("-") ? good.replaceAll("-", "+") : `+${good.slice(1)}`,
			good.slice(0, 80),
			`${good}A`,
			"",
			"not base64url!",
			`${good.slice(0, 85)}B`,
		];
		for (const value of values) {
			const operatorBad = {
				...entry,
				operatorSignature: {
					...entry.operatorSignature,
					valueBase64url: value,
				},
			};
			expect(
				rejection(await w.attestor.verifyEntry(operatorBad, REVIEW)).ok,
			).toBe(false);
			const publisher = entry.publisherIdentity;
			const publisherBad = {
				...entry,
				publisherIdentity: {
					...publisher,
					signature: {
						...(publisher.signature as NonNullable<typeof publisher.signature>),
						valueBase64url: value,
					},
				},
			};
			expect(
				rejection(await w.attestor.verifyEntry(publisherBad, REVIEW)).ok,
			).toBe(false);
		}
		const wrongAlgorithm = {
			...entry,
			operatorSignature: { ...entry.operatorSignature, algorithm: "RS256" },
		};
		expect(
			rejection(await w.attestor.verifyEntry(wrongAlgorithm, REVIEW)).code,
		).toBe("MALFORMED_ENTRY");
	});

	it("rejects a lock file with unknown top-level fields or a downgraded schema on load", async () => {
		const w = await newWorld();
		const entry = await buildEntry(w, { status: "UNVERIFIED" });
		mkdirSync(dirname(w.lockPath), { recursive: true });
		const bodies: unknown[] = [
			{
				schemaVersion: 1,
				entries: [entry],
				trustedKeys: [w.operator.spkiBase64url],
			},
			{
				schemaVersion: 1,
				entries: [entry],
				operatorSpki: w.operator.spkiBase64url,
			},
			{ schemaVersion: 0, entries: [entry] },
			{ schemaVersion: 2, entries: [entry] },
			{ entries: [entry] },
			{ schemaVersion: 1 },
			{ schemaVersion: 1, entries: "none" },
			[entry],
		];
		for (const body of bodies) {
			writeFileSync(w.lockPath, JSON.stringify(body));
			const error = await lockErrorOf(() => w.attestor.load(REVIEW));
			expect(error.code).toBe("LOCK_INVALID");
		}
		expect(validateLockFile(bodies[0]).ok).toBe(false);
	});
});

/* ------------------------------------------------------------------ */
/* Key trust, keyId binding, revocation                                */
/* ------------------------------------------------------------------ */

describe("06-03 independent key trust", () => {
	it("rejects an operator keyId that was never pinned (keyId spoof)", async () => {
		const w = await newWorld();
		const attacker = await newKey();
		const entry = await buildEntry(w, { operatorKey: attacker });
		const verdict = rejection(await w.attestor.verifyEntry(entry, REVIEW));
		expect(verdict.code).toBe("UNPINNED_KEY");
		expect(verdict.reason).toContain("operator");
	});

	it("rejects an attacker signature that claims a pinned operator keyId", async () => {
		const w = await newWorld();
		const attacker = await newKey();
		const spoofed: KeyPair = { ...attacker, keyId: w.operator.keyId };
		const entry = await buildEntry(w, { operatorKey: spoofed });
		const verdict = rejection(await w.attestor.verifyEntry(entry, REVIEW));
		expect(verdict.code).toBe("BAD_OPERATOR_SIGNATURE");
	});

	it("rejects a signature whose keyId is not sha256 of the pinned SPKI", async () => {
		const w = await newWorld();
		const entry = await buildEntry(w, { status: "UNVERIFIED" });
		const other = await newKey();
		const wrongAnswers: KeyResolver = {
			resolve: async (_keyId, role) => ({
				keyId: other.keyId,
				role,
				approvedAtUtc: APPROVED_UTC,
				spki: other.spki,
				publicKey: await importPublicKeySpki(other.spki),
			}),
		};
		const attestor = new LockAttestor({
			keys: wrongAnswers,
			clock: new TestClock(),
			lockPath: w.lockPath,
			fs: realFs,
		});
		const verdict = rejection(await attestor.verifyEntry(entry, REVIEW));
		expect(verdict.code).toBe("KEY_ID_MISMATCH");
	});

	it("rejects an operatorApproval keyId that differs from the signature keyId", async () => {
		const w = await newWorld();
		const entry = await buildEntry(w);
		const second = await newKey();
		w.registry.pin(second, "operator");
		const forged = await resign(w, {
			...entry,
			operatorApproval: { ...entry.operatorApproval, keyId: second.keyId },
		});
		expect(rejection(await w.attestor.verifyEntry(forged, REVIEW)).code).toBe(
			"MALFORMED_ENTRY",
		);
	});

	it("rejects revoked operator and publisher keys", async () => {
		const w = await newWorld();
		const entry = await buildEntry(w);
		w.registry.revoke(w.publisher.keyId);
		const revokedPublisher = rejection(
			await w.attestor.verifyEntry(entry, STRICT),
		);
		expect(revokedPublisher.code).toBe("REVOKED_KEY");
		expect(revokedPublisher.reason).toContain("publisher");
		w.registry.revoke(w.operator.keyId);
		const revokedOperator = rejection(
			await w.attestor.verifyEntry(entry, STRICT),
		);
		expect(revokedOperator.code).toBe("REVOKED_KEY");
		expect(revokedOperator.reason).toContain("operator");
	});

	it("rejects a VERIFIED publisher whose key is not independently pinned", async () => {
		const w = await newWorld();
		const unpinned = await newKey();
		const entry = await buildEntry(w, { publisherKey: unpinned });
		for (const policy of [STRICT, REVIEW]) {
			const verdict = rejection(await w.attestor.verifyEntry(entry, policy));
			expect(verdict.code).toBe("UNPINNED_KEY");
			expect(verdict.reason).toContain("publisher");
		}
	});

	it("rejects keys pinned for a different role", async () => {
		const w = await newWorld();
		const asPublisher = await buildEntry(w, { publisherKey: w.operator });
		const wrongPublisher = rejection(
			await w.attestor.verifyEntry(asPublisher, STRICT),
		);
		expect(wrongPublisher.code).toBe("WRONG_ROLE_KEY");
		const asOperator = await buildEntry(w, { operatorKey: w.publisher });
		const wrongOperator = rejection(
			await w.attestor.verifyEntry(asOperator, STRICT),
		);
		expect(wrongOperator.code).toBe("WRONG_ROLE_KEY");
	});

	it("never trusts a key embedded next to or inside the lock file", async () => {
		const w = await newWorld();
		const attacker = await newKey();
		const entry = await buildEntry(w, { operatorKey: attacker });
		const withEmbeddedKey = {
			...entry,
			operatorSignature: {
				...entry.operatorSignature,
				spkiBase64url: attacker.spkiBase64url,
			},
		};
		expect(
			rejection(await w.attestor.verifyEntry(withEmbeddedKey, REVIEW)).code,
		).toBe("MALFORMED_ENTRY");
		mkdirSync(dirname(w.lockPath), { recursive: true });
		writeFileSync(
			w.lockPath,
			JSON.stringify({
				schemaVersion: 1,
				entries: [entry],
				keys: [
					{ keyId: attacker.keyId, spkiBase64url: attacker.spkiBase64url },
				],
			}),
		);
		expect((await lockErrorOf(() => w.attestor.load(REVIEW))).code).toBe(
			"LOCK_INVALID",
		);
		writeFileSync(w.lockPath, JSON.stringify(lockOf(entry)));
		const error = await lockErrorOf(() => w.attestor.load(REVIEW));
		expect(error.code).toBe("LOCK_REJECTED");
		expect(error.rejection).toBe("UNPINNED_KEY");
	});

	it("resolves keys through the real KeyTrustStore and refuses a revoked operator after save", async () => {
		const home = join(tempDir(), "aegis-home");
		const store = KeyTrustStore.open({ aegisHome: home });
		await store.init();
		const operator = await importPrivateKeyPkcs8(
			new Uint8Array(readFileSync(join(home, "trust", "operator.pkcs8"))),
		);
		const records = await store.load();
		const operatorRecord = records.find((r) => r.role === "operator");
		if (operatorRecord === undefined) {
			throw new Error("init did not pin an operator key");
		}
		const publisher = await newKey();
		await store.pinKey({
			role: "publisher",
			spkiBase64url: publisher.spkiBase64url,
		});
		const workspace = tempDir();
		const lockPath = join(workspace, ".kiro", "settings", "mcp-lock.json");
		const attestor = new LockAttestor({
			keys: store,
			clock: new TestClock(),
			lockPath,
			fs: realFs,
		});
		const claim: PublisherClaim = {
			schemaVersion: 1,
			serverId: SERVER,
			protocolVersion: REVISION,
			manifestDigest: await digestOf("manifest"),
			launchProfileDigest: await digestOf("launch-profile"),
			artifactVersion: ARTIFACT_VERSION,
			keyId: publisher.keyId,
		};
		const draft: LockDraft = {
			schemaVersion: 1,
			serverId: SERVER,
			protocolVersion: REVISION,
			manifestDigest: claim.manifestDigest,
			effectiveSchemaDigest: await digestOf("effective-schema"),
			launchProfileDigest: claim.launchProfileDigest,
			catalogVersion: 1,
			ttlMs: 30_000,
			cacheScope: "public",
			authFingerprint: await digestOf("auth"),
			publisherIdentity: {
				status: "VERIFIED",
				claim,
				signature: await signPublisherClaim(
					claim,
					publisher.privateKey,
					publisher.keyId,
				),
			},
		};
		const entry = await attestor.approve(
			draft,
			{ keyId: operatorRecord.keyId, privateKey: operator },
			STRICT,
		);
		await attestor.save(lockOf(entry), STRICT);
		const loaded = await attestor.load(STRICT);
		expect(loaded.lock).toEqual(lockOf(entry));
		await store.revokeKey(operatorRecord.keyId);
		const error = await lockErrorOf(() => attestor.load(STRICT));
		expect(error.code).toBe("LOCK_REJECTED");
		expect(error.rejection).toBe("REVOKED_KEY");
	}, 120_000);
});

/* ------------------------------------------------------------------ */
/* Publisher claim binding                                             */
/* ------------------------------------------------------------------ */

describe("06-03 publisher claim binding", () => {
	it("rejects a VERIFIED claim that disagrees with the entry on any bound field", async () => {
		const w = await newWorld();
		const foreign = await digestOf("another-manifest");
		const cases: Partial<PublisherClaim>[] = [
			{ serverId: OTHER_SERVER },
			{ protocolVersion: "2025-11-25" },
			{ manifestDigest: foreign },
			{ launchProfileDigest: foreign },
		];
		for (const claim of cases) {
			const entry = await buildEntry(w, { claim });
			const verdict = rejection(await w.attestor.verifyEntry(entry, STRICT));
			expect(verdict.code).toBe("MALFORMED_ENTRY");
			expect(verdict.reason).toContain("not bound");
		}
	});

	it("rejects a claim keyId that differs from the signing keyId", async () => {
		const w = await newWorld();
		const other = await newKey();
		w.registry.pin(other, "publisher");
		const entry = await buildEntry(w, { claim: { keyId: other.keyId } });
		const verdict = rejection(await w.attestor.verifyEntry(entry, STRICT));
		expect(verdict.code).toBe("MALFORMED_ENTRY");
	});

	it("rejects replay of a publisher claim issued for another server", async () => {
		const w = await newWorld();
		const forServerB = await buildEntry(w, {
			serverId: OTHER_SERVER,
			claim: { serverId: OTHER_SERVER },
		});
		acceptance(await w.attestor.verifyEntry(forServerB, STRICT));
		const entry = await resign(w, { ...forServerB, serverId: SERVER });
		expect(rejection(await w.attestor.verifyEntry(entry, STRICT)).code).toBe(
			"MALFORMED_ENTRY",
		);
		const claimForB = claimFor(w, { serverId: OTHER_SERVER });
		const unverified = await buildEntry(w, {
			status: "UNVERIFIED",
			withClaim: true,
			claim: claimForB,
		});
		const verdict = rejection(await w.attestor.verifyEntry(unverified, REVIEW));
		expect(verdict.code).toBe("CLAIM_MISMATCH");
	});

	it("rejects a claim signature that does not verify under the pinned publisher key", async () => {
		const w = await newWorld();
		const entry = await buildEntry(w);
		const tamperedClaim = {
			...(entry.publisherIdentity.claim as PublisherClaim),
			artifactVersion: "9.9.9",
		};
		const forged = await resign(w, {
			...entry,
			publisherIdentity: { ...entry.publisherIdentity, claim: tamperedClaim },
		});
		const verdict = rejection(await w.attestor.verifyEntry(forged, STRICT));
		expect(verdict.code).toBe("BAD_PUBLISHER_SIGNATURE");
	});

	it("checks artifactVersion and live bindings against caller expectations", async () => {
		const w = await newWorld();
		const entry = await buildEntry(w);
		acceptance(
			await w.attestor.verifyEntry(entry, STRICT, {
				serverId: SERVER,
				protocolVersion: REVISION,
				manifestDigest: w.digests.manifest,
				launchProfileDigest: w.digests.launch,
				artifactVersion: ARTIFACT_VERSION,
			}),
		);
		const foreign = await digestOf("rug-pull");
		const mismatches = [
			{ serverId: OTHER_SERVER },
			{ protocolVersion: "2025-11-25" as const },
			{ manifestDigest: foreign },
			{ launchProfileDigest: foreign },
			{ artifactVersion: "1.4.3" },
		];
		for (const expectation of mismatches) {
			const verdict = rejection(
				await w.attestor.verifyEntry(entry, STRICT, expectation),
			);
			expect(verdict.code).toBe("EXPECTATION_MISMATCH");
		}
	});
});

/* ------------------------------------------------------------------ */
/* Domain-separated signatures                                         */
/* ------------------------------------------------------------------ */

describe("06-03 domain separation", () => {
	it("signs AEGIS-LOCK-v1 over the JCS entry without operatorSignature", async () => {
		const w = await newWorld();
		const draft = draftOf(w, "UNVERIFIED");
		const entry = await w.attestor.approve(
			draft,
			{ keyId: w.operator.keyId, privateKey: w.operator.privateKey },
			REVIEW,
		);
		const { operatorSignature, ...signedBody } = entry;
		const payload = plain(signedBody);
		expect(entry.operatorApproval).toEqual({
			approvalStatus: "APPROVED",
			approvedAtUtc: NOW_UTC,
			keyId: w.operator.keyId,
		});
		const ok = await verifyDomainPayload(
			DOMAINS.LOCK,
			payload,
			operatorSignature,
			w.operator.spki,
		);
		expect(ok).toEqual({ ok: true });
		const message = domainMessage(DOMAINS.LOCK, payload);
		expect(new TextDecoder().decode(message.slice(0, 14))).toBe(
			"AEGIS-LOCK-v1\n",
		);
		expect(new TextDecoder().decode(message.slice(14))).toBe(
			new TextDecoder().decode(canonicalBytes(payload)),
		);
		const publicKey = await importPublicKeySpki(w.operator.spki);
		const raw = base64urlDecode(operatorSignature.valueBase64url);
		expect(await verifyEd25519(publicKey, message, raw)).toBe(true);
		for (const domain of Object.values(DOMAINS)) {
			if (domain === DOMAINS.LOCK) {
				continue;
			}
			const result = await verifyDomainPayload(
				domain,
				payload,
				operatorSignature,
				w.operator.spki,
			);
			expect(result.ok).toBe(false);
		}
		const withSignature = await verifyDomainPayload(
			DOMAINS.LOCK,
			plain(entry),
			operatorSignature,
			w.operator.spki,
		);
		expect(withSignature.ok).toBe(false);
	});

	it("signs AEGIS-PUBLISHER-v1 over the claim alone, separately from the lock", async () => {
		const w = await newWorld();
		const claim = claimFor(w);
		const signature = await signPublisherClaim(
			claim,
			w.publisher.privateKey,
			w.publisher.keyId,
		);
		expect(
			await verifyDomainPayload(
				DOMAINS.PUBLISHER,
				plain(claim),
				signature,
				w.publisher.spki,
			),
		).toEqual({ ok: true });
		const underLock = await verifyDomainPayload(
			DOMAINS.LOCK,
			plain(claim),
			signature,
			w.publisher.spki,
		);
		expect(underLock.ok).toBe(false);
		const entry = await buildEntry(w);
		expect(entry.publisherIdentity.signature).toEqual(signature);
		expect(entry.operatorSignature.valueBase64url).not.toBe(
			signature.valueBase64url,
		);
	});

	it("rejects signatures produced under the wrong domain", async () => {
		const w = await newWorld();
		const operatorWrongDomain = await buildEntry(w, {
			operatorDomain: DOMAINS.PUBLISHER,
		});
		expect(
			rejection(await w.attestor.verifyEntry(operatorWrongDomain, STRICT)).code,
		).toBe("BAD_OPERATOR_SIGNATURE");
		for (const domain of [DOMAINS.POLICY, DOMAINS.LAUNCH, DOMAINS.APPROVAL]) {
			const entry = await buildEntry(w, { operatorDomain: domain });
			expect(rejection(await w.attestor.verifyEntry(entry, REVIEW)).code).toBe(
				"BAD_OPERATOR_SIGNATURE",
			);
		}
		const publisherWrongDomain = await buildEntry(w, {
			publisherDomain: DOMAINS.LOCK,
		});
		expect(
			rejection(await w.attestor.verifyEntry(publisherWrongDomain, STRICT))
				.code,
		).toBe("BAD_PUBLISHER_SIGNATURE");
	});

	it("rejects a publisher signature moved into the operator slot and vice versa", async () => {
		const w = await newWorld();
		const entry = await buildEntry(w);
		const publisherSignature = entry.publisherIdentity.signature;
		if (publisherSignature === null) {
			throw new Error("fixture lacks a publisher signature");
		}
		const intoOperatorSlot = {
			...entry,
			operatorSignature: publisherSignature,
		};
		expect(
			rejection(await w.attestor.verifyEntry(intoOperatorSlot, STRICT)).code,
		).toBe("MALFORMED_ENTRY");
		const operatorAsPublisher = {
			...entry,
			publisherIdentity: {
				...entry.publisherIdentity,
				signature: entry.operatorSignature,
			},
		};
		expect(
			rejection(await w.attestor.verifyEntry(operatorAsPublisher, STRICT)).ok,
		).toBe(false);
	});

	it("binds the operator signature to every field including publisher status and claim", async () => {
		const w = await newWorld();
		const entry = await buildEntry(w);
		const other = await digestOf("other");
		const claim = entry.publisherIdentity.claim as PublisherClaim;
		const signature = entry.publisherIdentity.signature as Signature;
		const flipped = `${signature.valueBase64url.slice(0, 85)}${
			signature.valueBase64url.endsWith("A") ? "g" : "A"
		}`;
		const mutations: Array<[string, LockEntry]> = [
			["effectiveSchemaDigest", { ...entry, effectiveSchemaDigest: other }],
			["authFingerprint", { ...entry, authFingerprint: other }],
			["catalogVersion", { ...entry, catalogVersion: 4 }],
			["ttlMs", { ...entry, ttlMs: 61_000 }],
			["cacheScope", { ...entry, cacheScope: "public" }],
			[
				"approvedAtUtc",
				{
					...entry,
					operatorApproval: {
						...entry.operatorApproval,
						approvedAtUtc: "2026-07-27T22:00:00.000Z",
					},
				},
			],
			[
				"artifactVersion",
				{
					...entry,
					publisherIdentity: {
						...entry.publisherIdentity,
						claim: { ...claim, artifactVersion: "1.4.3" },
					},
				},
			],
			[
				"publisherSignature",
				{
					...entry,
					publisherIdentity: {
						...entry.publisherIdentity,
						signature: { ...signature, valueBase64url: flipped },
					},
				},
			],
		];
		for (const [name, mutated] of mutations) {
			const verdict = rejection(await w.attestor.verifyEntry(mutated, REVIEW));
			expect(verdict.ok, name).toBe(false);
			if (name !== "publisherSignature") {
				expect(verdict.code, name).toBe("BAD_OPERATOR_SIGNATURE");
			}
		}
		for (const field of [
			"serverId",
			"manifestDigest",
			"launchProfileDigest",
		] as const) {
			const copy = structuredClone(entry);
			copy[field] = field === "serverId" ? OTHER_SERVER : other;
			expect(rejection(await w.attestor.verifyEntry(copy, REVIEW)).ok).toBe(
				false,
			);
		}
	});

	it("rejects an approval timestamp later than the injected clock", async () => {
		const w = await newWorld();
		const entry = await buildEntry(w, {
			approvedAtUtc: "2026-07-28T00:00:00.001Z",
		});
		expect(rejection(await w.attestor.verifyEntry(entry, REVIEW)).code).toBe(
			"APPROVAL_IN_FUTURE",
		);
		const atNow = await buildEntry(w, { approvedAtUtc: NOW_UTC });
		acceptance(await w.attestor.verifyEntry(atNow, REVIEW));
	});
});

/* ------------------------------------------------------------------ */
/* STRICT / REVIEW / TOFU                                              */
/* ------------------------------------------------------------------ */

describe("06-03 trust mode decisions", () => {
	it("REVIEW accepts an UNVERIFIED publisher only with a valid operator signature", async () => {
		const w = await newWorld();
		const entry = await buildEntry(w, { status: "UNVERIFIED" });
		const verdict = acceptance(await w.attestor.verifyEntry(entry, REVIEW));
		expect(verdict.publisherVerified).toBe(false);
		expect(verdict.warnings).toEqual([]);
		expect(verdict.restrictions).toEqual({
			forbidPrivateData: false,
			forbidShell: false,
			forbidNetwork: false,
		});
		const attacker = await newKey();
		const unsigned = await buildEntry(w, {
			status: "UNVERIFIED",
			operatorKey: attacker,
		});
		expect(rejection(await w.attestor.verifyEntry(unsigned, REVIEW)).code).toBe(
			"UNPINNED_KEY",
		);
		const tampered = { ...entry, catalogVersion: 9 };
		expect(rejection(await w.attestor.verifyEntry(tampered, REVIEW)).code).toBe(
			"BAD_OPERATOR_SIGNATURE",
		);
	});

	it("REVIEW accepts an imported publisher claim whose key is not pinned, but never marks it verified", async () => {
		const w = await newWorld();
		const unpinned = await newKey();
		const entry = await buildEntry(w, {
			status: "UNVERIFIED",
			withClaim: true,
			publisherKey: unpinned,
		});
		const verdict = acceptance(await w.attestor.verifyEntry(entry, REVIEW));
		expect(verdict.publisherVerified).toBe(false);
		expect(rejection(await w.attestor.verifyEntry(entry, STRICT)).code).toBe(
			"STRICT_REQUIRES_VERIFIED_PUBLISHER",
		);
	});

	it("STRICT never accepts an UNVERIFIED publisher, even with a valid operator signature", async () => {
		const w = await newWorld();
		const entry = await buildEntry(w, { status: "UNVERIFIED" });
		const verdict = rejection(await w.attestor.verifyEntry(entry, STRICT));
		expect(verdict.code).toBe("STRICT_REQUIRES_VERIFIED_PUBLISHER");
		const optedIn: LockPolicy = { mode: "STRICT", tofuConsoleOptIn: true };
		expect(rejection(await w.attestor.verifyEntry(entry, optedIn)).code).toBe(
			"STRICT_REQUIRES_VERIFIED_PUBLISHER",
		);
	});

	it("STRICT requires both a pinned publisher key and a valid operator signature", async () => {
		const w = await newWorld();
		const good = await buildEntry(w);
		const verdict = acceptance(await w.attestor.verifyEntry(good, STRICT));
		expect(verdict.publisherVerified).toBe(true);
		const attacker = await newKey();
		const noOperator = await buildEntry(w, { operatorKey: attacker });
		expect(
			rejection(await w.attestor.verifyEntry(noOperator, STRICT)).code,
		).toBe("UNPINNED_KEY");
		const noPublisher = await buildEntry(w, { publisherKey: attacker });
		expect(
			rejection(await w.attestor.verifyEntry(noPublisher, STRICT)).code,
		).toBe("UNPINNED_KEY");
	});

	it("rejects a REVIEW entry flipped to VERIFIED without a fresh operator signature", async () => {
		const w = await newWorld();
		const reviewed = await buildEntry(w, { status: "UNVERIFIED" });
		const claim = claimFor(w);
		const signature = await signPublisherClaim(
			claim,
			w.publisher.privateKey,
			w.publisher.keyId,
		);
		const upgraded: LockEntry = {
			...reviewed,
			publisherIdentity: { status: "VERIFIED", claim, signature },
		};
		const verdict = rejection(await w.attestor.verifyEntry(upgraded, STRICT));
		expect(verdict.code).toBe("BAD_OPERATOR_SIGNATURE");
		const reissued = await resign(w, upgraded);
		acceptance(await w.attestor.verifyEntry(reissued, STRICT));
	});

	it("keeps TOFU inactive without an explicit console opt-in", async () => {
		const w = await newWorld();
		const unverified = await buildEntry(w, { status: "UNVERIFIED" });
		const verified = await buildEntry(w);
		for (const entry of [unverified, verified]) {
			const verdict = rejection(await w.attestor.verifyEntry(entry, TOFU_OFF));
			expect(verdict.code).toBe("TOFU_NOT_OPTED_IN");
		}
		for (const optIn of [undefined, "true", 1, null]) {
			const error = await lockErrorOf(() =>
				w.attestor.verifyEntry(unverified, {
					mode: "TOFU",
					tofuConsoleOptIn: optIn,
				} as unknown as LockPolicy),
			);
			expect(error.code).toBe("INVALID_POLICY");
		}
	});

	it("TOFU with opt-in warns and forbids private-data, shell and network capabilities", async () => {
		const w = await newWorld();
		const entry = await buildEntry(w, { status: "UNVERIFIED" });
		const verdict = acceptance(await w.attestor.verifyEntry(entry, TOFU_ON));
		expect(verdict.mode).toBe("TOFU");
		expect(verdict.publisherVerified).toBe(false);
		expect(verdict.warnings).toEqual(["UNVERIFIED_PUBLISHER_TOFU"]);
		expect(verdict.restrictions).toEqual({
			forbidPrivateData: true,
			forbidShell: true,
			forbidNetwork: true,
		});
		const attacker = await newKey();
		const forged = await buildEntry(w, {
			status: "UNVERIFIED",
			operatorKey: attacker,
		});
		expect(rejection(await w.attestor.verifyEntry(forged, TOFU_ON)).code).toBe(
			"UNPINNED_KEY",
		);
		const verified = acceptance(
			await w.attestor.verifyEntry(await buildEntry(w), TOFU_ON),
		);
		expect(verified.publisherVerified).toBe(true);
		expect(verified.warnings).toEqual([]);
	});

	it("rejects unknown trust modes and malformed policies", async () => {
		const w = await newWorld();
		const entry = await buildEntry(w);
		for (const policy of [
			{ mode: "PERMISSIVE", tofuConsoleOptIn: false },
			{ mode: "strict", tofuConsoleOptIn: false },
			{ tofuConsoleOptIn: false },
			{ mode: "STRICT" },
			null,
			"STRICT",
		]) {
			const error = await lockErrorOf(() =>
				w.attestor.verifyEntry(entry, policy as unknown as LockPolicy),
			);
			expect(error.code).toBe("INVALID_POLICY");
		}
	});

	it("approve() issues entries per mode and refuses what the mode would reject", async () => {
		const w = await newWorld();
		const signer = {
			keyId: w.operator.keyId,
			privateKey: w.operator.privateKey,
		};
		const reviewed = await w.attestor.approve(
			draftOf(w, "UNVERIFIED"),
			signer,
			REVIEW,
		);
		expect(reviewed.publisherIdentity.status).toBe("UNVERIFIED");
		const strict = await lockErrorOf(() =>
			w.attestor.approve(draftOf(w, "UNVERIFIED"), signer, STRICT),
		);
		expect(strict.code).toBe("LOCK_REJECTED");
		expect(strict.rejection).toBe("STRICT_REQUIRES_VERIFIED_PUBLISHER");
		const tofu = await lockErrorOf(() =>
			w.attestor.approve(draftOf(w, "UNVERIFIED"), signer, TOFU_OFF),
		);
		expect(tofu.rejection).toBe("TOFU_NOT_OPTED_IN");
		const attacker = await newKey();
		const untrusted = await lockErrorOf(() =>
			w.attestor.approve(
				draftOf(w, "UNVERIFIED"),
				{ keyId: attacker.keyId, privateKey: attacker.privateKey },
				REVIEW,
			),
		);
		expect(untrusted.rejection).toBe("UNPINNED_KEY");
		const claim = claimFor(w);
		const forgedClaimSignature = await signPublisherClaim(
			claim,
			attacker.privateKey,
			w.publisher.keyId,
		);
		const badPublisher = await lockErrorOf(() =>
			w.attestor.approve(
				draftOf(w, "VERIFIED", claim, forgedClaimSignature),
				signer,
				REVIEW,
			),
		);
		expect(badPublisher.rejection).toBe("BAD_PUBLISHER_SIGNATURE");
		const extra = await lockErrorOf(() =>
			w.attestor.approve(
				{ ...draftOf(w, "UNVERIFIED"), capabilities: ["shell"] } as LockDraft,
				signer,
				REVIEW,
			),
		);
		expect(extra.rejection).toBe("MALFORMED_ENTRY");
	});

	it("never carries server-supplied capabilities through a verdict", async () => {
		const w = await newWorld();
		const entry = await buildEntry(w, { status: "UNVERIFIED" });
		const verdict = acceptance(await w.attestor.verifyEntry(entry, TOFU_ON));
		expect(Object.keys(verdict).sort()).toEqual([
			"entry",
			"mode",
			"ok",
			"publisherVerified",
			"restrictions",
			"warnings",
		]);
		const injected = { ...entry, capabilities: ["network"] };
		expect(
			rejection(await w.attestor.verifyEntry(injected, TOFU_ON)).code,
		).toBe("MALFORMED_ENTRY");
	});
});

/* ------------------------------------------------------------------ */
/* Atomic persistence                                                  */
/* ------------------------------------------------------------------ */

function recordingFs(log: string[]): FsProvider {
	return {
		...realFs,
		writeNew(path, bytes, mode) {
			log.push(`writeNew:${basename(path)}`);
			realFs.writeNew(path, bytes, mode);
		},
		rename(from, to) {
			log.push(`rename:${basename(from)}->${basename(to)}`);
			realFs.rename(from, to);
		},
		syncDir(path) {
			log.push(`syncDir:${basename(path)}`);
			realFs.syncDir(path);
		},
	};
}

describe("06-03 atomic lock file persistence", () => {
	it("writes temp, fsyncs, renames over the target and syncs the parent directory", async () => {
		const log: string[] = [];
		const w = await newWorld();
		const attestor = attestorFor(w, recordingFs(log));
		const entry = await buildEntry(w);
		await attestor.save(lockOf(entry), STRICT);
		expect(log).toHaveLength(3);
		const [write, rename, sync] = log;
		expect(write).toMatch(/^writeNew:mcp-lock\.json\.tmp\./);
		const tempName = (write as string).slice("writeNew:".length);
		expect(rename).toBe(`rename:${tempName}->mcp-lock.json`);
		expect(sync).toBe("syncDir:settings");
		expect(readdirSync(dirname(w.lockPath))).toEqual(["mcp-lock.json"]);
		const text = readFileSync(w.lockPath, "utf8");
		expect(text.endsWith("\n")).toBe(true);
		expect(JSON.parse(text)).toEqual(lockOf(entry));
		const loaded = await w.attestor.load(STRICT);
		expect(loaded.lock).toEqual(lockOf(entry));
		expect(loaded.verdicts).toHaveLength(1);
		expect(loaded.verdicts[0]?.publisherVerified).toBe(true);
	});

	it("produces byte-identical output for identical content", async () => {
		const w = await newWorld();
		const entry = await buildEntry(w);
		await w.attestor.save(lockOf(entry), STRICT);
		const first = readFileSync(w.lockPath);
		await w.attestor.save(lockOf(entry), STRICT);
		expect(readFileSync(w.lockPath).equals(first)).toBe(true);
	});

	it("keeps the previous lock byte-identical when the write is cut off mid-file", async () => {
		const w = await newWorld();
		const first = await buildEntry(w);
		await w.attestor.save(lockOf(first), STRICT);
		const before = readFileSync(w.lockPath);
		const crashing: FsProvider = {
			...realFs,
			writeNew(path, bytes, mode) {
				realFs.writeNew(
					path,
					bytes.slice(0, Math.floor(bytes.length / 2)),
					mode,
				);
				throw new Error("power loss during write");
			},
		};
		const second = await resign(w, { ...first, catalogVersion: 4 });
		const error = await lockErrorOf(() =>
			attestorFor(w, crashing).save(lockOf(second), STRICT),
		);
		expect(error.code).toBe("WRITE_FAILED");
		expect(readFileSync(w.lockPath).equals(before)).toBe(true);
		expect(readdirSync(dirname(w.lockPath))).toEqual(["mcp-lock.json"]);
		const loaded = await w.attestor.load(STRICT);
		expect(loaded.lock.entries[0]?.catalogVersion).toBe(3);
	});

	it("keeps the previous lock and removes the temp file when rename fails", async () => {
		const w = await newWorld();
		const first = await buildEntry(w);
		await w.attestor.save(lockOf(first), STRICT);
		const before = readFileSync(w.lockPath);
		const failingRename: FsProvider = {
			...realFs,
			rename() {
				throw Object.assign(new Error("replace refused"), { code: "EBUSY" });
			},
		};
		const second = await resign(w, { ...first, catalogVersion: 4 });
		const error = await lockErrorOf(() =>
			attestorFor(w, failingRename).save(lockOf(second), STRICT),
		);
		expect(error.code).toBe("RENAME_FAILED");
		expect(readFileSync(w.lockPath).equals(before)).toBe(true);
		expect(readdirSync(dirname(w.lockPath))).toEqual(["mcp-lock.json"]);
	});

	it("reports unconfirmed durability when the directory sync fails after the rename", async () => {
		const w = await newWorld();
		const entry = await buildEntry(w);
		const failingSync: FsProvider = {
			...realFs,
			syncDir() {
				throw new Error("sync refused");
			},
		};
		const error = await lockErrorOf(() =>
			attestorFor(w, failingSync).save(lockOf(entry), STRICT),
		);
		expect(error.code).toBe("DURABILITY_UNCONFIRMED");
		expect((await w.attestor.load(STRICT)).lock).toEqual(lockOf(entry));
	});

	it("treats a missing lock file as an empty lock and a truncated or altered file as corrupt", async () => {
		const w = await newWorld();
		const missing = await w.attestor.load(STRICT);
		expect(missing.lock).toEqual({ schemaVersion: 1, entries: [] });
		expect(missing.verdicts).toEqual([]);
		const entry = await buildEntry(w);
		await w.attestor.save(lockOf(entry), STRICT);
		const bytes = readFileSync(w.lockPath);
		const corrupt: Array<[string, Uint8Array | string]> = [
			["truncated", bytes.subarray(0, Math.floor(bytes.length / 2))],
			["empty", ""],
			["garbage", "not json at all"],
			["bom", `\uFEFF${bytes.toString("utf8")}`],
			["invalid utf-8", Uint8Array.of(0x7b, 0xff, 0xfe, 0x7d)],
			["trailing garbage", `${bytes.toString("utf8")}}}`],
			["duplicate keys", '{"schemaVersion":1,"schemaVersion":1,"entries":[]}'],
			["oversize", " ".repeat(LOCK_MAX_BYTES + 1)],
		];
		for (const [name, body] of corrupt) {
			writeFileSync(w.lockPath, body);
			const error = await lockErrorOf(() => w.attestor.load(STRICT));
			expect(error.code, name).toBe("LOCK_CORRUPT");
		}
	});

	it("rejects a lock whose content was altered on disk after signing", async () => {
		const w = await newWorld();
		const entry = await buildEntry(w);
		await w.attestor.save(lockOf(entry), STRICT);
		const text = readFileSync(w.lockPath, "utf8");
		writeFileSync(
			w.lockPath,
			text.replace('"ttlMs": 60000', '"ttlMs": 600000'),
		);
		const error = await lockErrorOf(() => w.attestor.load(STRICT));
		expect(error.code).toBe("LOCK_REJECTED");
		expect(error.rejection).toBe("BAD_OPERATOR_SIGNATURE");
	});

	it("applies the trust mode on load, so a REVIEW lock is refused under STRICT", async () => {
		const w = await newWorld();
		const entry = await buildEntry(w, { status: "UNVERIFIED" });
		await w.attestor.save(lockOf(entry), REVIEW);
		expect((await w.attestor.load(REVIEW)).verdicts[0]?.publisherVerified).toBe(
			false,
		);
		const strict = await lockErrorOf(() => w.attestor.load(STRICT));
		expect(strict.rejection).toBe("STRICT_REQUIRES_VERIFIED_PUBLISHER");
		const tofu = await lockErrorOf(() => w.attestor.load(TOFU_OFF));
		expect(tofu.rejection).toBe("TOFU_NOT_OPTED_IN");
		const loaded = await w.attestor.load(TOFU_ON);
		expect(loaded.verdicts[0]?.warnings).toEqual(["UNVERIFIED_PUBLISHER_TOFU"]);
	});

	it("refuses to save entries that fail verification, duplicates and malformed locks", async () => {
		const w = await newWorld();
		const good = await buildEntry(w);
		const attacker = await newKey();
		const forged = await buildEntry(w, {
			serverId: OTHER_SERVER,
			claim: { serverId: OTHER_SERVER },
			operatorKey: attacker,
		});
		const rejected = await lockErrorOf(() =>
			w.attestor.save(lockOf(good, forged), STRICT),
		);
		expect(rejected.code).toBe("LOCK_REJECTED");
		expect(rejected.rejection).toBe("UNPINNED_KEY");
		const duplicate = await lockErrorOf(() =>
			w.attestor.save(lockOf(good, good), STRICT),
		);
		expect(duplicate.code).toBe("LOCK_DUPLICATE");
		const malformed = await lockErrorOf(() =>
			w.attestor.save(
				{ schemaVersion: 1, entries: [good], extra: 1 } as unknown as LockFile,
				STRICT,
			),
		);
		expect(malformed.code).toBe("LOCK_INVALID");
		const downgraded = await lockErrorOf(() =>
			w.attestor.save(
				{ schemaVersion: 0, entries: [] } as unknown as LockFile,
				STRICT,
			),
		);
		expect(downgraded.code).toBe("LOCK_INVALID");
		expect(() => readFileSync(w.lockPath)).toThrow();
	});

	it("serializes writers and rejects relative lock paths", async () => {
		const w = await newWorld();
		const entry = await buildEntry(w);
		const first = w.attestor.save(lockOf(entry), STRICT);
		const second = lockErrorOf(() => w.attestor.save(lockOf(entry), STRICT));
		expect((await second).code).toBe("BUSY");
		await first;
		await w.attestor.save(lockOf(entry), STRICT);
		expect(
			() =>
				new LockAttestor({
					keys: w.registry,
					clock: new TestClock(),
					lockPath: ".kiro/settings/mcp-lock.json",
					fs: realFs,
				}),
		).toThrow(LockError);
	});
});
