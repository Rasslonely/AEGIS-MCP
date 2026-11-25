/**
 * OCI image pinning and container argument builder (SYSTEM_ARCHITECTURE §3.1,
 * §3.4 multi-runtime grammars).
 *
 * `buildOciLaunchArgs` turns a reviewed `OciLaunchSpec` into the exact argv
 * for a pinned container runtime. The result is a fixed hardened prefix, one
 * explicit network flag, the `--` terminator, the digest-pinned image and the
 * reviewed entrypoint args:
 *
 *   run --rm -i --read-only --cap-drop=ALL <network> -- <image@sha256:..> <args>
 *
 * The image must be an immutable `@sha256:<64 lower-case hex>` reference whose
 * digest equals `imageDigestSha256`. Tags without a digest (`:latest`, `:1.0`),
 * tags next to a digest, uppercase or wrong-length digests, and a mismatching
 * digest are refused. Entrypoint args come after the image, so the container
 * runtime never parses them as options. They are still refused when they look
 * like options that widen the sandbox, name a runtime socket, or contain
 * anything outside a conservative character set, so a later change of the
 * argument layout cannot turn one into a privilege grant.
 *
 * No shell is involved anywhere: callers spawn the returned argv with
 * `shell: false`. Errors are `OciPinError` with a stable `code` and a fixed
 * message that never contains the offending value.
 */
import { LIMITS, validateOciLaunchSpec } from "../../core/src/artifacts.js";
import type { OciLaunchSpec } from "../../core/src/contracts.js";
import { constantTimeEqual } from "../../core/src/crypto.js";

const ERROR_MESSAGES = {
	SPEC_INVALID: "container launch spec is malformed or not digest pinned",
	IMAGE_REF_INVALID: "image reference is malformed",
	IMAGE_NOT_DIGEST_PINNED: "image reference is not pinned to a sha256 digest",
	IMAGE_DIGEST_MISMATCH: "image digest does not match the reviewed digest",
	ENTRYPOINT_ARG_DENIED: "container argument is outside the approved grammar",
	NETWORK_INVALID: "container network selection is not allowed",
} as const;

export type OciPinErrorCode = keyof typeof ERROR_MESSAGES;

export class OciPinError extends Error {
	readonly code: OciPinErrorCode;

	constructor(code: OciPinErrorCode, options?: { cause?: unknown }) {
		super(`${code}: ${ERROR_MESSAGES[code]}`, options);
		this.name = "OciPinError";
		this.code = code;
	}
}

export interface OciBuildOptions {
	/**
	 * Reviewed container network used when `networkMode` is `egress_reviewed`.
	 * Defaults to `bridge`. Never allowed together with `networkMode: "none"`.
	 */
	egressNetwork?: string;
}

const MAX_IMAGE_REF_CHARS = 512;
const DIGEST_MARKER = "@sha256:";
const DEFAULT_EGRESS_NETWORK = "bridge";

const HEX_64 = /^[0-9a-f]{64}$/;
/** `[registry[:port]/]repository[/repository...]`, lower-case, no tag. */
const IMAGE_NAME =
	/^(?:[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::[0-9]{1,5})?\/)?[a-z0-9]+(?:[._-][a-z0-9]+)*(?:\/[a-z0-9]+(?:[._-][a-z0-9]+)*)*$/;
const NETWORK_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$/;
/** Characters permitted in a container argument. No whitespace, quotes or shell syntax. */
const ARG_CHARS = /^[A-Za-z0-9_./:=+@,-]+$/;
const MAX_ARG_CHARS = LIMITS.maxPathChars;
/** Option names that change isolation, mounts, namespaces, entrypoint or privileges. */
const DENIED_OPTION =
	/^--?(?:privileged|pid|net|network|ipc|uts|userns|cgroupns|cap-add|cap-drop|security-opt|device|device-cgroup-rule|volume|volumes-from|mount|tmpfs|entrypoint|read-only|v)$/;
/** Container runtime sockets and pipes, in any position of an argument. */
const RUNTIME_ENDPOINT =
	/docker\.sock|docker_engine|podman\.sock|containerd\.sock|crio\.sock|cri-dockerd/;
const DENIED_NETWORK_NAMES: ReadonlySet<string> = new Set([
	"host",
	"none",
	"container",
]);

function denied(): OciPinError {
	return new OciPinError("ENTRYPOINT_ARG_DENIED");
}

/**
 * Returns the 64 lower-case hex digest of an immutable image reference.
 * `IMAGE_NOT_DIGEST_PINNED` for tags or other digest algorithms,
 * `IMAGE_REF_INVALID` for everything else that is not a well-formed
 * `name@sha256:<hex64>`.
 */
export function parseOciImageDigest(imageRef: string): string {
	if (
		typeof imageRef !== "string" ||
		imageRef.length === 0 ||
		imageRef.length > MAX_IMAGE_REF_CHARS
	) {
		throw new OciPinError("IMAGE_REF_INVALID");
	}
	const at = imageRef.indexOf("@");
	if (at === -1 || !imageRef.startsWith(DIGEST_MARKER, at)) {
		throw new OciPinError("IMAGE_NOT_DIGEST_PINNED");
	}
	const name = imageRef.slice(0, at);
	const digest = imageRef.slice(at + DIGEST_MARKER.length);
	if (!HEX_64.test(digest) || !IMAGE_NAME.test(name)) {
		throw new OciPinError("IMAGE_REF_INVALID");
	}
	return digest;
}

/** The reference must be immutable and carry exactly `expectedDigestSha256`. */
export function validateOciImageRef(
	imageRef: string,
	expectedDigestSha256: string,
): void {
	const digest = parseOciImageDigest(imageRef);
	if (
		typeof expectedDigestSha256 !== "string" ||
		!constantTimeEqual(digest, expectedDigestSha256)
	) {
		throw new OciPinError("IMAGE_DIGEST_MISMATCH");
	}
}

function assertEntrypointArg(arg: unknown): void {
	if (
		typeof arg !== "string" ||
		arg.length === 0 ||
		arg.length > MAX_ARG_CHARS ||
		!ARG_CHARS.test(arg)
	) {
		throw denied();
	}
	const lower = arg.toLowerCase();
	const name = lower.split("=", 1)[0] ?? lower;
	if (DENIED_OPTION.test(name) || RUNTIME_ENDPOINT.test(lower)) {
		throw denied();
	}
	// Attached short form such as `-v/host:/guest` or `-vname`.
	if (lower.startsWith("-v") && !lower.startsWith("--") && lower.length > 2) {
		throw denied();
	}
}

/** Refuses any argument that could widen the sandbox or smuggle shell syntax. */
export function validateOciEntrypointArgs(args: readonly string[]): void {
	if (!Array.isArray(args) || args.length > LIMITS.maxEntrypointArgs) {
		throw denied();
	}
	for (const arg of args) {
		assertEntrypointArg(arg);
	}
}

/**
 * Validates the closed `OciLaunchSpec` shape first, then the immutable image
 * reference and the entrypoint args. Returns the validated spec.
 */
export function parseOciLaunchSpec(input: unknown): OciLaunchSpec {
	const result = validateOciLaunchSpec(input);
	if (!result.ok) {
		throw new OciPinError("SPEC_INVALID", { cause: result.reason });
	}
	const spec = result.value;
	validateOciImageRef(spec.imageRef, spec.imageDigestSha256);
	validateOciEntrypointArgs(spec.entrypointArgs);
	return spec;
}

function networkFlag(
	mode: OciLaunchSpec["networkMode"],
	options: OciBuildOptions | undefined,
): string {
	const requested = options?.egressNetwork;
	if (mode === "none") {
		if (requested !== undefined) {
			throw new OciPinError("NETWORK_INVALID");
		}
		return "--network=none";
	}
	const network = requested ?? DEFAULT_EGRESS_NETWORK;
	if (
		typeof network !== "string" ||
		!NETWORK_NAME.test(network) ||
		DENIED_NETWORK_NAMES.has(network.toLowerCase())
	) {
		throw new OciPinError("NETWORK_INVALID");
	}
	return `--network=${network}`;
}

/**
 * Exact argv for the pinned container runtime. The runtime executable itself
 * is not part of the result. Spawn it with `shell: false`.
 */
export function buildOciLaunchArgs(
	spec: unknown,
	options?: OciBuildOptions,
): readonly string[] {
	const validated = parseOciLaunchSpec(spec);
	return Object.freeze([
		"run",
		"--rm",
		"-i",
		"--read-only",
		"--cap-drop=ALL",
		networkFlag(validated.networkMode, options),
		"--",
		validated.imageRef,
		...validated.entrypointArgs,
	]);
}
