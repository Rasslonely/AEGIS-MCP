/**
 * OS service definitions for the local workstation proxy (Phase 16 unit
 * 16-02). Generates, validates, installs and removes a per-user service:
 *
 * - Linux: a `systemd --user` unit under `~/.config/systemd/user`.
 * - macOS: a `launchd` agent plist under `~/Library/LaunchAgents`.
 * - Windows: a Scheduled Task XML plus a Node `--env-file` wrapper, because
 *   Task Scheduler has no environment element.
 *
 * Invariants:
 * - The `node` binary, the entrypoint, the profile, `AEGIS_HOME` and the
 *   user home are validated absolute, normalized paths for the target
 *   platform. Relative paths, `..` segments, control characters, quotes and
 *   platform-specific shell or expansion characters are rejected.
 * - Only an allowlist of non-secret `AEGIS_*` names is embedded. Bearer
 *   tokens, key material and token-file paths never reach a definition.
 * - Every value is escaped for its target syntax (systemd specifier and
 *   dollar escapes, XML entities, dotenv single quotes). Commands run with
 *   `shell: false` and fixed absolute system binaries.
 */
import { spawnSync } from "node:child_process";
import {
	closeSync,
	lstatSync,
	mkdirSync,
	openSync,
	renameSync,
	rmSync,
	writeSync,
} from "node:fs";
import { dirname, posix, win32 } from "node:path";

export const SERVICE_PLATFORMS = ["win32", "linux", "darwin"] as const;
export type ServicePlatform = (typeof SERVICE_PLATFORMS)[number];

export const SERVICE_UNIT_NAME = "aegis-mcp";
export const SERVICE_LABEL = "dev.aegis-mcp.proxy";
export const SERVICE_TASK_NAME = "AEGIS-MCP";
export const SERVICE_COMMAND_TIMEOUT_MS = 30_000;

/** Non-secret runtime variables a service definition may carry. */
export const SERVICE_ENV_ALLOWLIST: readonly string[] = [
	"AEGIS_TRUST_MODE",
	"AEGIS_HTTP_HOST",
	"AEGIS_HTTP_PORT",
	"AEGIS_ALLOWED_ORIGINS",
	"AEGIS_MAX_MESSAGE_BYTES",
	"AEGIS_SCHEMA_TIMEOUT_MS",
	"AEGIS_UPSTREAM_TIMEOUT_MS",
	"AEGIS_CONSOLE_PORT",
	"AEGIS_MAX_CHILD_PROCESSES",
	"AEGIS_MAX_INFLIGHT_REQUESTS",
	"AEGIS_ARCHIVE_THRESHOLD_MB",
	"AEGIS_OS_SANDBOX_MODE",
	"AEGIS_KEYCHAIN_BACKEND",
	"AEGIS_SIEM_SINK_MODE",
];

export type ServiceErrorCode =
	| "INVALID_PLATFORM"
	| "PATH_NOT_ABSOLUTE"
	| "PATH_UNSAFE"
	| "ENV_NOT_ALLOWED"
	| "ENV_VALUE_UNSAFE"
	| "ACTIVATION_UNAVAILABLE"
	| "TARGET_UNSAFE"
	| "WRITE_FAILED"
	| "COMMAND_FAILED";

export class ServiceError extends Error {
	readonly code: ServiceErrorCode;

	constructor(code: ServiceErrorCode, detail: string, options?: ErrorOptions) {
		super(`${code}: ${detail}`, options);
		this.name = "ServiceError";
		this.code = code;
	}
}

export interface ServiceSpec {
	readonly platform: ServicePlatform;
	/** Absolute path of the `node` binary. */
	readonly nodePath: string;
	/** Absolute path of the proxy entrypoint script. */
	readonly entrypoint: string;
	/** Absolute path of the reviewed, signed policy profile. */
	readonly profilePath: string;
	readonly aegisHome: string;
	/** Absolute home directory of the user the service runs as. */
	readonly userHome: string;
	/** Candidate environment. Only allowlisted names are embedded. */
	readonly env: Readonly<Record<string, string | undefined>>;
}

export interface ServiceFile {
	readonly path: string;
	readonly content: string;
	readonly encoding: "utf8" | "utf16le";
	readonly role: "definition" | "environment";
}

export interface ServiceCommand {
	readonly executable: string;
	readonly args: readonly string[];
}

export interface ServiceDefinition {
	readonly platform: ServicePlatform;
	readonly files: readonly ServiceFile[];
	readonly activation: readonly ServiceCommand[];
	readonly deactivation: readonly ServiceCommand[];
	/** Commands to run after the files are removed. */
	readonly cleanup: readonly ServiceCommand[];
}

export interface ServiceHostOptions {
	/** Defaults to the current process platform. Activation needs a match. */
	readonly uid?: number | undefined;
	readonly systemRoot?: string | undefined;
}

export interface InstallOptions extends ServiceHostOptions {
	/** Register and start the service. When false only files are written. */
	readonly activate: boolean;
}

export interface ServiceInstallResult {
	readonly files: readonly string[];
	readonly activated: boolean;
}

export interface ServiceUninstallResult {
	readonly removed: readonly string[];
	readonly commandStatuses: readonly number[];
}

/* ------------------------------------------------------------------ */
/* Validation                                                          */
/* ------------------------------------------------------------------ */

const MAX_PATH_CHARS = 1024;
const MAX_ENV_VALUE_CHARS = 512;
// C0/C1 controls, invisible or bidi formatting, line separators, quotes.
const UNSAFE_CHARS = /[\p{Cc}\p{Cf}\u2028\u2029"]/u;
const WINDOWS_FORBIDDEN = /[<>|?*%:^&!]/u;
const WINDOWS_DRIVE_ROOT = /^[A-Za-z]:\\/u;
const ENV_NAME = /^AEGIS_[A-Z0-9_]{1,64}$/u;

function platformOf(value: string): ServicePlatform {
	const found = SERVICE_PLATFORMS.find((candidate) => candidate === value);
	if (found === undefined) {
		throw new ServiceError("INVALID_PLATFORM", "unsupported platform");
	}
	return found;
}

/** Returns the normalized absolute path or throws a secret-free error. */
export function validateServicePath(
	platform: ServicePlatform,
	value: string,
	label: string,
): string {
	if (
		typeof value !== "string" ||
		value.length === 0 ||
		value.length > MAX_PATH_CHARS
	) {
		throw new ServiceError("PATH_UNSAFE", `${label} has an invalid length`);
	}
	if (UNSAFE_CHARS.test(value)) {
		throw new ServiceError(
			"PATH_UNSAFE",
			`${label} contains control characters or quotes`,
		);
	}
	if (platform === "win32") {
		if (!WINDOWS_DRIVE_ROOT.test(value)) {
			throw new ServiceError(
				"PATH_NOT_ABSOLUTE",
				`${label} must be an absolute drive path`,
			);
		}
		const rest = value.slice(2);
		if (
			WINDOWS_FORBIDDEN.test(rest) ||
			win32.normalize(value) !== value ||
			(value.length > 3 && value.endsWith("\\")) ||
			rest.split("\\").some((part) => part.endsWith(" ") || part.endsWith("."))
		) {
			throw new ServiceError("PATH_UNSAFE", `${label} is not normalized`);
		}
		return value;
	}
	if (!posix.isAbsolute(value)) {
		throw new ServiceError("PATH_NOT_ABSOLUTE", `${label} must be absolute`);
	}
	if (
		value.includes("\\") ||
		posix.normalize(value) !== value ||
		(value.length > 1 && value.endsWith("/"))
	) {
		throw new ServiceError("PATH_UNSAFE", `${label} is not normalized`);
	}
	return value;
}

function validateEnv(
	platform: ServicePlatform,
	aegisHome: string,
	env: Readonly<Record<string, string | undefined>>,
): Array<readonly [string, string]> {
	const out = new Map<string, string>();
	for (const [name, raw] of Object.entries(env)) {
		if (raw === undefined || name === "AEGIS_HOME") continue;
		if (!ENV_NAME.test(name)) continue;
		if (!SERVICE_ENV_ALLOWLIST.includes(name)) {
			throw new ServiceError(
				"ENV_NOT_ALLOWED",
				"variable is not an allowed non-secret name",
			);
		}
		if (
			raw.length === 0 ||
			raw.length > MAX_ENV_VALUE_CHARS ||
			UNSAFE_CHARS.test(raw) ||
			/[\\%$'`]/u.test(raw)
		) {
			throw new ServiceError("ENV_VALUE_UNSAFE", `value for ${name} unsafe`);
		}
		out.set(name, raw);
	}
	if (platform === "win32" && aegisHome.includes("'")) {
		throw new ServiceError("PATH_UNSAFE", "AEGIS_HOME contains an apostrophe");
	}
	const sorted = [...out.entries()].sort(([a], [b]) => (a < b ? -1 : 1));
	return [["AEGIS_HOME", aegisHome], ...sorted];
}

export interface ValidatedServiceSpec {
	readonly platform: ServicePlatform;
	readonly nodePath: string;
	readonly entrypoint: string;
	readonly profilePath: string;
	readonly aegisHome: string;
	readonly userHome: string;
	readonly env: ReadonlyArray<readonly [string, string]>;
}

export function validateServiceSpec(spec: ServiceSpec): ValidatedServiceSpec {
	const platform = platformOf(spec.platform);
	const aegisHome = validateServicePath(platform, spec.aegisHome, "AEGIS_HOME");
	return {
		platform,
		nodePath: validateServicePath(platform, spec.nodePath, "node binary"),
		entrypoint: validateServicePath(platform, spec.entrypoint, "entrypoint"),
		profilePath: validateServicePath(platform, spec.profilePath, "profile"),
		aegisHome,
		userHome: validateServicePath(platform, spec.userHome, "user home"),
		env: validateEnv(platform, aegisHome, spec.env),
	};
}

/* ------------------------------------------------------------------ */
/* Escaping                                                            */
/* ------------------------------------------------------------------ */

function xmlEscape(text: string): string {
	return text
		.replaceAll("&", "&amp;")
		.replaceAll("<", "&lt;")
		.replaceAll(">", "&gt;")
		.replaceAll("'", "&apos;")
		.replaceAll('"', "&quot;");
}

/** One quoted systemd word. Quotes are already rejected by validation. */
function systemdWord(text: string): string {
	return `"${text.replaceAll("%", "%%").replaceAll("$", () => "$$")}"`;
}

/** Windows CommandLineToArgvW quoting for a value without quotes. */
function windowsArgument(text: string): string {
	return `"${text}"`;
}

/* ------------------------------------------------------------------ */
/* Rendering                                                           */
/* ------------------------------------------------------------------ */

function renderSystemd(spec: ValidatedServiceSpec): ServiceDefinition {
	const unitPath = posix.join(
		spec.userHome,
		".config",
		"systemd",
		"user",
		`${SERVICE_UNIT_NAME}.service`,
	);
	const lines = [
		"[Unit]",
		"Description=AEGIS-MCP local policy proxy",
		"",
		"[Service]",
		"Type=simple",
		`ExecStart=${[
			spec.nodePath,
			spec.entrypoint,
			"serve",
			"--profile",
			spec.profilePath,
		]
			.map(systemdWord)
			.join(" ")}`,
		`WorkingDirectory=${spec.aegisHome.replaceAll("%", "%%")}`,
		...spec.env.map(
			([name, value]) => `Environment=${systemdWord(`${name}=${value}`)}`,
		),
		"Restart=on-failure",
		"RestartSec=5",
		"NoNewPrivileges=yes",
		"PrivateTmp=yes",
		"",
		"[Install]",
		"WantedBy=default.target",
		"",
	];
	const unit = `${SERVICE_UNIT_NAME}.service`;
	const systemctl = "/usr/bin/systemctl";
	return {
		platform: "linux",
		files: [
			{
				path: unitPath,
				content: lines.join("\n"),
				encoding: "utf8",
				role: "definition",
			},
		],
		activation: [
			{ executable: systemctl, args: ["--user", "daemon-reload"] },
			{ executable: systemctl, args: ["--user", "enable", "--now", unit] },
		],
		deactivation: [
			{ executable: systemctl, args: ["--user", "disable", "--now", unit] },
		],
		cleanup: [{ executable: systemctl, args: ["--user", "daemon-reload"] }],
	};
}

function renderLaunchd(
	spec: ValidatedServiceSpec,
	uid: number | undefined,
): ServiceDefinition {
	const plistPath = posix.join(
		spec.userHome,
		"Library",
		"LaunchAgents",
		`${SERVICE_LABEL}.plist`,
	);
	const strings = (values: readonly string[]): string =>
		values.map((v) => `\t\t<string>${xmlEscape(v)}</string>`).join("\n");
	const envEntries = spec.env
		.map(
			([name, value]) =>
				`\t\t<key>${xmlEscape(name)}</key>\n\t\t<string>${xmlEscape(value)}</string>`,
		)
		.join("\n");
	const logPath = posix.join(spec.aegisHome, "service.log");
	const content = [
		'<?xml version="1.0" encoding="UTF-8"?>',
		'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
		'<plist version="1.0">',
		"<dict>",
		"\t<key>Label</key>",
		`\t<string>${SERVICE_LABEL}</string>`,
		"\t<key>ProgramArguments</key>",
		"\t<array>",
		strings([
			spec.nodePath,
			spec.entrypoint,
			"serve",
			"--profile",
			spec.profilePath,
		]),
		"\t</array>",
		"\t<key>WorkingDirectory</key>",
		`\t<string>${xmlEscape(spec.aegisHome)}</string>`,
		"\t<key>EnvironmentVariables</key>",
		"\t<dict>",
		envEntries,
		"\t</dict>",
		"\t<key>RunAtLoad</key>",
		"\t<true/>",
		"\t<key>KeepAlive</key>",
		"\t<dict>",
		"\t\t<key>SuccessfulExit</key>",
		"\t\t<false/>",
		"\t</dict>",
		"\t<key>StandardOutPath</key>",
		`\t<string>${xmlEscape(logPath)}</string>`,
		"\t<key>StandardErrorPath</key>",
		`\t<string>${xmlEscape(logPath)}</string>`,
		"</dict>",
		"</plist>",
		"",
	].join("\n");
	const domain = `gui/${uid === undefined ? "UID" : String(uid)}`;
	return {
		platform: "darwin",
		files: [{ path: plistPath, content, encoding: "utf8", role: "definition" }],
		activation: [
			{
				executable: "/bin/launchctl",
				args: ["bootstrap", domain, plistPath],
			},
		],
		deactivation: [
			{
				executable: "/bin/launchctl",
				args: ["bootout", `${domain}/${SERVICE_LABEL}`],
			},
		],
		cleanup: [],
	};
}

function renderWindows(
	spec: ValidatedServiceSpec,
	systemRoot: string | undefined,
): ServiceDefinition {
	const dir = win32.join(spec.aegisHome, "service");
	const envPath = win32.join(dir, "aegis-service.env");
	const taskPath = win32.join(dir, "aegis-mcp-task.xml");
	const envContent = `${spec.env
		.map(([name, value]) => `${name}='${value}'`)
		.join("\r\n")}\r\n`;
	const args = [
		`--env-file=${envPath}`,
		spec.entrypoint,
		"serve",
		"--profile",
		spec.profilePath,
	]
		.map(windowsArgument)
		.join(" ");
	const xml = [
		'<?xml version="1.0" encoding="UTF-16"?>',
		'<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">',
		"  <RegistrationInfo>",
		"    <Description>AEGIS-MCP local policy proxy</Description>",
		"  </RegistrationInfo>",
		"  <Triggers>",
		"    <LogonTrigger>",
		"      <Enabled>true</Enabled>",
		"    </LogonTrigger>",
		"  </Triggers>",
		"  <Principals>",
		'    <Principal id="Author">',
		"      <LogonType>InteractiveToken</LogonType>",
		"      <RunLevel>LeastPrivilege</RunLevel>",
		"    </Principal>",
		"  </Principals>",
		"  <Settings>",
		"    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>",
		"    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>",
		"    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>",
		"    <StartWhenAvailable>true</StartWhenAvailable>",
		"    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>",
		"    <RestartOnFailure>",
		"      <Interval>PT1M</Interval>",
		"      <Count>3</Count>",
		"    </RestartOnFailure>",
		"    <Enabled>true</Enabled>",
		"  </Settings>",
		'  <Actions Context="Author">',
		"    <Exec>",
		`      <Command>${xmlEscape(spec.nodePath)}</Command>`,
		`      <Arguments>${xmlEscape(args)}</Arguments>`,
		`      <WorkingDirectory>${xmlEscape(spec.aegisHome)}</WorkingDirectory>`,
		"    </Exec>",
		"  </Actions>",
		"</Task>",
		"",
	].join("\r\n");
	const schtasks =
		systemRoot === undefined
			? "schtasks.exe"
			: win32.join(systemRoot, "System32", "schtasks.exe");
	return {
		platform: "win32",
		files: [
			{
				path: envPath,
				content: envContent,
				encoding: "utf8",
				role: "environment",
			},
			{ path: taskPath, content: xml, encoding: "utf16le", role: "definition" },
		],
		activation: [
			{
				executable: schtasks,
				args: ["/Create", "/TN", SERVICE_TASK_NAME, "/XML", taskPath, "/F"],
			},
			{ executable: schtasks, args: ["/Run", "/TN", SERVICE_TASK_NAME] },
		],
		deactivation: [
			{ executable: schtasks, args: ["/End", "/TN", SERVICE_TASK_NAME] },
			{
				executable: schtasks,
				args: ["/Delete", "/TN", SERVICE_TASK_NAME, "/F"],
			},
		],
		cleanup: [],
	};
}

/** Pure generation: validates the spec and returns files and commands. */
export function renderServiceDefinition(
	spec: ServiceSpec,
	host: ServiceHostOptions = {},
): ServiceDefinition {
	const valid = validateServiceSpec(spec);
	if (valid.platform === "linux") return renderSystemd(valid);
	if (valid.platform === "darwin") return renderLaunchd(valid, host.uid);
	const root =
		host.systemRoot === undefined
			? undefined
			: validateServicePath("win32", host.systemRoot, "system root");
	return renderWindows(valid, root);
}

/* ------------------------------------------------------------------ */
/* Install and uninstall                                               */
/* ------------------------------------------------------------------ */

function writeFileAtomic(file: ServiceFile): void {
	let existing: ReturnType<typeof lstatSync> | undefined;
	try {
		existing = lstatSync(file.path);
	} catch (error) {
		if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
			throw new ServiceError("WRITE_FAILED", "target is not readable", {
				cause: error,
			});
		}
	}
	if (existing !== undefined && !existing.isFile()) {
		throw new ServiceError("TARGET_UNSAFE", "target is not a regular file");
	}
	const bytes =
		file.encoding === "utf16le"
			? Buffer.concat([
					Buffer.from([0xff, 0xfe]),
					Buffer.from(file.content, "utf16le"),
				])
			: Buffer.from(file.content, "utf8");
	const temp = `${file.path}.tmp`;
	try {
		mkdirSync(dirname(file.path), { recursive: true, mode: 0o700 });
		rmSync(temp, { force: true });
		const fd = openSync(temp, "wx", 0o600);
		try {
			writeSync(fd, bytes);
		} finally {
			closeSync(fd);
		}
		renameSync(temp, file.path);
	} catch (error) {
		rmSync(temp, { force: true });
		throw new ServiceError("WRITE_FAILED", "definition not written", {
			cause: error,
		});
	}
}

function runCommand(command: ServiceCommand): number {
	const result = spawnSync(command.executable, [...command.args], {
		shell: false,
		windowsHide: true,
		stdio: "ignore",
		timeout: SERVICE_COMMAND_TIMEOUT_MS,
	});
	if (result.error !== undefined) {
		throw new ServiceError("COMMAND_FAILED", "service tool did not run", {
			cause: result.error,
		});
	}
	return result.status ?? -1;
}

function requireActivatable(
	spec: ServiceSpec,
	host: ServiceHostOptions,
): ServiceDefinition {
	if (spec.platform !== process.platform) {
		throw new ServiceError(
			"ACTIVATION_UNAVAILABLE",
			"activation needs the target platform",
		);
	}
	if (spec.platform === "darwin" && host.uid === undefined) {
		throw new ServiceError("ACTIVATION_UNAVAILABLE", "uid is required");
	}
	if (spec.platform === "win32" && host.systemRoot === undefined) {
		throw new ServiceError("ACTIVATION_UNAVAILABLE", "system root required");
	}
	return renderServiceDefinition(spec, host);
}

export function installService(
	spec: ServiceSpec,
	options: InstallOptions,
): ServiceInstallResult {
	const definition = options.activate
		? requireActivatable(spec, options)
		: renderServiceDefinition(spec, options);
	for (const file of definition.files) writeFileAtomic(file);
	if (options.activate) {
		for (const command of definition.activation) {
			const status = runCommand(command);
			if (status !== 0) {
				throw new ServiceError(
					"COMMAND_FAILED",
					`service tool exited with status ${status}`,
				);
			}
		}
	}
	return {
		files: definition.files.map((file) => file.path),
		activated: options.activate,
	};
}

export function uninstallService(
	spec: ServiceSpec,
	options: InstallOptions,
): ServiceUninstallResult {
	const definition = options.activate
		? requireActivatable(spec, options)
		: renderServiceDefinition(spec, options);
	const commandStatuses: number[] = [];
	if (options.activate) {
		for (const command of definition.deactivation) {
			commandStatuses.push(runCommand(command));
		}
	}
	for (const file of definition.files) rmSync(file.path, { force: true });
	if (options.activate) {
		for (const command of definition.cleanup) {
			commandStatuses.push(runCommand(command));
		}
	}
	return {
		removed: definition.files.map((file) => file.path),
		commandStatuses,
	};
}
