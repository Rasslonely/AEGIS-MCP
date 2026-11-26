/// <reference lib="dom" />

/**
 * AEGIS-MCP operator console.
 *
 * Talks only to the loopback Control API that served this page. Every value
 * that comes from the API or the event stream is written with `textContent`;
 * no markup is ever parsed from external data. The bearer token lives in a
 * module variable and is never persisted.
 */

type ApprovalStatus = "PENDING" | "APPROVED" | "DENIED" | "EXPIRED";
type StatusKind = "info" | "ok" | "warn" | "error";

interface HealthSummary {
	readonly sandboxStatus: string;
	readonly keychainBackend: string;
	readonly activeContexts: number;
	readonly pendingApprovals: number;
	readonly csrfToken: string;
}

interface ApprovalItem {
	readonly requestId: string;
	readonly contextId: string;
	readonly serverId: string;
	readonly toolName: string;
	readonly argumentsSha256: string;
	readonly escapedPreview: string;
	readonly status: ApprovalStatus;
	readonly createdAtUtc: string;
	readonly expiresAtUtc: string;
	readonly decidedAtUtc: string | null;
}

interface CatalogRow {
	readonly cacheKey: string;
	readonly serverId: string;
	readonly revision: string;
	readonly catalogVersion: number;
	readonly manifestDigest: string;
	readonly effectiveDigest: string;
	readonly receivedAtUtc: string;
	readonly expiresAtUtc: string;
	readonly status: string;
}

interface SseFrame {
	readonly event: string;
	readonly data: string;
	readonly id: string;
}

const CSRF_HEADER = "X-AEGIS-CSRF";
const STATUSES: readonly string[] = [
	"PENDING",
	"APPROVED",
	"DENIED",
	"EXPIRED",
];
const MAX_EVENT_ROWS = 200;
const DEFAULT_RETRY_MS = 3000;
const MAX_RETRY_MS = 30_000;
const BADGE_LABELS: Readonly<Record<ApprovalStatus, string>> = {
	PENDING: "[Pending]",
	APPROVED: "[Approved]",
	DENIED: "[Denied]",
	EXPIRED: "[Expired]",
};

/* ------------------------------------------------------------------ */
/* Errors and narrowing                                                */
/* ------------------------------------------------------------------ */

class ApiError extends Error {
	readonly status: number;
	readonly code: string;

	constructor(status: number, code: string, detail: string) {
		super(
			status === 0
				? `Network error (${code}): ${detail}`
				: `HTTP ${status} ${code}: ${detail}`,
		);
		this.name = "ApiError";
		this.status = status;
		this.code = code;
	}
}

class ShapeError extends Error {
	constructor(what: string) {
		super(`Unexpected response from the Control API: ${what}`);
		this.name = "ShapeError";
	}
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readString(record: Record<string, unknown>, key: string): string {
	const value = record[key];
	if (typeof value !== "string") throw new ShapeError(`${key} is not text`);
	return value;
}

function readNumber(record: Record<string, unknown>, key: string): number {
	const value = record[key];
	if (typeof value !== "number" || !Number.isFinite(value)) {
		throw new ShapeError(`${key} is not a number`);
	}
	return value;
}

function readNullableString(
	record: Record<string, unknown>,
	key: string,
): string | null {
	const value = record[key];
	if (value === null) return null;
	if (typeof value !== "string") throw new ShapeError(`${key} is not text`);
	return value;
}

function describeError(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

/* ------------------------------------------------------------------ */
/* Response parsers                                                    */
/* ------------------------------------------------------------------ */

function parseHealth(raw: unknown): HealthSummary {
	if (!isRecord(raw)) throw new ShapeError("health is not an object");
	return {
		sandboxStatus: readString(raw, "sandboxStatus"),
		keychainBackend: readString(raw, "keychainBackend"),
		activeContexts: readNumber(raw, "activeContexts"),
		pendingApprovals: readNumber(raw, "pendingApprovals"),
		csrfToken: readString(raw, "csrfToken"),
	};
}

function parseApprovalItem(raw: unknown): ApprovalItem {
	if (!isRecord(raw)) throw new ShapeError("approval item is not an object");
	const status = readString(raw, "status");
	if (!STATUSES.includes(status)) {
		throw new ShapeError(`approval status ${status} is not known`);
	}
	return {
		requestId: readString(raw, "requestId"),
		contextId: readString(raw, "contextId"),
		serverId: readString(raw, "serverId"),
		toolName: readString(raw, "toolName"),
		argumentsSha256: readString(raw, "argumentsSha256"),
		escapedPreview: readString(raw, "escapedPreview"),
		status: status as ApprovalStatus,
		createdAtUtc: readString(raw, "createdAtUtc"),
		expiresAtUtc: readString(raw, "expiresAtUtc"),
		decidedAtUtc: readNullableString(raw, "decidedAtUtc"),
	};
}

function parseApprovals(raw: unknown): ApprovalItem[] {
	if (!isRecord(raw) || !Array.isArray(raw.items)) {
		throw new ShapeError("approvals has no items array");
	}
	return raw.items.map(parseApprovalItem);
}

function parseCatalogRow(raw: unknown): CatalogRow {
	if (!isRecord(raw)) throw new ShapeError("catalog row is not an object");
	return {
		cacheKey: readString(raw, "cacheKey"),
		serverId: readString(raw, "serverId"),
		revision: readString(raw, "revision"),
		catalogVersion: readNumber(raw, "catalogVersion"),
		manifestDigest: readString(raw, "manifestDigest"),
		effectiveDigest: readString(raw, "effectiveDigest"),
		receivedAtUtc: readString(raw, "receivedAtUtc"),
		expiresAtUtc: readString(raw, "expiresAtUtc"),
		status: readString(raw, "status"),
	};
}

function parseCatalogs(raw: unknown): CatalogRow[] {
	if (!isRecord(raw) || !Array.isArray(raw.catalogs)) {
		throw new ShapeError("catalogs has no catalogs array");
	}
	return raw.catalogs.map(parseCatalogRow);
}

/* ------------------------------------------------------------------ */
/* DOM helpers (textContent only)                                      */
/* ------------------------------------------------------------------ */

function byId<T extends HTMLElement>(id: string, expected: new () => T): T {
	const found = document.getElementById(id);
	if (!(found instanceof expected)) {
		throw new Error(`Console markup is missing #${id}`);
	}
	return found;
}

function node<K extends keyof HTMLElementTagNameMap>(
	tag: K,
	className?: string,
	text?: string,
): HTMLElementTagNameMap[K] {
	const created = document.createElement(tag);
	if (className !== undefined) created.className = className;
	if (text !== undefined) created.textContent = text;
	return created;
}

const ui = {
	form: byId("connect-form", HTMLFormElement),
	tokenInput: byId("bearer-token-input", HTMLInputElement),
	connect: byId("btn-connect", HTMLButtonElement),
	disconnect: byId("btn-disconnect", HTMLButtonElement),
	status: byId("status-live", HTMLElement),
	streamStatus: byId("stream-status", HTMLElement),
	sandboxValue: byId("sandbox-value", HTMLElement),
	sandboxNote: byId("sandbox-note", HTMLElement),
	keychainValue: byId("keychain-value", HTMLElement),
	keychainNote: byId("keychain-note", HTMLElement),
	contextsValue: byId("contexts-value", HTMLElement),
	pendingValue: byId("pending-value", HTMLElement),
	approvalList: byId("approval-list", HTMLElement),
	catalogList: byId("catalog-list", HTMLElement),
	eventStream: byId("event-stream", HTMLElement),
};

function setStatus(message: string, kind: StatusKind): void {
	ui.status.dataset.kind = kind;
	ui.status.textContent = message;
}

function setStreamStatus(message: string, kind: StatusKind): void {
	ui.streamStatus.dataset.kind = kind;
	ui.streamStatus.textContent = message;
}

function emptyItem(message: string): HTMLLIElement {
	return node("li", "empty-state", message);
}

/* ------------------------------------------------------------------ */
/* Session state (memory only)                                         */
/* ------------------------------------------------------------------ */

let bearerToken = "";
let csrfToken = "";
let connected = false;
let streamAbort: AbortController | null = null;
let serverRetryMs = DEFAULT_RETRY_MS;
const approvals = new Map<string, ApprovalItem>();
const seenEventIds = new Set<string>();

function applyConnectionState(): void {
	ui.disconnect.disabled = !connected;
	ui.connect.textContent = connected ? "Refresh" : "Connect";
}

/* ------------------------------------------------------------------ */
/* HTTP                                                                */
/* ------------------------------------------------------------------ */

async function failureOf(response: Response): Promise<ApiError> {
	const body: unknown = await response.json().catch((error: unknown) => ({
		error: "UNREADABLE_BODY",
		message: describeError(error),
	}));
	const code =
		isRecord(body) && typeof body.error === "string"
			? body.error
			: "HTTP_ERROR";
	const detail =
		isRecord(body) && typeof body.message === "string"
			? body.message
			: response.statusText || "request failed";
	return new ApiError(response.status, code, detail);
}

interface ApiRequest {
	readonly method?: string;
	readonly body?: string;
	readonly csrf?: boolean;
}

async function apiJson(
	path: string,
	request: ApiRequest = {},
): Promise<unknown> {
	const headers: Record<string, string> = {
		Authorization: `Bearer ${bearerToken}`,
	};
	if (request.csrf === true) headers[CSRF_HEADER] = csrfToken;
	if (request.body !== undefined) headers["Content-Type"] = "application/json";
	let response: Response;
	try {
		response = await fetch(path, {
			method: request.method ?? "GET",
			headers,
			...(request.body === undefined ? {} : { body: request.body }),
			cache: "no-store",
			credentials: "omit",
		});
	} catch (error) {
		throw new ApiError(0, "UNREACHABLE", describeError(error));
	}
	if (!response.ok) throw await failureOf(response);
	return response.json();
}

/* ------------------------------------------------------------------ */
/* Rendering                                                           */
/* ------------------------------------------------------------------ */

function renderHealth(health: HealthSummary): void {
	ui.sandboxValue.textContent = health.sandboxStatus;
	const contained = health.sandboxStatus === "OS_CONTAINED";
	ui.sandboxValue.dataset.state = contained ? "ok" : "warn";
	ui.sandboxNote.textContent = contained
		? "Upstream servers run inside an OS sandbox."
		: "Warning: upstream servers run without OS containment.";
	ui.keychainValue.textContent = health.keychainBackend;
	const keychain = health.keychainBackend === "OS_KEYCHAIN";
	ui.keychainValue.dataset.state = keychain ? "ok" : "warn";
	ui.keychainNote.textContent = keychain
		? "Signing keys are held by the operating system keychain."
		: "Warning: signing keys are held in a file protected by access control lists.";
	ui.contextsValue.textContent = String(health.activeContexts);
	ui.pendingValue.textContent = String(health.pendingApprovals);
}

function badge(status: ApprovalStatus): HTMLSpanElement {
	const element = node("span", "status-badge", BADGE_LABELS[status]);
	element.dataset.status = status;
	return element;
}

function digestLine(label: string, value: string): HTMLParagraphElement {
	return node("p", "digest", `${label}: ${value}`);
}

function actionButton(
	action: "approve" | "deny",
	item: ApprovalItem,
): HTMLButtonElement {
	const button = node(
		"button",
		action === "approve" ? "btn btn-primary" : "btn btn-deny",
		action === "approve" ? "Approve" : "Deny",
	);
	button.type = "button";
	button.dataset.action = action;
	button.dataset.requestId = item.requestId;
	button.setAttribute(
		"aria-label",
		`${action === "approve" ? "Approve" : "Deny"} ${item.toolName} on ${item.serverId}`,
	);
	return button;
}

function approvalRow(item: ApprovalItem): HTMLLIElement {
	const row = node("li", "list-item");
	row.dataset.requestId = item.requestId;
	const head = node("div", "item-head");
	head.append(
		node("h3", "item-title", item.toolName),
		node("span", "item-meta", `on ${item.serverId}`),
		badge(item.status),
	);
	const preview = node("pre", "output-block", item.escapedPreview);
	preview.setAttribute("aria-label", "Escaped arguments preview");
	row.append(
		head,
		preview,
		digestLine("Arguments SHA-256", item.argumentsSha256),
		node(
			"p",
			"item-meta",
			`Request ${item.requestId}, context ${item.contextId}, created ${item.createdAtUtc}, expires ${item.expiresAtUtc}${
				item.decidedAtUtc === null ? "" : `, decided ${item.decidedAtUtc}`
			}`,
		),
	);
	if (item.status === "PENDING") {
		const actions = node("div", "actions");
		actions.append(actionButton("approve", item), actionButton("deny", item));
		row.append(actions);
	}
	return row;
}

function renderApprovals(items: readonly ApprovalItem[]): void {
	approvals.clear();
	for (const item of items) approvals.set(item.requestId, item);
	if (items.length === 0) {
		ui.approvalList.replaceChildren(emptyItem("No pending approvals"));
		return;
	}
	ui.approvalList.replaceChildren(...items.map(approvalRow));
}

function catalogRow(catalog: CatalogRow): HTMLLIElement {
	const row = node("li", "list-item");
	const head = node("div", "item-head");
	head.append(
		node("h3", "item-title", catalog.serverId),
		node("span", "item-meta", `revision ${catalog.revision}`),
	);
	const details = node("dl", "kv");
	const pairs: readonly (readonly [string, string])[] = [
		["Status", catalog.status],
		["Catalog version", String(catalog.catalogVersion)],
		["Manifest digest", catalog.manifestDigest],
		["Effective digest", catalog.effectiveDigest],
		["Received", catalog.receivedAtUtc],
		["Expires", catalog.expiresAtUtc],
	];
	for (const [term, description] of pairs) {
		details.append(
			node("dt", undefined, term),
			node("dd", undefined, description),
		);
	}
	row.append(head, details);
	return row;
}

function renderCatalogs(catalogs: readonly CatalogRow[]): void {
	if (catalogs.length === 0) {
		ui.catalogList.replaceChildren(emptyItem("No catalogs loaded"));
		return;
	}
	ui.catalogList.replaceChildren(...catalogs.map(catalogRow));
}

function resetPanels(): void {
	ui.sandboxValue.textContent = "Unknown";
	ui.sandboxValue.removeAttribute("data-state");
	ui.sandboxNote.textContent = "Connect to read status.";
	ui.keychainValue.textContent = "Unknown";
	ui.keychainValue.removeAttribute("data-state");
	ui.keychainNote.textContent = "Connect to read status.";
	ui.contextsValue.textContent = "0";
	ui.pendingValue.textContent = "0";
	renderApprovals([]);
	renderCatalogs([]);
	ui.eventStream.replaceChildren(emptyItem("No events received"));
	seenEventIds.clear();
}

/* ------------------------------------------------------------------ */
/* Event stream rows                                                   */
/* ------------------------------------------------------------------ */

function eventRow(title: string, meta: string, detail: string): HTMLLIElement {
	const row = node("li", "list-item");
	row.append(node("p", "item-title", title), node("p", "item-meta", meta));
	if (detail.length > 0) row.append(node("pre", "output-block", detail));
	return row;
}

function pushEventRow(row: HTMLLIElement): void {
	const placeholder = ui.eventStream.querySelector(".empty-state");
	if (placeholder !== null) placeholder.remove();
	ui.eventStream.prepend(row);
	while (ui.eventStream.children.length > MAX_EVENT_ROWS) {
		ui.eventStream.lastElementChild?.remove();
	}
}

function optionalText(record: Record<string, unknown>, key: string): string {
	const value = record[key];
	return typeof value === "string" || typeof value === "number"
		? String(value)
		: "none";
}

function securityEventRow(data: Record<string, unknown>): HTMLLIElement {
	const title = `Security event: ${optionalText(data, "layer")} ${optionalText(data, "decision")}`;
	const meta = [
		`at ${optionalText(data, "occurredAtUtc")}`,
		`server ${optionalText(data, "serverId")}`,
		`${optionalText(data, "method")} ${optionalText(data, "name")}`,
		`mode ${optionalText(data, "execution_mode")}`,
		`verification ${optionalText(data, "verification")}`,
	].join(", ");
	return eventRow(title, meta, optionalText(data, "reason"));
}

function decidedEventRow(data: Record<string, unknown>): HTMLLIElement {
	const title = `Approval decided: ${optionalText(data, "status")}`;
	const meta = [
		`at ${optionalText(data, "decidedAtUtc")}`,
		`tool ${optionalText(data, "toolName")}`,
		`server ${optionalText(data, "serverId")}`,
		`request ${optionalText(data, "requestId")}`,
	].join(", ");
	return eventRow(title, meta, optionalText(data, "argumentsSha256"));
}

function handleFrame(frame: SseFrame): void {
	if (frame.event !== "security_event" && frame.event !== "approval_decided") {
		return;
	}
	if (frame.id.length > 0) {
		if (seenEventIds.has(frame.id)) return;
		seenEventIds.add(frame.id);
	}
	let data: unknown;
	try {
		data = JSON.parse(frame.data);
	} catch (error) {
		setStreamStatus(
			`Stream: received an event that is not valid JSON (${describeError(error)})`,
			"error",
		);
		return;
	}
	if (!isRecord(data)) {
		setStreamStatus("Stream: received an event that is not an object", "error");
		return;
	}
	if (frame.event === "security_event") {
		pushEventRow(securityEventRow(data));
		return;
	}
	pushEventRow(decidedEventRow(data));
	runGuarded(refreshApprovals);
	runGuarded(refreshHealth);
}

/* ------------------------------------------------------------------ */
/* Data refresh                                                        */
/* ------------------------------------------------------------------ */

async function refreshHealth(): Promise<void> {
	const health = parseHealth(await apiJson("/api/healthz"));
	csrfToken = health.csrfToken;
	renderHealth(health);
}

async function refreshApprovals(): Promise<void> {
	renderApprovals(parseApprovals(await apiJson("/api/approvals")));
}

async function refreshCatalogs(): Promise<void> {
	renderCatalogs(parseCatalogs(await apiJson("/api/catalogs")));
}

function reportFailure(error: unknown): void {
	setStatus(`Error: ${describeError(error)}`, "error");
	if (error instanceof ApiError && error.status === 401) {
		endSession();
	}
}

function runGuarded(task: () => Promise<void>): void {
	task().catch(reportFailure);
}

/* ------------------------------------------------------------------ */
/* Server-sent events over fetch (EventSource cannot send Bearer)      */
/* ------------------------------------------------------------------ */

function sleep(ms: number, signal: AbortSignal): Promise<void> {
	return new Promise<void>((resolve) => {
		const finish = (): void => {
			clearTimeout(timer);
			signal.removeEventListener("abort", finish);
			resolve();
		};
		const timer = setTimeout(finish, ms);
		signal.addEventListener("abort", finish);
	});
}

function parseField(line: string): { field: string; value: string } {
	const colon = line.indexOf(":");
	if (colon === -1) return { field: line, value: "" };
	const rest = line.slice(colon + 1);
	return {
		field: line.slice(0, colon),
		value: rest.startsWith(" ") ? rest.slice(1) : rest,
	};
}

async function readStream(
	body: ReadableStream<Uint8Array>,
	signal: AbortSignal,
): Promise<void> {
	const reader = body.getReader();
	const decoder = new TextDecoder("utf-8");
	const onAbort = (): void => {
		reader.cancel().catch(reportStreamFailure);
	};
	signal.addEventListener("abort", onAbort);
	let buffer = "";
	let eventName = "message";
	let eventId = "";
	let dataLines: string[] = [];
	try {
		for (;;) {
			const { done, value } = await reader.read();
			if (done) return;
			buffer = `${buffer}${decoder.decode(value, { stream: true })}`.replace(
				/\r\n/g,
				"\n",
			);
			let newline = buffer.indexOf("\n");
			while (newline !== -1) {
				const line = buffer.slice(0, newline);
				buffer = buffer.slice(newline + 1);
				newline = buffer.indexOf("\n");
				if (line.length === 0) {
					if (dataLines.length > 0) {
						handleFrame({
							event: eventName,
							data: dataLines.join("\n"),
							id: eventId,
						});
					}
					eventName = "message";
					eventId = "";
					dataLines = [];
				} else if (!line.startsWith(":")) {
					const { field, value: fieldValue } = parseField(line);
					if (field === "event") eventName = fieldValue;
					else if (field === "data") dataLines.push(fieldValue);
					else if (field === "id") eventId = fieldValue;
					else if (field === "retry" && /^[0-9]{1,6}$/.test(fieldValue)) {
						serverRetryMs = Math.min(
							Math.max(Number(fieldValue), 1000),
							MAX_RETRY_MS,
						);
					}
				}
			}
		}
	} finally {
		signal.removeEventListener("abort", onAbort);
	}
}

function reportStreamFailure(error: unknown): void {
	setStreamStatus(`Stream: ${describeError(error)}`, "error");
}

async function openStream(
	signal: AbortSignal,
	reconnected: boolean,
): Promise<void> {
	let response: Response;
	try {
		response = await fetch("/api/events", {
			headers: { Authorization: `Bearer ${bearerToken}` },
			cache: "no-store",
			credentials: "omit",
			signal,
		});
	} catch (error) {
		if (signal.aborted) return;
		throw new ApiError(0, "UNREACHABLE", describeError(error));
	}
	if (!response.ok) throw await failureOf(response);
	if (response.body === null) {
		throw new ApiError(response.status, "NO_BODY", "event stream has no body");
	}
	setStreamStatus("Stream: connected, listening for events", "ok");
	if (reconnected) {
		runGuarded(refreshApprovals);
		runGuarded(refreshHealth);
	}
	await readStream(response.body, signal);
}

async function streamLoop(signal: AbortSignal): Promise<void> {
	let attempt = 0;
	let reconnected = false;
	setStreamStatus("Stream: connecting", "info");
	while (!signal.aborted) {
		let reason: string;
		try {
			await openStream(signal, reconnected);
			if (signal.aborted) return;
			attempt = 0;
			reason = "closed by the server";
		} catch (error) {
			if (signal.aborted) return;
			if (
				error instanceof ApiError &&
				(error.status === 401 || error.status === 403)
			) {
				setStreamStatus(`Stream stopped: ${error.message}`, "error");
				setStatus(`Error: ${error.message}`, "error");
				return;
			}
			reason = describeError(error);
		}
		attempt += 1;
		reconnected = true;
		const delay = Math.min(serverRetryMs * 2 ** (attempt - 1), MAX_RETRY_MS);
		setStreamStatus(
			`Stream disconnected (${reason}). Reconnecting in ${Math.round(delay / 1000)} s, attempt ${attempt}.`,
			"warn",
		);
		await sleep(delay, signal);
	}
}

function startStream(): void {
	stopStream();
	const controller = new AbortController();
	streamAbort = controller;
	streamLoop(controller.signal).catch(reportStreamFailure);
}

function stopStream(): void {
	if (streamAbort !== null) {
		streamAbort.abort();
		streamAbort = null;
	}
}

/* ------------------------------------------------------------------ */
/* Session                                                             */
/* ------------------------------------------------------------------ */

function endSession(): void {
	stopStream();
	bearerToken = "";
	csrfToken = "";
	connected = false;
	setStreamStatus("Stream: disconnected", "info");
	applyConnectionState();
}

async function connect(): Promise<void> {
	const entered = ui.tokenInput.value.trim();
	if (entered.length > 0) bearerToken = entered;
	if (bearerToken.length === 0) {
		setStatus("Error: enter the operator bearer token first.", "error");
		ui.tokenInput.focus();
		return;
	}
	ui.connect.disabled = true;
	setStatus("Connecting to the Control API", "info");
	try {
		await refreshHealth();
		await Promise.all([refreshApprovals(), refreshCatalogs()]);
		connected = true;
		ui.tokenInput.value = "";
		setStatus("Connected. Data loaded from the Control API.", "ok");
		startStream();
	} catch (error) {
		if (!connected) {
			bearerToken = "";
			csrfToken = "";
		}
		setStatus(`Error: ${describeError(error)}`, "error");
		if (error instanceof ApiError && error.status === 401) endSession();
	} finally {
		ui.connect.disabled = false;
		applyConnectionState();
	}
}

function disconnect(): void {
	endSession();
	resetPanels();
	setStatus("Disconnected. The bearer token was forgotten.", "info");
	ui.tokenInput.focus();
}

async function decide(
	requestId: string,
	decision: "APPROVED" | "DENIED",
): Promise<void> {
	const item = approvals.get(requestId);
	if (item === undefined) {
		setStatus(`Error: request ${requestId} is no longer listed.`, "error");
		return;
	}
	for (const button of ui.approvalList.querySelectorAll("button")) {
		button.disabled = true;
	}
	try {
		await apiJson(`/api/approvals/${encodeURIComponent(requestId)}/decide`, {
			method: "POST",
			csrf: true,
			body: JSON.stringify({
				decision,
				argumentsSha256: item.argumentsSha256,
			}),
		});
		setStatus(
			`Request ${requestId} ${decision === "APPROVED" ? "approved" : "denied"}.`,
			"ok",
		);
	} catch (error) {
		reportFailure(error);
	}
	try {
		await refreshApprovals();
		await refreshHealth();
	} catch (error) {
		reportFailure(error);
	}
}

/* ------------------------------------------------------------------ */
/* Wiring                                                              */
/* ------------------------------------------------------------------ */

ui.form.addEventListener("submit", (event) => {
	event.preventDefault();
	runGuarded(connect);
});

ui.disconnect.addEventListener("click", disconnect);

ui.approvalList.addEventListener("click", (event) => {
	const target = event.target;
	if (!(target instanceof Element)) return;
	const button = target.closest("button[data-action]");
	if (!(button instanceof HTMLButtonElement)) return;
	const requestId = button.dataset.requestId;
	const action = button.dataset.action;
	if (requestId === undefined) return;
	if (action === "approve") runGuarded(() => decide(requestId, "APPROVED"));
	else if (action === "deny") runGuarded(() => decide(requestId, "DENIED"));
});

applyConnectionState();
