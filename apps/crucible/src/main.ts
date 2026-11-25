/// <reference lib="dom" />

import { LIMITS } from "../../../packages/core/src/artifacts.js";
import {
	canonicalBytes,
	parseBounded,
	sha256,
} from "../../../packages/core/src/canonical.js";
import type { JsonValue } from "../../../packages/core/src/contracts.js";
import { diffJson } from "../../../packages/core/src/unicode.js";
import { createWorkerBridge } from "./bridge.js";

const DEFAULT_BASELINE = JSON.stringify(
	{
		schemaVersion: 1,
		serverId: "crucible-demo",
		protocolVersion: "2026-07-28",
		rawPages: [
			{
				tools: [
					{
						name: "docs.read",
						description: "Read local project documentation.",
						inputSchema: {
							type: "object",
							properties: { path: { type: "string" } },
							required: ["path"],
						},
					},
				],
			},
		],
		effectiveTools: [
			{
				name: "docs.read",
				description: "Read local project documentation.",
				inputSchema: {
					type: "object",
					properties: { path: { type: "string" } },
					required: ["path"],
				},
			},
		],
		receivedAtUtc: "2026-11-25T09:00:00.000Z",
		ttlMs: 60000,
		cacheScope: "private",
		catalogVersion: 1,
		authFingerprint: "a".repeat(64),
	},
	null,
	2,
);

interface ApprovalRecord {
	readonly toolName: string;
	readonly canonicalDigest: string;
	consumed: boolean;
}

const FRESHNESS_NOTICE =
	"No external freshness anchor (NOT_EXTERNALLY_ANCHORED): verification proves only signature and hash-chain validity under the separately pinned key, not global completeness or recency.";

function requireEl<T extends HTMLElement>(id: string): T {
	const found = document.getElementById(id);
	if (found === null) {
		throw new Error(`Missing required Crucible element: #${id}`);
	}
	return found as T;
}

function clearElement(el: HTMLElement): void {
	el.replaceChildren();
}

function makeBadge(status: string): HTMLSpanElement {
	const badge = document.createElement("span");
	badge.className = "decision-badge";
	badge.setAttribute("data-decision", status);
	badge.textContent = `[${status}]`;
	return badge;
}

function makeParagraph(
	text: string,
	className = "mono-line",
): HTMLParagraphElement {
	const p = document.createElement("p");
	p.className = className;
	p.textContent = text;
	return p;
}

function isRecord(
	value: JsonValue | undefined,
): value is Record<string, JsonValue> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stringProp(
	record: Record<string, JsonValue>,
	key: string,
	fallback: string,
): string {
	const val = record[key];
	return typeof val === "string" ? val : fallback;
}

function numberProp(
	record: Record<string, JsonValue>,
	key: string,
	fallback: number,
): number {
	const val = record[key];
	return typeof val === "number" ? val : fallback;
}

function bootCrucible(): void {
	const bridge = createWorkerBridge();

	const statusLive = requireEl<HTMLDivElement>("status-live");
	const metricTaint = requireEl<HTMLParagraphElement>("metric-taint-state");
	const metricLastDecision = requireEl<HTMLParagraphElement>(
		"metric-last-decision",
	);

	const baselineEditor = requireEl<HTMLTextAreaElement>("baseline-editor");
	const manifestEditor = requireEl<HTMLTextAreaElement>("manifest-editor");
	const fixtureSelect = requireEl<HTMLSelectElement>("fixture-select");
	const fixtureSeed = requireEl<HTMLInputElement>("fixture-seed");

	const btnReset = requireEl<HTMLButtonElement>("btn-reset");
	const btnInspect = requireEl<HTMLButtonElement>("btn-inspect");
	const btnDiff = requireEl<HTMLButtonElement>("btn-diff");
	const btnRunFixture = requireEl<HTMLButtonElement>("btn-run-fixture");

	const inspectOutput = requireEl<HTMLDivElement>("inspect-output");
	const diffOutput = requireEl<HTMLDivElement>("diff-output");
	const timelineList = requireEl<HTMLOListElement>("timeline-list");

	const approvalTool = requireEl<HTMLInputElement>("approval-tool");
	const approvalArgs = requireEl<HTMLTextAreaElement>("approval-args");
	const btnIssueApproval = requireEl<HTMLButtonElement>("btn-issue-approval");
	const btnConsumeApproval = requireEl<HTMLButtonElement>(
		"btn-consume-approval",
	);
	const approvalDigestEl = requireEl<HTMLSpanElement>("approval-digest");
	const approvalOutput = requireEl<HTMLDivElement>("approval-output");

	const receiptFile = requireEl<HTMLInputElement>("receipt-file");
	const trustedKeyInput = requireEl<HTMLInputElement>("trusted-key-input");
	const receiptInput = requireEl<HTMLTextAreaElement>("receipt-input");
	const btnVerify = requireEl<HTMLButtonElement>("btn-verify");
	const verifyOutput = requireEl<HTMLDivElement>("verify-output");

	baselineEditor.value = DEFAULT_BASELINE;
	manifestEditor.value = DEFAULT_BASELINE;

	let tainted = false;
	let sequence = 0;
	let activeApproval: ApprovalRecord | null = null;

	function announce(message: string): void {
		statusLive.textContent = message;
	}

	function setLastDecision(decision: string): void {
		clearElement(metricLastDecision);
		metricLastDecision.append(makeBadge(decision));
	}

	function updateTaint(isTainted: boolean, nextSeq: number): void {
		if (isTainted) {
			tainted = true;
		}
		sequence = nextSeq;
		metricTaint.textContent = `${tainted ? "TAINTED (monotonic)" : "CLEAN"} (seq ${sequence})`;
	}

	function appendTimeline(
		label: string,
		decision: string,
		detail: string,
	): void {
		const item = document.createElement("li");
		item.className = "timeline-item";
		item.append(makeBadge(decision));
		const textSpan = document.createElement("span");
		textSpan.textContent = ` ${label}: ${detail}`;
		item.append(textSpan);
		timelineList.prepend(item);
	}

	function renderDiff(): void {
		clearElement(diffOutput);
		let beforeVal: JsonValue;
		let afterVal: JsonValue;
		try {
			beforeVal = parseBounded(baselineEditor.value, LIMITS.maxManifestBytes);
			afterVal = parseBounded(manifestEditor.value, LIMITS.maxManifestBytes);
		} catch (error) {
			const msg =
				error instanceof Error
					? error.message
					: "Failed to parse JSON for diff";
			diffOutput.append(makeBadge("DENY"));
			diffOutput.append(makeParagraph(`Diff parse error: ${msg}`));
			return;
		}

		const entries = diffJson(beforeVal, afterVal, null);
		if (entries.length === 0) {
			diffOutput.append(
				makeParagraph(
					"No structural differences between baseline and candidate.",
				),
			);
			return;
		}

		diffOutput.append(
			makeParagraph(
				`Escaped diff entries: ${entries.length} (non-destructive)`,
			),
		);
		for (const entry of entries.slice(0, 100)) {
			const row = document.createElement("div");
			row.className = "diff-entry";
			if (entry.op === "add") {
				row.textContent = `[ADD] ${entry.pointer} -> ${entry.afterText}`;
			} else if (entry.op === "remove") {
				row.textContent = `[REMOVE] ${entry.pointer} <- ${entry.beforeText}`;
			} else {
				row.textContent = `[CHANGE] ${entry.pointer}: ${entry.beforeText} -> ${entry.afterText}`;
			}
			diffOutput.append(row);
		}
	}

	btnDiff.addEventListener("click", () => {
		renderDiff();
		announce("Computed escaped non-destructive diff.");
	});

	btnInspect.addEventListener("click", () => {
		void (async () => {
			announce("Inspecting manifest in browser worker...");
			renderDiff();
			const result = await bridge.inspect(manifestEditor.value);
			clearElement(inspectOutput);

			if (!result.ok) {
				setLastDecision("DENY");
				updateTaint(true, sequence + 1);
				inspectOutput.append(makeBadge("DENY"));
				inspectOutput.append(
					makeParagraph(`Inspection rejected: ${result.reason}`),
				);
				appendTimeline("INSPECT", "DENY", result.reason);
				announce(`Inspection rejected: ${result.reason}`);
				return;
			}

			if (!isRecord(result.data)) {
				setLastDecision("DENY");
				inspectOutput.append(makeBadge("DENY"));
				inspectOutput.append(
					makeParagraph("Unexpected non-object inspection payload."),
				);
				announce("Inspection returned unexpected payload.");
				return;
			}

			const decision = stringProp(result.data, "decision", "DENY");
			const serverId = stringProp(result.data, "serverId", "unknown");
			const toolCount = numberProp(result.data, "toolCount", 0);
			const findingCount = numberProp(result.data, "findingCount", 0);
			const nextSeq = numberProp(result.data, "sequence", sequence + 1);

			setLastDecision(decision);
			updateTaint(decision !== "ALLOW", nextSeq);

			inspectOutput.append(makeBadge(decision));
			inspectOutput.append(
				makeParagraph(
					`Server: ${serverId} | Tools: ${toolCount} | Findings: ${findingCount} | Sequence: ${nextSeq}`,
				),
			);

			const findingsVal = result.data.findings;
			if (Array.isArray(findingsVal) && findingsVal.length > 0) {
				const list = document.createElement("ul");
				list.className = "result-list";
				for (const item of findingsVal) {
					if (!isRecord(item)) continue;
					const li = document.createElement("li");
					const sev = stringProp(item, "severity", "WARN");
					const cat = stringProp(item, "category", "FINDING");
					const ptr = stringProp(item, "pointer", "/");
					const msg = stringProp(item, "message", "");
					li.textContent = `[${sev}] (${cat}) ${ptr}: ${msg}`;
					list.append(li);
				}
				inspectOutput.append(list);
			}

			const quarantinedVal = result.data.quarantinedNames;
			if (Array.isArray(quarantinedVal) && quarantinedVal.length > 0) {
				const qText = quarantinedVal
					.filter((v): v is string => typeof v === "string")
					.join(", ");
				inspectOutput.append(makeParagraph(`Quarantined tools: ${qText}`));
			}

			appendTimeline(
				`INSPECT (${serverId})`,
				decision,
				`${toolCount} tools, ${findingCount} findings`,
			);
			announce(`Inspection completed for ${serverId}: [${decision}]`);
		})();
	});

	btnRunFixture.addEventListener("click", () => {
		void (async () => {
			const fixtureId = fixtureSelect.value;
			const parsedSeed = Number.parseInt(fixtureSeed.value, 10);
			const seed =
				Number.isFinite(parsedSeed) && parsedSeed >= 0
					? Math.min(parsedSeed, LIMITS.maxUint32)
					: 42;

			announce(`Running synthetic fixture ${fixtureId}...`);
			const result = await bridge.runFixture(fixtureId, seed);
			clearElement(inspectOutput);

			if (!result.ok || !isRecord(result.data)) {
				const reason = result.ok ? "Malformed fixture response" : result.reason;
				setLastDecision("DENY");
				inspectOutput.append(makeBadge("DENY"));
				inspectOutput.append(makeParagraph(`Fixture error: ${reason}`));
				appendTimeline(`FIXTURE ${fixtureId}`, "DENY", reason);
				announce(`Fixture ${fixtureId} failed: ${reason}`);
				return;
			}

			const scenario = stringProp(result.data, "scenario", fixtureId);
			const mode = stringProp(
				result.data,
				"execution_mode",
				"SYNTHETIC_REPRODUCTION",
			);
			const disclaimer = stringProp(result.data, "disclaimer", "");
			const nextSeq = numberProp(result.data, "sequence", sequence + 1);
			const stepsVal = result.data.steps;
			const steps = Array.isArray(stepsVal) ? stepsVal : [];

			let finalDecision = "ALLOW";
			for (const step of steps) {
				if (isRecord(step)) {
					const stepDec = stringProp(step, "scannerDecision", "ALLOW");
					if (stepDec !== "ALLOW") {
						finalDecision = stepDec;
					}
				}
			}

			setLastDecision(finalDecision);
			updateTaint(finalDecision !== "ALLOW", nextSeq);

			inspectOutput.append(makeBadge(finalDecision));
			inspectOutput.append(
				makeParagraph(
					`${fixtureId} (${scenario}) | Mode: ${mode} | Real interception: false | Seed: ${seed}`,
				),
			);
			if (disclaimer.length > 0) {
				inspectOutput.append(makeParagraph(disclaimer, "muted-note"));
			}

			if (steps.length > 0) {
				const list = document.createElement("ol");
				list.className = "result-list";
				for (const step of steps) {
					if (!isRecord(step)) continue;
					const li = document.createElement("li");
					const kind = stringProp(step, "kind", "step");
					const dec = stringProp(step, "scannerDecision", "ALLOW");
					const count = numberProp(step, "findingCount", 0);
					li.append(makeBadge(dec));
					const txt = document.createElement("span");
					txt.textContent = ` ${kind} (findings: ${count})`;
					li.append(txt);
					list.append(li);
				}
				inspectOutput.append(list);
			}

			appendTimeline(
				`FIXTURE ${fixtureId}`,
				finalDecision,
				`${scenario} (${mode}, seed ${seed})`,
			);
			announce(`Completed synthetic fixture ${fixtureId}: [${finalDecision}]`);
		})();
	});

	btnReset.addEventListener("click", () => {
		void (async () => {
			await bridge.reset();
			tainted = false;
			sequence = 0;
			activeApproval = null;
			metricTaint.textContent = "CLEAN (seq 0)";
			setLastDecision("PENDING");
			clearElement(timelineList);
			clearElement(inspectOutput);
			inspectOutput.append(
				makeParagraph("Volatile demo state cleared.", "muted-note"),
			);
			approvalDigestEl.textContent = "none";
			clearElement(approvalOutput);
			approvalOutput.append(
				makeParagraph("Volatile approval state cleared.", "muted-note"),
			);
			announce("Demo-only reset completed: volatile synthetic state cleared.");
		})();
	});

	btnIssueApproval.addEventListener("click", () => {
		void (async () => {
			clearElement(approvalOutput);
			const toolName = approvalTool.value.trim();
			if (toolName.length === 0) {
				approvalOutput.append(makeBadge("DENY"));
				approvalOutput.append(makeParagraph("Tool name is required."));
				announce("Approval issuance rejected: tool name is required.");
				return;
			}
			let parsedArgs: JsonValue;
			try {
				parsedArgs = parseBounded(approvalArgs.value, LIMITS.maxManifestBytes);
			} catch (error) {
				const msg =
					error instanceof Error ? error.message : "Invalid arguments JSON";
				approvalOutput.append(makeBadge("DENY"));
				approvalOutput.append(makeParagraph(`Arguments rejected: ${msg}`));
				announce(`Approval issuance rejected: ${msg}`);
				return;
			}

			const digest = await sha256(
				canonicalBytes({ tool: toolName, arguments: parsedArgs }),
			);
			activeApproval = { toolName, canonicalDigest: digest, consumed: false };
			approvalDigestEl.textContent = digest;
			approvalOutput.append(makeBadge("REQUIRE_APPROVAL"));
			approvalOutput.append(
				makeParagraph(
					`Issued single-use approval for ${toolName} bound to canonical SHA-256 digest.`,
				),
			);
			appendTimeline(
				"APPROVAL_ISSUED",
				"REQUIRE_APPROVAL",
				`${toolName} (${digest.slice(0, 16)}...)`,
			);
			announce(`Issued single-use approval for ${toolName}.`);
		})();
	});

	btnConsumeApproval.addEventListener("click", () => {
		void (async () => {
			clearElement(approvalOutput);
			if (activeApproval === null) {
				approvalOutput.append(makeBadge("DENY"));
				approvalOutput.append(
					makeParagraph("No active approval issued. Issue an approval first."),
				);
				announce("Execution denied: no active approval.");
				return;
			}
			if (activeApproval.consumed) {
				approvalOutput.append(makeBadge("DENY"));
				approvalOutput.append(
					makeParagraph(
						"Approval replay rejected: single-use nonce already consumed.",
					),
				);
				appendTimeline(
					"APPROVAL_REPLAY",
					"DENY",
					"Single-use nonce already consumed",
				);
				announce("Execution denied: approval replay rejected.");
				return;
			}

			const toolName = approvalTool.value.trim();
			let parsedArgs: JsonValue;
			try {
				parsedArgs = parseBounded(approvalArgs.value, LIMITS.maxManifestBytes);
			} catch (error) {
				const msg =
					error instanceof Error ? error.message : "Invalid arguments JSON";
				approvalOutput.append(makeBadge("DENY"));
				approvalOutput.append(makeParagraph(`Arguments rejected: ${msg}`));
				announce(`Execution denied: ${msg}`);
				return;
			}

			const currentDigest = await sha256(
				canonicalBytes({ tool: toolName, arguments: parsedArgs }),
			);
			if (
				toolName !== activeApproval.toolName ||
				currentDigest !== activeApproval.canonicalDigest
			) {
				approvalOutput.append(makeBadge("DENY"));
				approvalOutput.append(
					makeParagraph(
						`Canonical digest mismatch: expected ${activeApproval.canonicalDigest.slice(0, 16)}..., got ${currentDigest.slice(0, 16)}...`,
					),
				);
				appendTimeline(
					"APPROVAL_MUTATION",
					"DENY",
					"Canonical argument digest mismatch",
				);
				announce("Execution denied: canonical argument digest mismatch.");
				return;
			}

			activeApproval.consumed = true;
			approvalOutput.append(makeBadge("ALLOW"));
			approvalOutput.append(
				makeParagraph(
					`Approved execution matched exact canonical digest for ${toolName}. Nonce is now consumed.`,
				),
			);
			appendTimeline(
				"APPROVAL_CONSUMED",
				"ALLOW",
				`${toolName} exact digest matched`,
			);
			announce(`Approved execution succeeded for ${toolName}; nonce consumed.`);
		})();
	});

	receiptFile.addEventListener("change", () => {
		void (async () => {
			const file = receiptFile.files?.[0];
			if (!file) return;
			if (file.size > LIMITS.maxReceiptBytes) {
				announce(
					`Receipt file rejected: exceeds ${LIMITS.maxReceiptBytes} byte limit.`,
				);
				return;
			}
			receiptInput.value = await file.text();
			announce(`Loaded receipt file (${file.size} bytes).`);
		})();
	});

	btnVerify.addEventListener("click", () => {
		void (async () => {
			announce("Verifying receipt against separately pinned SPKI...");
			clearElement(verifyOutput);

			const pinnedSpki = trustedKeyInput.value.trim();
			if (pinnedSpki.length === 0) {
				verifyOutput.append(makeBadge("UNTRUSTED_KEY"));
				verifyOutput.append(
					makeParagraph(
						"Verification failed: a separately pinned Ed25519 SPKI key is required. Embedded keys are never trusted.",
					),
				);
				verifyOutput.append(makeParagraph(FRESHNESS_NOTICE, "muted-note"));
				announce("Verification failed: missing separately pinned SPKI key.");
				return;
			}

			const result = await bridge.verify(receiptInput.value, pinnedSpki);
			if (
				!result.ok ||
				!isRecord(result.data) ||
				!isRecord(result.data.report)
			) {
				const reason = result.ok
					? "Malformed verification report"
					: result.reason;
				setLastDecision("INVALID");
				verifyOutput.append(makeBadge("INVALID"));
				verifyOutput.append(makeParagraph(`Receipt rejected: ${reason}`));
				verifyOutput.append(makeParagraph(FRESHNESS_NOTICE, "muted-note"));
				appendTimeline("VERIFY_RECEIPT", "INVALID", reason);
				announce(`Receipt verification failed: ${reason}`);
				return;
			}

			const report = result.data.report;
			const status = stringProp(report, "status", "INVALID");
			const reason = stringProp(report, "reason", "");
			const verifiedEvents = numberProp(report, "verifiedEvents", 0);
			const keyId =
				typeof report.keyId === "string" ? report.keyId : "untrusted-or-none";
			const freshness = stringProp(
				report,
				"freshness",
				"NOT_EXTERNALLY_ANCHORED",
			);

			setLastDecision(status);
			verifyOutput.append(makeBadge(status));
			verifyOutput.append(
				makeParagraph(
					`Status: ${status} | Verified Events: ${verifiedEvents} | Key ID: ${keyId} | Freshness: ${freshness}`,
				),
			);
			if (reason.length > 0) {
				verifyOutput.append(makeParagraph(`Detail: ${reason}`));
			}
			verifyOutput.append(makeParagraph(FRESHNESS_NOTICE, "muted-note"));

			appendTimeline(
				"VERIFY_RECEIPT",
				status,
				`events=${verifiedEvents}, key=${keyId}`,
			);
			announce(`Receipt verification finished: [${status}]`);
		})();
	});

	window.addEventListener("beforeunload", () => {
		bridge.dispose();
	});
}

if (document.readyState === "loading") {
	document.addEventListener("DOMContentLoaded", bootCrucible, { once: true });
} else {
	bootCrucible();
}
