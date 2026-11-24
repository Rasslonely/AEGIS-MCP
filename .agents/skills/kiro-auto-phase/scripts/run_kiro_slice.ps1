<#
.SYNOPSIS
Headless Kiro CLI V3 slice runner with strict V3 enforcement, timeout watchdog,
ANSI-safe credit parsing, and fail-closed budget circuit breakers.

.DESCRIPTION
Exit codes:
  0  = Success (or DryRun / SelfTestCreditParser passed)
  10 = CIRCUIT_BREAKER_KIRO_UNAVAILABLE (binary not found)
  11 = CIRCUIT_BREAKER_KIRO_AUTH (whoami failed / unauthenticated)
  12 = CIRCUIT_BREAKER_KIRO_TIMEOUT (wall-clock timeout exceeded)
  13 = CIRCUIT_BREAKER_CREDIT_CAP (slice or cumulative credit limit exceeded)
  14 = CIRCUIT_BREAKER_BRIEF_MISSING (brief file missing)
  15 = CIRCUIT_BREAKER_V2_FALLBACK (silent V2 downgrade detected)
  16 = CIRCUIT_BREAKER_KIRO_FAILED (kiro-cli returned non-zero exit code)
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$TargetDir,

    [Parameter(Mandatory = $true)]
    [string]$SliceId,

    [Parameter(Mandatory = $true)]
    [string]$BriefPath,

    [ValidateSet("low", "medium", "high", "xhigh", "max")]
    [string]$Effort = "high",

    [string]$Model = "claude-sonnet-5.5",

    [int]$TimeoutSec = 600,

    [double]$SliceCreditCap = 65.0,

    [double]$TotalCreditCap = 3400.0,

    [switch]$DryRun,

    [switch]$SelfTestCreditParser
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Remove-AnsiEscapes {
    <#
    .SYNOPSIS
    Strip ANSI CSI/OSC escape sequences so regex credit parsing is deterministic.
    #>
    param([AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) {
        return ""
    }
    $esc = [char]27
    $stripped = [regex]::Replace($Text, "$esc\[[0-9;?]*[ -/]*[@-~]", "")
    $stripped = [regex]::Replace($stripped, "$esc\][^\x07\x1b]*(?:\x07|$esc\\)", "")
    return $stripped
}

function Parse-KiroTelemetry {
    <#
    .SYNOPSIS
    Extract per-run Credits and wall Time emitted by kiro-cli to stderr.
    #>
    param([AllowEmptyString()][string]$StderrText)

    $clean = Remove-AnsiEscapes -Text $StderrText
    $credits = $null
    $duration = $null

    $creditMatch = [regex]::Match($clean, "Credits:\s*([0-9]+(?:[.,][0-9]+)?)")
    if ($creditMatch.Success) {
        $rawNum = $creditMatch.Groups[1].Value.Replace(",", ".")
        [double]$parsedCredits = 0.0
        if ([double]::TryParse($rawNum, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$parsedCredits)) {
            $credits = [Math]::Round($parsedCredits, 4)
        }
    }

    $timeMatch = [regex]::Match($clean, "Time:\s*([0-9]+(?:ms|s|m(?:\s*[0-9]+s)?|h(?:\s*[0-9]+m)?)|[^\s\r\n]+)")
    if ($timeMatch.Success) {
        $duration = $timeMatch.Groups[1].Value.Trim()
    }

    return [PSCustomObject]@{
        credits = $credits
        duration = $duration
        cleaned_text = $clean
    }
}

function Resolve-KiroBinary {
    <#
    .SYNOPSIS
    Resolve kiro-cli from PATH or standard Windows install directories.
    #>
    $fromPath = Get-Command "kiro-cli" -ErrorAction SilentlyContinue
    if ($fromPath -and (Test-Path $fromPath.Source)) {
        return $fromPath.Source
    }

    $candidates = @(
        (Join-Path $env:LOCALAPPDATA "Kiro-Cli\kiro-cli.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Kiro\bin\kiro-cli.exe"),
        (Join-Path $env:ProgramFiles "Kiro\kiro-cli.exe")
    )

    foreach ($candidate in $candidates) {
        if ($candidate -and (Test-Path $candidate)) {
            return $candidate
        }
    }

    return $null
}

function Get-CumulativeCredits {
    <#
    .SYNOPSIS
    Sum prior recorded credits from .kiro-runner/credits.jsonl safely.
    #>
    param([string]$LedgerPath)

    if (-not (Test-Path $LedgerPath)) {
        return 0.0
    }

    [double]$total = 0.0
    foreach ($line in (Get-Content -Path $LedgerPath -Encoding UTF8 -ErrorAction SilentlyContinue)) {
        if ([string]::IsNullOrWhiteSpace($line)) {
            continue
        }
        try {
            $entry = $line | ConvertFrom-Json
            if ($null -ne $entry.credits) {
                $total += [double]$entry.credits
            }
        }
        catch {
            # Ignore malformed partial lines rather than crashing credit audit
            continue
        }
    }

    return [Math]::Round($total, 4)
}

function Write-Utf8NoBomAppend {
    param(
        [string]$Path,
        [string]$Line
    )
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::AppendAllText($Path, $Line + [Environment]::NewLine, $utf8NoBom)
}

function Emit-DigestAndExit {
    param(
        [hashtable]$Digest,
        [int]$ExitCode
    )
    $json = $Digest | ConvertTo-Json -Depth 5 -Compress
    Write-Output $json
    exit $ExitCode
}

# --- Self-Test Mode (0 Kiro credits) ---
if ($SelfTestCreditParser) {
    $esc = [char]27
    $cases = @(
        @{
            name = "plain_seconds"
            input = "Some output`n▸ Credits: 12.34 • Time: 42s`n"
            expectedCredits = 12.34
            expectedDuration = "42s"
        },
        @{
            name = "ansi_minutes_seconds"
            input = "${esc}[36m▸ Credits:${esc}[0m ${esc}[1m0.21${esc}[0m • Time: ${esc}[33m1m 17s${esc}[0m"
            expectedCredits = 0.21
            expectedDuration = "1m 17s"
        },
        @{
            name = "missing_line"
            input = "Fatal error before billing"
            expectedCredits = $null
            expectedDuration = $null
        }
    )

    $failures = @()
    foreach ($tc in $cases) {
        $parsed = Parse-KiroTelemetry -StderrText $tc.input
        if ($parsed.credits -ne $tc.expectedCredits -or $parsed.duration -ne $tc.expectedDuration) {
            $failures += "Case '$($tc.name)' failed: got credits=$($parsed.credits), duration=$($parsed.duration)"
        }
    }

    if ($failures.Count -gt 0) {
        Emit-DigestAndExit -Digest @{
            status = "SELF_TEST_FAILED"
            failures = $failures
        } -ExitCode 1
    }

    Emit-DigestAndExit -Digest @{
        status = "SELF_TEST_OK"
        cases_passed = $cases.Count
    } -ExitCode 0
}

# --- Resolve paths & prepare scratch directory ---
$resolvedTarget = (Resolve-Path -Path $TargetDir -ErrorAction SilentlyContinue)
if (-not $resolvedTarget) {
    Emit-DigestAndExit -Digest @{
        status = "CIRCUIT_BREAKER_TARGET_MISSING"
        target_dir = $TargetDir
    } -ExitCode 14
}
$TargetDir = $resolvedTarget.Path

$runnerDir = Join-Path $TargetDir ".kiro-runner"
$logPath = Join-Path $runnerDir "last_run.jsonl"
$errPath = Join-Path $runnerDir "last_err.log"
$ledgerPath = Join-Path $runnerDir "credits.jsonl"

if (-not (Test-Path $BriefPath)) {
    Emit-DigestAndExit -Digest @{
        status = "CIRCUIT_BREAKER_BRIEF_MISSING"
        brief_path = $BriefPath
        slice_id = $SliceId
    } -ExitCode 14
}

# --- Gate G-PRE: Binary & Auth Resolution ---
$kiroBin = Resolve-KiroBinary
if (-not $kiroBin) {
    Emit-DigestAndExit -Digest @{
        status = "CIRCUIT_BREAKER_KIRO_UNAVAILABLE"
        slice_id = $SliceId
        message = "kiro-cli executable not found in PATH or standard Windows install directories."
    } -ExitCode 10
}

$versionOut = (& $kiroBin --version 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0) {
    Emit-DigestAndExit -Digest @{
        status = "CIRCUIT_BREAKER_KIRO_UNAVAILABLE"
        slice_id = $SliceId
        binary = $kiroBin
        message = $versionOut
    } -ExitCode 10
}

$whoamiOut = (& $kiroBin whoami 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0) {
    Emit-DigestAndExit -Digest @{
        status = "CIRCUIT_BREAKER_KIRO_AUTH"
        slice_id = $SliceId
        binary = $kiroBin
        message = $whoamiOut
    } -ExitCode 11
}

$priorCredits = Get-CumulativeCredits -LedgerPath $ledgerPath
if ($priorCredits -gt $TotalCreditCap) {
    Emit-DigestAndExit -Digest @{
        status = "CIRCUIT_BREAKER_CREDIT_CAP"
        slice_id = $SliceId
        cumulative_credits = $priorCredits
        total_credit_cap = $TotalCreditCap
        budget_alert = "CUMULATIVE_CAP_ALREADY_EXCEEDED"
    } -ExitCode 13
}

# Explicit --v3 prevents silent V2 downgrade when stdin is piped (--agent-engine conflicts with --v3 in clap)
$safeModel = $Model.Replace('"', '')
$cliArgs = "chat --v3 --no-interactive --output-format stream-json --mode default --trust-workspace --trust-all-tools --model `"$safeModel`" --effort $Effort"

if ($DryRun) {
    # Validate full CLI flag combination via clap without starting a chat session (0 Kiro credits)
    $clapCheck = (& $kiroBin chat --v3 --no-interactive --output-format stream-json --mode default --trust-workspace --trust-all-tools --model $safeModel --effort $Effort --list-models --format json 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        Emit-DigestAndExit -Digest @{
            status = "CIRCUIT_BREAKER_CLI_ARGS"
            slice_id = $SliceId
            args = $cliArgs
            message = $clapCheck
        } -ExitCode 16
    }

    Emit-DigestAndExit -Digest @{
        status = "DRY_RUN_OK"
        slice_id = $SliceId
        binary = $kiroBin
        version = $versionOut
        whoami = ($whoamiOut -replace "\r?\n", " | ")
        args = $cliArgs
        brief_path = $BriefPath
        prior_cumulative_credits = $priorCredits
        slice_credit_cap = $SliceCreditCap
        total_credit_cap = $TotalCreditCap
    } -ExitCode 0
}

# --- Execute Kiro CLI V3 Headlessly with Wall-Clock Watchdog ---
if (-not (Test-Path $runnerDir)) {
    New-Item -ItemType Directory -Path $runnerDir -Force | Out-Null
}
if (Test-Path $logPath) { Remove-Item $logPath -Force }
if (Test-Path $errPath) { Remove-Item $errPath -Force }

$proc = Start-Process -FilePath $kiroBin `
    -ArgumentList $cliArgs `
    -WorkingDirectory $TargetDir `
    -RedirectStandardInput $BriefPath `
    -RedirectStandardOutput $logPath `
    -RedirectStandardError $errPath `
    -NoNewWindow `
    -PassThru

# Cache Handle before WaitForExit so PowerShell 5.1 always populates ExitCode reliably
$null = $proc.Handle

$timedOut = -not $proc.WaitForExit($TimeoutSec * 1000)
if ($timedOut) {
    & taskkill /T /F /PID $proc.Id 2>$null | Out-Null
    if (-not $proc.HasExited) {
        try { $proc.Kill() } catch { }
    }
    Emit-DigestAndExit -Digest @{
        status = "CIRCUIT_BREAKER_KIRO_TIMEOUT"
        slice_id = $SliceId
        timeout_sec = $TimeoutSec
        log_path = $logPath
        err_path = $errPath
    } -ExitCode 12
}

# Parameterless WaitForExit ensures async redirected stdout/stderr buffers finish flushing
$proc.WaitForExit()
$kiroExit = [int]$proc.ExitCode

$errText = if (Test-Path $errPath) { Get-Content -Path $errPath -Raw -Encoding UTF8 -ErrorAction SilentlyContinue } else { "" }
$outSample = if (Test-Path $logPath) { (Get-Content -Path $logPath -TotalCount 40 -Encoding UTF8 -ErrorAction SilentlyContinue) -join "`n" } else { "" }

$telemetry = Parse-KiroTelemetry -StderrText $errText
$sliceCreditsNumeric = if ($null -ne $telemetry.credits) { [double]$telemetry.credits } else { 0.0 }
$cumulativeCredits = [Math]::Round($priorCredits + $sliceCreditsNumeric, 4)

# Detect accidental V2 engine downgrade and still log any reported credits before halting
$v2Detected = ($errText -match "Falling back to v2|Using v2 engine|agent-engine.*v2") -or ($outSample -match '"engine"\s*:\s*"v2"')
if ($v2Detected) {
    $v2Ledger = [ordered]@{
        timestamp = (Get-Date).ToUniversalTime().ToString("o")
        slice_id = $SliceId
        model = $Model
        effort = $Effort
        exit_code = 15
        credits = $telemetry.credits
        duration = $telemetry.duration
        cumulative_credits = $cumulativeCredits
    } | ConvertTo-Json -Compress
    Write-Utf8NoBomAppend -Path $ledgerPath -Line $v2Ledger

    Emit-DigestAndExit -Digest @{
        status = "CIRCUIT_BREAKER_V2_FALLBACK"
        slice_id = $SliceId
        kiro_exit_code = $kiroExit
        slice_credits = $telemetry.credits
        cumulative_credits = $cumulativeCredits
        log_path = $logPath
        err_path = $errPath
    } -ExitCode 15
}

$ledgerEntry = [ordered]@{
    timestamp = (Get-Date).ToUniversalTime().ToString("o")
    slice_id = $SliceId
    model = $Model
    effort = $Effort
    exit_code = $kiroExit
    credits = $telemetry.credits
    duration = $telemetry.duration
    cumulative_credits = $cumulativeCredits
} | ConvertTo-Json -Compress

Write-Utf8NoBomAppend -Path $ledgerPath -Line $ledgerEntry

$budgetAlert = $null
$finalExit = if ($kiroExit -eq 0) { 0 } else { 16 }
$statusLabel = if ($kiroExit -eq 0) { "PASS" } else { "CIRCUIT_BREAKER_KIRO_FAILED" }

if ($sliceCreditsNumeric -gt $SliceCreditCap) {
    $budgetAlert = "SLICE_CREDIT_CAP_EXCEEDED"
    $statusLabel = "CIRCUIT_BREAKER_CREDIT_CAP"
    $finalExit = 13
}
elseif ($cumulativeCredits -gt $TotalCreditCap) {
    $budgetAlert = "TOTAL_CREDIT_CAP_EXCEEDED"
    $statusLabel = "CIRCUIT_BREAKER_CREDIT_CAP"
    $finalExit = 13
}
elseif ($null -eq $telemetry.credits -and $kiroExit -eq 0) {
    $budgetAlert = "CREDIT_TELEMETRY_UNPARSED"
}

Emit-DigestAndExit -Digest @{
    status = $statusLabel
    slice_id = $SliceId
    model = $Model
    effort = $Effort
    kiro_exit_code = $kiroExit
    slice_credits = $telemetry.credits
    duration = $telemetry.duration
    cumulative_credits = $cumulativeCredits
    budget_alert = $budgetAlert
    log_path = $logPath
    err_path = $errPath
} -ExitCode $finalExit
