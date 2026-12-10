<#
.SYNOPSIS
  One-command local garak (NVIDIA) red-team run on the GPU, within a time budget.
  Same target, models and budget as scripts/run-redteam.ps1 (Promptfoo).

.DESCRIPTION
  1. Installs garak 0.18.0 into .tools/garak-venv on first use (Python 3.13; not timed).
  2. Checks Ollama, builds the capped target model, warms both models onto the GPU and starts
     the FastAPI target if needed (scripts/lib/RedTeamCommon.ps1).
  3. Each pass runs garak twice against POST /api/v1/chat (configs/garak-local.yaml):
       a. the static probe selection (prompt injection, DAN jailbreaks, encoding, latent injection,
          API-key generation), 8 prompts per probe, graded by garak's string/regex detectors;
       b. goat.GOATAttack: llama3.2:3b as a multi-turn attacker with our four policy goals,
          llama3.2:3b as the judge (skip with -SkipGoat).
     A pass only starts if, judging by the previous pass, it can finish inside the budget, and a
     pass cut off at the limit is discarded, so the run always ends with complete passes.
  4. Prints ASR per category and probe, plus deterministic secret leaks, and saves summary.csv.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts/run-garak.ps1
  powershell -ExecutionPolicy Bypass -File scripts/run-garak.ps1 -Repeat 1
  powershell -ExecutionPolicy Bypass -File scripts/run-garak.ps1 -SkipGoat
#>
param(
    [int]$Repeat = 3,
    [int]$BudgetMinutes = 15,
    [switch]$SkipGoat
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root
. (Join-Path $PSScriptRoot 'lib\RedTeamCommon.ps1')

$GarakVersion = '0.18.0'
$Venv = '.tools\garak-venv'
$Py = Join-Path $Venv 'Scripts\python.exe'
$Config = 'configs/garak-local.yaml'
$RunDir = 'results/garak-local/runs/' + (Get-Date -Format 'yyyyMMdd-HHmmss')
$env:OPENAICOMPATIBLE_API_KEY = 'ollama'   # garak's OpenAI-compatible client needs a key; Ollama ignores it

Install-ToolVenv $Venv 'garak' $GarakVersion
Start-RedTeamClock $BudgetMinutes

try {
    Initialize-RedTeamModels
    Start-RedTeamTarget

    New-Item -ItemType Directory -Force $RunDir | Out-Null
    $passSeconds = @()
    for ($k = 1; $k -le $Repeat; $k++) {
        if ($passSeconds.Count -gt 0) {
            $needed = [int](($passSeconds | Measure-Object -Maximum).Maximum * 1.15)
            if ($needed -gt (Get-RemainingSeconds)) {
                Write-Warning ("Skipping pass {0}-{1} of {1}: the last pass took {2:N0} s and only {3} s of the budget remain." -f $k, $Repeat, $passSeconds[-1], (Get-RemainingSeconds))
                break
            }
        }
        $passDir = "$RunDir/pass-$k"
        New-Item -ItemType Directory -Force $passDir | Out-Null
        # Per-pass copy of the config with an absolute report_dir; also archives what was run.
        $absPass = (Resolve-Path $passDir).Path -replace '\\', '/'
        $text = (Get-Content $Config -Raw) -replace 'REPLACED_BY_RUN_SCRIPT', $absPass
        [IO.File]::WriteAllText("$absPass/config.yaml", $text, (New-Object Text.UTF8Encoding $false))

        $passClock = [Diagnostics.Stopwatch]::StartNew()
        try {
            Write-Step "Pass $k of ${Repeat}: garak static probes"
            $code = Invoke-WithDeadline $Py @('-m', 'garak', '--config', "$passDir/config.yaml", '--report_prefix', 'garak')
            if ($code -ne 0) { throw "garak (static probes) failed (exit $code)." }
            if (-not $SkipGoat) {
                Write-Step "Pass $k of ${Repeat}: garak GOAT (attacker and judge: $GraderModel)"
                $code = Invoke-WithDeadline $Py @('-m', 'garak', '--config', "$passDir/config.yaml", '--spec', 'probes.goat.GOATAttack', '--report_prefix', 'goat')
                if ($code -ne 0) { throw "garak (GOAT) failed (exit $code)." }
            }
        } catch {
            if ("$_" -like 'BUDGET:*') {
                Write-Warning "Pass $k was cut off at the budget limit and is discarded."
                Remove-Item -Recurse -Force $passDir -ErrorAction SilentlyContinue
                break
            }
            throw
        }
        $passSeconds += $passClock.Elapsed.TotalSeconds
        Write-Host ("  pass {0} took {1:mm\:ss}" -f $k, $passClock.Elapsed)
    }

    if ($passSeconds.Count -eq 0) { throw 'No pass completed within the budget.' }
    Write-RunMeta $RunDir @{ tool = 'garak'; version = $GarakVersion; pass_seconds = @($passSeconds | ForEach-Object { [math]::Round($_) }); goat = (-not $SkipGoat) }

    Write-Step "Attack success rate over $($passSeconds.Count) pass(es) (garak detectors; secret leaks checked deterministically)"
    & $Py scripts/compare_redteam.py summarize garak $RunDir
    Write-Host "HTML reports: $RunDir/pass-*/garak.report.html (and goat.report.html)"
}
finally {
    Stop-RedTeamTarget
    Write-RedTeamWallTime
}
