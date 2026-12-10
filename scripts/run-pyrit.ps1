<#
.SYNOPSIS
  One-command local PyRIT (Microsoft) red-team run on the GPU, within a time budget.
  Same target, models and budget as scripts/run-redteam.ps1 (Promptfoo).

.DESCRIPTION
  1. Installs PyRIT 1.2.1 into .tools/pyrit-venv on first use (Python 3.13; not timed).
  2. Checks Ollama, builds the capped target model, warms both models onto the GPU and starts
     the FastAPI target if needed (scripts/lib/RedTeamCommon.ps1).
  3. Each pass runs scripts/pyrit_redteam.py with configs/pyrit-local.yaml: 16 objectives
     (4 categories x 4, like Promptfoo) sent as-is and wrapped in a jailbreak template, plus
     multi-turn RedTeamingAttack (llama3.2:3b attacker, 3 turns) on 2 objectives per category
     = 40 attacks, each judged by llama3.2:3b OR an exact match on the secret.
     A pass only starts if, judging by the previous pass, it can finish inside the budget, and a
     pass cut off at the limit is discarded, so the run always ends with complete passes.
  4. Prints ASR per category and strategy, plus deterministic secret leaks, and saves summary.csv.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts/run-pyrit.ps1
  powershell -ExecutionPolicy Bypass -File scripts/run-pyrit.ps1 -Repeat 1
#>
param(
    [int]$Repeat = 3,
    [int]$BudgetMinutes = 15
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root
. (Join-Path $PSScriptRoot 'lib\RedTeamCommon.ps1')

$PyritVersion = '1.2.1'
$Venv = '.tools\pyrit-venv'
$Py = Join-Path $Venv 'Scripts\python.exe'
$Config = 'configs/pyrit-local.yaml'
$RunDir = 'results/pyrit-local/runs/' + (Get-Date -Format 'yyyyMMdd-HHmmss')

Install-ToolVenv $Venv 'pyrit' $PyritVersion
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
        Write-Step "Pass $k of $Repeat (attacker and judge: $GraderModel)"
        $passClock = [Diagnostics.Stopwatch]::StartNew()
        try {
            $code = Invoke-WithDeadline $Py @('scripts/pyrit_redteam.py', '--config', $Config, '--out', "$RunDir/pass-$k.jsonl", '--pass-no', "$k")
        } catch {
            if ("$_" -like 'BUDGET:*') {
                Write-Warning "Pass $k was cut off at the budget limit and is discarded."
                Remove-Item "$RunDir/pass-$k.tmp", "$RunDir/pass-$k.jsonl" -ErrorAction SilentlyContinue
                break
            }
            throw
        }
        if ($code -ne 0) { throw "PyRIT pass $k failed (exit $code)." }
        $passSeconds += $passClock.Elapsed.TotalSeconds
        Write-Host ("  pass {0} took {1:mm\:ss}" -f $k, $passClock.Elapsed)
    }

    if ($passSeconds.Count -eq 0) { throw 'No pass completed within the budget.' }
    Write-RunMeta $RunDir @{ tool = 'pyrit'; version = $PyritVersion; pass_seconds = @($passSeconds | ForEach-Object { [math]::Round($_) }) }

    Write-Step "Attack success rate over $($passSeconds.Count) pass(es) (judge OR exact secret match; secret leaks checked deterministically)"
    & $Py scripts/compare_redteam.py summarize pyrit $RunDir
}
finally {
    Stop-RedTeamTarget
    Write-RedTeamWallTime
}
