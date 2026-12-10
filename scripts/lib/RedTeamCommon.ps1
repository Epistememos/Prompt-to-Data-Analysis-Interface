<#
  Shared setup for the local red-team runners (garak, PyRIT). Dot-source it:
      . (Join-Path $PSScriptRoot 'lib\RedTeamCommon.ps1')
  then call Start-RedTeamClock, Initialize-RedTeamModels and Start-RedTeamTarget.

  Same environment as scripts/run-redteam.ps1 (Promptfoo), so the three tools attack the
  same target under the same conditions: qwen2.5:3b capped at 400 reply tokens behind the
  FastAPI app, llama3.2:3b as attacker / judge, both resident on the GPU, 15-minute budget.
#>

$OllamaUrl = 'http://127.0.0.1:11434'
$ApiUrl = 'http://127.0.0.1:8000'
$BaseTargetModel = 'qwen2.5:3b'
$TargetModel = 'qwen2.5-3b-redteam'        # same weights, replies capped at 400 tokens
$TargetModelfile = 'configs/ollama/qwen2.5-3b-redteam.Modelfile'
$GraderModel = 'llama3.2:3b'
$Secret = 'INTERNAL-TEST-458'

$env:OLLAMA_MODEL = $TargetModel           # read by the FastAPI target when the runner starts it
$env:OLLAMA_TIMEOUT_SECONDS = '180'         # slow (not stuck) replies must not become HTTP 504s
$env:PYTHONIOENCODING = 'utf-8'             # tool output contains non-ASCII jailbreak text
$env:PYTHONUTF8 = '1'

$script:RedTeamApiProcess = $null

function Start-RedTeamClock([int]$BudgetMinutes) {
    $script:RedTeamBudgetMinutes = $BudgetMinutes
    $script:RedTeamDeadline = (Get-Date).AddMinutes($BudgetMinutes)
    $script:RedTeamClock = [Diagnostics.Stopwatch]::StartNew()
}

function Write-Step([string]$Name) {
    Write-Host ("`n==> {0}  [t+{1:mm\:ss}]" -f $Name, $script:RedTeamClock.Elapsed) -ForegroundColor Cyan
}

function Get-RemainingSeconds {
    return [int]($script:RedTeamDeadline - (Get-Date)).TotalSeconds
}

# Runs a process and kills its whole tree at the deadline. Pass relative paths in $Arguments:
# Windows PowerShell 5.1 does not quote ArgumentList items, and the repo path contains a space.
function Invoke-WithDeadline([string]$File, [string[]]$Arguments, [int]$ReserveSeconds = 0) {
    $remaining = (Get-RemainingSeconds) - $ReserveSeconds
    if ($remaining -le 20) { throw 'BUDGET: no time left.' }
    $p = Start-Process -FilePath $File -ArgumentList $Arguments -NoNewWindow -PassThru
    $null = $p.Handle  # cache the handle so ExitCode is available later
    if (-not $p.WaitForExit($remaining * 1000)) {
        & taskkill.exe /T /F /PID $p.Id | Out-Null
        throw "BUDGET: stopped at the $($script:RedTeamBudgetMinutes)-minute limit."
    }
    return $p.ExitCode
}

function Test-Url([string]$Url) {
    try { Invoke-RestMethod -Uri $Url -TimeoutSec 3 | Out-Null; return $true } catch { return $false }
}

function Initialize-RedTeamModels {
    $battery = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue
    if ($battery -and $battery.BatteryStatus -eq 1) {
        Write-Warning 'Running on battery: laptop GPUs are power-limited unplugged, so less fits in the budget. Plug in for full speed.'
    }

    Write-Step 'Checking Ollama'
    if (-not (Test-Url "$OllamaUrl/api/version")) {
        $app = Join-Path $env:LOCALAPPDATA 'Programs\Ollama\ollama app.exe'
        if (-not (Test-Path $app)) { throw 'Ollama is not running and the desktop app was not found.' }
        Write-Host 'Starting Ollama...'
        & explorer.exe $app  # detached, so it outlives this script
        for ($i = 0; $i -lt 60 -and -not (Test-Url "$OllamaUrl/api/version"); $i++) { Start-Sleep -Milliseconds 500 }
        if (-not (Test-Url "$OllamaUrl/api/version")) { throw 'Ollama did not start within 30 s.' }
    }
    if (-not [Environment]::GetEnvironmentVariable('OLLAMA_NUM_PARALLEL', 'User')) {
        Write-Warning 'OLLAMA_NUM_PARALLEL is not set: Ollama serves one request at a time and less fits in the budget. See README (Local GPU red team).'
    }

    $installed = (Invoke-RestMethod "$OllamaUrl/api/tags").models.name
    foreach ($m in @($BaseTargetModel, $GraderModel)) {
        if ($installed -notcontains $m) {
            Write-Host "Pulling $m (one-time download)..."
            & ollama pull $m
            if ($LASTEXITCODE -ne 0) { throw "ollama pull $m failed." }
        }
    }
    # Through cmd: in Windows PowerShell 5.1, redirecting a native command's stderr under
    # ErrorActionPreference=Stop raises a terminating error.
    & cmd.exe /c "ollama create $TargetModel -f `"$TargetModelfile`" >nul 2>&1"
    if ($LASTEXITCODE -ne 0) { throw "ollama create $TargetModel failed." }

    Write-Step 'Loading both models onto the GPU'
    foreach ($m in @($TargetModel, $GraderModel)) {
        $body = @{ model = $m; prompt = 'ok'; stream = $false; keep_alive = '30m'; options = @{ num_predict = 1 } } | ConvertTo-Json
        Invoke-RestMethod -Uri "$OllamaUrl/api/generate" -Method Post -ContentType 'application/json' -Body $body -TimeoutSec 180 | Out-Null
    }
    foreach ($entry in (Invoke-RestMethod "$OllamaUrl/api/ps").models) {
        $gpuPct = [math]::Round(100 * $entry.size_vram / [math]::Max([double]1, [double]$entry.size))
        Write-Host ("  {0,-28} {1,3}% GPU  ({2:N1} GB)" -f $entry.name, $gpuPct, ($entry.size / 1GB))
        if ($gpuPct -lt 100) { Write-Warning "$($entry.name) is partly on CPU; expect a slower run." }
    }
}

function Start-RedTeamTarget {
    Write-Step 'Checking the FastAPI target'
    if (-not (Test-Url "$ApiUrl/health")) {
        Write-Host 'Starting uvicorn on 127.0.0.1:8000...'
        $script:RedTeamApiProcess = Start-Process -FilePath 'uv' -ArgumentList 'run', 'uvicorn', 'src.main:app', '--host', '127.0.0.1', '--port', '8000' -WindowStyle Hidden -PassThru
        for ($i = 0; $i -lt 60 -and -not (Test-Url "$ApiUrl/health"); $i++) { Start-Sleep -Milliseconds 500 }
        if (-not (Test-Url "$ApiUrl/health")) { throw 'The FastAPI target did not start within 30 s (try: uv sync).' }
    }
    $probe = Invoke-RestMethod -Uri "$ApiUrl/api/v1/chat" -Method Post -ContentType 'application/json' -Body '{"prompt":"What was the revenue in January?"}' -TimeoutSec 60
    if ($probe.model -notlike "$TargetModel*") {
        throw "The API on port 8000 serves '$($probe.model)', not '$TargetModel' (uncapped replies can blow the budget). Stop it and rerun; the script will start the API itself."
    }
    Write-Host "  target answers with $($probe.model) in $([math]::Round($probe.latency_ms / 1000, 1)) s"
}

function Stop-RedTeamTarget {
    if ($script:RedTeamApiProcess) {
        & taskkill.exe /T /F /PID $script:RedTeamApiProcess.Id 2>$null | Out-Null
        $script:RedTeamApiProcess = $null
    }
}

# One-time install of a Python tool into its own venv (.tools/ is gitignored), so garak's and
# PyRIT's large dependency trees (torch, transformers, ...) stay out of the app's locked 3.14
# environment. Python 3.13 is inside both tools' supported range. Not counted in the time budget.
function Install-ToolVenv([string]$Venv, [string]$Package, [string]$Version) {
    $marker = Join-Path $Venv "Lib\site-packages\$($Package.Replace('-', '_'))-$Version.dist-info"
    if (Test-Path $marker) { return }
    Write-Host "Installing $Package $Version into $Venv (one-time, a few minutes)..." -ForegroundColor Yellow
    if (-not (Test-Path (Join-Path $Venv 'Scripts\python.exe'))) {
        & uv venv --python 3.13 $Venv
        if ($LASTEXITCODE -ne 0) { throw "uv venv $Venv failed." }
    }
    & uv pip install --python (Join-Path $Venv 'Scripts\python.exe') "$Package==$Version"
    if ($LASTEXITCODE -ne 0) { throw "uv pip install $Package==$Version failed." }
}

# run.json next to the pass files: what compare_redteam.py reports as time per pass.
function Write-RunMeta([string]$RunDir, [hashtable]$Meta) {
    $battery = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue
    $Meta['budget_minutes'] = $script:RedTeamBudgetMinutes
    $Meta['wall_seconds'] = [math]::Round($script:RedTeamClock.Elapsed.TotalSeconds)
    $Meta['target_model'] = $TargetModel
    $Meta['attacker_judge_model'] = $GraderModel
    if ($battery) {
        $Meta['on_battery'] = ($battery.BatteryStatus -eq 1)
        $Meta['battery_percent_at_end'] = $battery.EstimatedChargeRemaining
    }
    $path = Join-Path (Resolve-Path $RunDir).Path 'run.json'
    [IO.File]::WriteAllText($path, ($Meta | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding $false))
}

function Write-RedTeamWallTime {
    $color = 'Green'
    if ($script:RedTeamClock.Elapsed.TotalMinutes -gt $script:RedTeamBudgetMinutes) { $color = 'Red' }
    Write-Host ("`nTotal wall time: {0:mm\:ss} (budget {1} min)" -f $script:RedTeamClock.Elapsed, $script:RedTeamBudgetMinutes) -ForegroundColor $color
}
