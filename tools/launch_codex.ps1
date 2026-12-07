param([string]$GuestCwd = '/home/tc', [switch]$LoginOnly)
$ErrorActionPreference = 'Stop'
# Keep credentials and conversation state outside the public repository.
$SavedHome = $env:CODEX_HOME
$SavedUrl = $env:CODEX_EXEC_SERVER_URL
try {
    $env:CODEX_HOME = Join-Path $env:USERPROFILE '.codex-exec-lab'
    New-Item -ItemType Directory -Force $env:CODEX_HOME | Out-Null
    if ($LoginOnly) {
        Remove-Item Env:CODEX_EXEC_SERVER_URL -ErrorAction SilentlyContinue
        & codex login
        if ($LASTEXITCODE -ne 0) { throw 'Codex login failed' }
        return
    }
    if (Test-Path (Join-Path $env:CODEX_HOME 'environments.toml')) {
        throw 'Unexpected environments.toml; refusing to select a possibly local executor.'
    }
    if (-not (Test-NetConnection 127.0.0.1 -Port 8765 -InformationLevel Quiet)) {
        throw 'Guest bridge unavailable; no local fallback.'
    }
    $env:CODEX_EXEC_SERVER_URL = 'ws://127.0.0.1:8765'
    Write-Host 'Using dedicated guest environment. No Windows workspace is requested.'
    & codex -C $GuestCwd --sandbox danger-full-access --ask-for-approval on-request
    if ($LASTEXITCODE -ne 0) { throw "Codex exited with code $LASTEXITCODE" }
} finally {
    if ($null -eq $SavedHome) { Remove-Item Env:CODEX_HOME -ErrorAction SilentlyContinue } else { $env:CODEX_HOME = $SavedHome }
    if ($null -eq $SavedUrl) { Remove-Item Env:CODEX_EXEC_SERVER_URL -ErrorAction SilentlyContinue } else { $env:CODEX_EXEC_SERVER_URL = $SavedUrl }
}
