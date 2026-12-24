# Starts NetPulse on Windows: database, backend and dashboard.
# Run it by double-clicking start.bat
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
trap { Write-Host "ERROR: $_" -ForegroundColor Red; exit 1 }
$root = $PSScriptRoot
$python = Join-Path $root 'backend\.venv\Scripts\python.exe'

function Assert-LastCommand($message) { if ($LASTEXITCODE -ne 0) { throw $message } }

if (-not (Test-Path "$root\.env")) {
    $password = -join ((1..24) | ForEach-Object { '{0:x}' -f (Get-Random -Maximum 16) })
    (Get-Content "$root\.env.example" -Raw) -replace 'replace_with_local_password', $password |
        Set-Content "$root\.env" -NoNewline
    Write-Host 'Created .env with a random database password.'
}
if (-not (Get-Service npcap -ErrorAction SilentlyContinue)) {
    Write-Warning 'Npcap is not installed, so live capture will not work (the demo will). Get it from https://npcap.com'
}
if (-not (Test-Path $python)) {
    Write-Host 'Creating the Python environment (first run only)...'
    python -m venv "$root\backend\.venv"; Assert-LastCommand 'Python 3.11 or newer is required.'
}
if (-not (Test-Path "$root\frontend\node_modules")) {
    Write-Host 'Installing dashboard packages (first run only)...'
    npm --prefix "$root\frontend" ci; Assert-LastCommand 'Node.js 20 or newer is required.'
}

# Installed again whenever the list of packages changes
$installed = "$root\backend\.venv\requirements.installed.txt"
if (-not (Test-Path $installed) -or (Get-FileHash $installed).Hash -ne (Get-FileHash "$root\backend\requirements.txt").Hash) {
    Write-Host 'Installing Python packages...'
    & $python -m pip install -q -r "$root\backend\requirements.txt"; Assert-LastCommand 'Python packages could not be installed.'
    Copy-Item "$root\backend\requirements.txt" $installed
}
if (-not (Test-Path "$root\backend\data\ip2asn-combined.tsv.gz")) {
    Write-Host 'Downloading the IP owner list (11 MB, optional)...'
    & $python "$root\backend\tools\download_ip_data.py"
}

Write-Host 'Starting the database...'
docker compose --project-directory $root up -d --wait postgres
Assert-LastCommand 'The database did not start. Open Docker Desktop, wait until it is running, and try again.'

Push-Location "$root\backend"
try { & $python -m alembic upgrade head; Assert-LastCommand 'The database could not be prepared.' } finally { Pop-Location }

Start-Process $python -WorkingDirectory "$root\backend" -ArgumentList '-m uvicorn app.main:app --host 127.0.0.1 --port 8000'
Start-Process cmd -WorkingDirectory "$root\frontend" -ArgumentList '/c npm run dev'
Write-Host 'Waiting for the backend...'
$ready = $false
foreach ($attempt in 1..60) {
    Start-Sleep 1
    try { Invoke-RestMethod 'http://127.0.0.1:8000/api/v1/health' -TimeoutSec 3 | Out-Null; $ready = $true; break } catch { }
}
if (-not $ready) { throw 'The backend did not start. Look for an error in its window.' }
Start-Process 'http://localhost:5173'
Write-Host 'NetPulse is running at http://localhost:5173. Close the two new windows to stop it.'
