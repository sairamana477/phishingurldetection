# Starts the FastAPI backend unless it is already running on port 8000.
$backend = Join-Path $PSScriptRoot "backend"

if (Get-NetTCPConnection -LocalPort 8000 -State Listen -ErrorAction SilentlyContinue) {
    Write-Host "Backend is already running on http://127.0.0.1:8000 (docs: /docs). Nothing to do." -ForegroundColor Green
    exit 0
}
if (-not (Get-NetTCPConnection -LocalPort 3306 -State Listen -ErrorAction SilentlyContinue)) {
    Write-Host "MySQL is not running. Start it first with .\start-mysql.ps1" -ForegroundColor Yellow
    exit 1
}

Set-Location $backend
& ".\.venv\Scripts\alembic.exe" upgrade head
& ".\.venv\Scripts\python.exe" -m uvicorn app.main:app --host 127.0.0.1 --port 8000
