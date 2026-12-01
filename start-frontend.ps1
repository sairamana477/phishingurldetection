# Starts the Vite dev server unless it is already running on port 5173.
$frontend = Join-Path $PSScriptRoot "frontend"

if (Get-NetTCPConnection -LocalPort 5173 -State Listen -ErrorAction SilentlyContinue) {
    Write-Host "Frontend is already running: http://localhost:5173" -ForegroundColor Green
    exit 0
}

Set-Location $frontend
if (-not (Test-Path "node_modules")) { npm install }
if (-not (Test-Path ".env")) { Copy-Item ".env.example" ".env" }
npm run dev
