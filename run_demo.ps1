# Launcher Lokal SNOC-Flow Demo Suite (Windows PowerShell)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$envFile = Join-Path $PSScriptRoot ".env"
if (-not (Test-Path $envFile)) {
    Write-Host "Membuat .env lokal dengan secret acak..." -ForegroundColor Cyan
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $bytes1 = New-Object byte[] 32
    $bytes2 = New-Object byte[] 24
    $rng.GetBytes($bytes1)
    $rng.GetBytes($bytes2)
    $jwtSecret = [Convert]::ToBase64String($bytes1)
    $hmacSecret = [Convert]::ToBase64String($bytes2)

    @(
        "SNOC_APP_ENV=development"
        "SNOC_JWT_SECRET=$jwtSecret"
        "SNOC_WEBHOOK_HMAC_SECRET=$hmacSecret"
        "SNOC_DB_URL=sqlite:///./snoc_demo.db"
        "SNOC_CORS_ORIGINS=http://127.0.0.1:8000,http://localhost:8000"
        "SNOC_SECURE_COOKIES=false"
        "SNOC_SEED_DEMO_DATA=true"
    ) | Set-Content -Path $envFile -Encoding UTF8
    Write-Host ".env lokal siap (terdaftar di .gitignore)." -ForegroundColor Green
}

$pythonExe = "C:\Users\LENOVO\AppData\Local\Programs\Python\Python314\python.exe"
if (-not (Test-Path $pythonExe)) {
    $pythonExe = "python"
}

Write-Host "Menjalankan SNOC-Flow di http://127.0.0.1:8000 ..." -ForegroundColor Green
& $pythonExe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
