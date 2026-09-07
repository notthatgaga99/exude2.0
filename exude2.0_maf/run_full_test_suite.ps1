# PowerShell script to run full test suite for Exude2.0 MAF

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "Exude2.0 MAF - Full Test Suite" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# Step 1: Verify databases
Write-Host "Step 1: Verifying databases..." -ForegroundColor Yellow
python verify_databases.py
$dbStatus = $LASTEXITCODE

if ($dbStatus -ne 0) {
    Write-Host ""
    Write-Host "❌ Databases not ready!" -ForegroundColor Red
    Write-Host "   Please run: .\setup_databases.ps1" -ForegroundColor Yellow
    exit 1
}

Write-Host ""
Write-Host "✅ Databases verified" -ForegroundColor Green
Write-Host ""

# Step 2: Run comprehensive tests
Write-Host "Step 2: Running comprehensive test suite..." -ForegroundColor Yellow
python test_full_system.py
$testStatus = $LASTEXITCODE

Write-Host ""

if ($testStatus -eq 0) {
    Write-Host "========================================" -ForegroundColor Green
    Write-Host "✅ ALL TESTS PASSED!" -ForegroundColor Green
    Write-Host "========================================" -ForegroundColor Green
    Write-Host ""
    Write-Host "System is ready for use!" -ForegroundColor Green
} else {
    Write-Host "========================================" -ForegroundColor Red
    Write-Host "❌ SOME TESTS FAILED" -ForegroundColor Red
    Write-Host "========================================" -ForegroundColor Red
    Write-Host ""
    Write-Host "Please check the errors above." -ForegroundColor Yellow
}

exit $testStatus





