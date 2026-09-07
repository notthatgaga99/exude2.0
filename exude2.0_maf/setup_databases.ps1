# PowerShell script to start Neo4j and Milvus databases for Exude2.0 MAF

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "Exude2.0 MAF - Database Setup" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# Check Docker
Write-Host "Checking Docker..." -ForegroundColor Yellow
try {
    $dockerVersion = docker --version
    Write-Host "✅ Docker found: $dockerVersion" -ForegroundColor Green
} catch {
    Write-Host "❌ Docker not found. Please install Docker Desktop." -ForegroundColor Red
    Write-Host "   Download: https://www.docker.com/products/docker-desktop" -ForegroundColor Yellow
    exit 1
}

# Check if Docker Desktop is running
Write-Host ""
Write-Host "Checking Docker Desktop..." -ForegroundColor Yellow
try {
    docker ps | Out-Null
    Write-Host "✅ Docker Desktop is running" -ForegroundColor Green
} catch {
    Write-Host "❌ Docker Desktop is not running!" -ForegroundColor Red
    Write-Host "   Please start Docker Desktop and try again." -ForegroundColor Yellow
    exit 1
}

# Start Neo4j
Write-Host ""
Write-Host "Starting Neo4j..." -ForegroundColor Yellow
$neo4jExists = docker ps -a --filter "name=neo4j" --format "{{.Names}}" | Select-String "neo4j"
if ($neo4jExists) {
    Write-Host "Neo4j container exists. Starting..." -ForegroundColor Yellow
    docker start neo4j
} else {
    Write-Host "Creating Neo4j container..." -ForegroundColor Yellow
    docker run -d `
        --name neo4j `
        -p 7474:7474 -p 7687:7687 `
        -e NEO4J_AUTH=neo4j/password `
        neo4j:latest
}
Write-Host "✅ Neo4j started" -ForegroundColor Green
Write-Host "   Web UI: http://localhost:7474" -ForegroundColor Cyan
Write-Host "   Bolt: bolt://localhost:7687" -ForegroundColor Cyan

# Start Milvus
Write-Host ""
Write-Host "Starting Milvus..." -ForegroundColor Yellow
$milvusExists = docker ps -a --filter "name=milvus-standalone" --format "{{.Names}}" | Select-String "milvus-standalone"
if ($milvusExists) {
    Write-Host "Milvus container exists. Starting..." -ForegroundColor Yellow
    docker start milvus-standalone
} else {
    Write-Host "Creating Milvus container..." -ForegroundColor Yellow
    docker run -d `
        --name milvus-standalone `
        -p 19530:19530 `
        -p 9091:9091 `
        milvusdb/milvus:latest
}
Write-Host "✅ Milvus started" -ForegroundColor Green
Write-Host "   Port: localhost:19530" -ForegroundColor Cyan

# Wait for databases to be ready
Write-Host ""
Write-Host "Waiting for databases to be ready..." -ForegroundColor Yellow
Start-Sleep -Seconds 10

# Verify connections
Write-Host ""
Write-Host "Verifying connections..." -ForegroundColor Yellow
python verify_databases.py

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "Setup Complete!" -ForegroundColor Green
Write-Host "========================================" -ForegroundColor Cyan





