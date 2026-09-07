#!/bin/bash
# Bash script to start Neo4j and Milvus databases for Exude2.0 MAF

echo "========================================"
echo "Exude2.0 MAF - Database Setup"
echo "========================================"
echo ""

# Check Docker
echo "Checking Docker..."
if command -v docker &> /dev/null; then
    echo "✅ Docker found: $(docker --version)"
else
    echo "❌ Docker not found. Please install Docker."
    exit 1
fi

# Check if Docker is running
echo ""
echo "Checking Docker daemon..."
if docker ps &> /dev/null; then
    echo "✅ Docker is running"
else
    echo "❌ Docker is not running!"
    echo "   Please start Docker and try again."
    exit 1
fi

# Start Neo4j
echo ""
echo "Starting Neo4j..."
if docker ps -a --filter "name=neo4j" --format "{{.Names}}" | grep -q "neo4j"; then
    echo "Neo4j container exists. Starting..."
    docker start neo4j
else
    echo "Creating Neo4j container..."
    docker run -d \
        --name neo4j \
        -p 7474:7474 -p 7687:7687 \
        -e NEO4J_AUTH=neo4j/password \
        neo4j:latest
fi
echo "✅ Neo4j started"
echo "   Web UI: http://localhost:7474"
echo "   Bolt: bolt://localhost:7687"

# Start Milvus
echo ""
echo "Starting Milvus..."
if docker ps -a --filter "name=milvus-standalone" --format "{{.Names}}" | grep -q "milvus-standalone"; then
    echo "Milvus container exists. Starting..."
    docker start milvus-standalone
else
    echo "Creating Milvus container..."
    docker run -d \
        --name milvus-standalone \
        -p 19530:19530 \
        -p 9091:9091 \
        milvusdb/milvus:latest
fi
echo "✅ Milvus started"
echo "   Port: localhost:19530"

# Wait for databases to be ready
echo ""
echo "Waiting for databases to be ready..."
sleep 10

# Verify connections
echo ""
echo "Verifying connections..."
python verify_databases.py

echo ""
echo "========================================"
echo "Setup Complete!"
echo "========================================"





