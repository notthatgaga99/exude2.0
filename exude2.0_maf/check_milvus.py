"""Check Milvus installation and connection"""

import sys

print("Checking Milvus installation...")
print("=" * 60)

# Check pymilvus package
try:
    import pymilvus
    print(f"✅ pymilvus installed: {pymilvus.__version__}")
except ImportError:
    print("❌ pymilvus NOT installed")
    print("   Install with: pip install pymilvus")
    sys.exit(1)

# Check if we can import Milvus components
try:
    from pymilvus import connections, utility, Collection
    print("✅ pymilvus imports successful")
except ImportError as e:
    print(f"❌ pymilvus import failed: {e}")
    sys.exit(1)

# Try to connect to Milvus
print("\nChecking Milvus connection...")
try:
    connections.connect(
        alias="test",
        host="localhost",
        port="19530"
    )
    print("✅ Connected to Milvus at localhost:19530")
    
    # List collections
    collections = utility.list_collections(using="test")
    print(f"✅ Found {len(collections)} collections: {collections}")
    
    connections.disconnect("test")
    
except Exception as e:
    print(f"⚠️  Could not connect to Milvus: {e}")
    print("\nMilvus may not be running. Options:")
    print("1. Start Milvus with Docker:")
    print("   docker-compose up -d")
    print("2. Or install Milvus Lite (embedded):")
    print("   pip install milvus")
    print("\nNote: Exude2.0 MAF can work without Milvus for basic analysis")

print("\n" + "=" * 60)
print("Milvus check complete!")






