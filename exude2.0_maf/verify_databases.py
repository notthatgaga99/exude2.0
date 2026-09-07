"""
Verify Database Configuration and Connectivity

This script checks if Neo4j and Milvus are properly configured and running.
Exude2.0 MAF requires both databases to be available.
"""

import sys
import logging
from pathlib import Path

# Add exude2.0 to path
sys.path.insert(0, str(Path(__file__).parent.parent / "exude2.0"))

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def verify_neo4j():
    """Verify Neo4j connection"""
    print("\n" + "=" * 70)
    print("Verifying Neo4j Connection")
    print("=" * 70)
    
    try:
        from shared.config import get_config
        from shared.graph_db import get_neo4j_client
        
        config = get_config()
        graph_db_config = config.get_section("graph_db")
        
        print(f"Config:")
        print(f"  URI: {graph_db_config.get('uri')}")
        print(f"  User: {graph_db_config.get('user')}")
        print(f"  Database: {graph_db_config.get('database')}")
        
        # Try to connect
        neo4j = get_neo4j_client(config)
        print(f"\n✅ Neo4j Connection: SUCCESS")
        print(f"   Connected to: {neo4j.uri}")
        
        # Test query
        with neo4j.driver.session() as session:
            result = session.run("RETURN 1 as test")
            record = result.single()
            if record and record["test"] == 1:
                print(f"   Query test: ✅ PASSED")
        
        neo4j.close()
        return True
        
    except Exception as e:
        print(f"\n❌ Neo4j Connection: FAILED")
        print(f"   Error: {e}")
        print(f"\n   To start Neo4j:")
        print(f"   docker run -d --name neo4j -p 7474:7474 -p 7687:7687 -e NEO4J_AUTH=neo4j/password neo4j:latest")
        return False


def verify_milvus():
    """Verify Milvus connection"""
    print("\n" + "=" * 70)
    print("Verifying Milvus Connection")
    print("=" * 70)
    
    try:
        from shared.config import get_config
        from shared.vector_db import get_milvus_client
        
        config = get_config()
        vector_db_config = config.get_section("vector_db")
        
        print(f"Config:")
        print(f"  Host: {vector_db_config.get('host')}")
        print(f"  Port: {vector_db_config.get('port')}")
        print(f"  Collection Prefix: {vector_db_config.get('collection_prefix')}")
        
        # Try to connect
        milvus = get_milvus_client(config)
        print(f"\n✅ Milvus Connection: SUCCESS")
        print(f"   Connected to: {milvus.host}:{milvus.port}")
        
        # List collections
        from pymilvus import utility
        collections = utility.list_collections()
        print(f"   Collections: {len(collections)} found")
        if collections:
            print(f"   Collection names: {collections}")
        
        return True
        
    except Exception as e:
        print(f"\n❌ Milvus Connection: FAILED")
        print(f"   Error: {e}")
        print(f"\n   To start Milvus:")
        print(f"   docker run -d --name milvus-standalone -p 19530:19530 -p 9091:9091 milvusdb/milvus:latest")
        return False


def main():
    """Main verification"""
    print("=" * 70)
    print("Exude2.0 MAF - Database Verification")
    print("=" * 70)
    print("\nThis script verifies that Neo4j and Milvus are configured and running.")
    print("Exude2.0 MAF requires both databases for full functionality.\n")
    
    neo4j_ok = verify_neo4j()
    milvus_ok = verify_milvus()
    
    print("\n" + "=" * 70)
    print("Verification Summary")
    print("=" * 70)
    
    if neo4j_ok and milvus_ok:
        print("\n✅ ALL DATABASES READY")
        print("   Exude2.0 MAF can run with full functionality!")
        return 0
    else:
        print("\n❌ DATABASES NOT READY")
        if not neo4j_ok:
            print("   ❌ Neo4j: Not connected")
        if not milvus_ok:
            print("   ❌ Milvus: Not connected")
        print("\n   Please start the databases and run this script again.")
        return 1


if __name__ == "__main__":
    sys.exit(main())





