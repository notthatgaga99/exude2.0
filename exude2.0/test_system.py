"""Comprehensive System Test - Test all Exude 2.0 components.

DESIGN DECISION: Test all components with graceful degradation if services unavailable.
"""

import sys
from pathlib import Path
import traceback

sys.path.insert(0, str(Path(__file__).parent))

def test_neo4j():
    """Test Neo4j connection and optimized queries."""
    print("=" * 80)
    print("TEST 1: Neo4j Connection & Optimized Queries")
    print("=" * 80)
    
    try:
        from shared.graph_db import get_neo4j_client
        
        print("\n[1.1] Connecting to Neo4j...")
        client = get_neo4j_client()
        print("[OK] Neo4j connection successful!")
        
        print("\n[1.2] Testing basic query...")
        query = "RETURN 'Hello Neo4j!' as message"
        result = client.execute_query(query)
        print(f"[OK] Query executed: {result}")
        
        print("\n[1.3] Testing optimized client...")
        try:
            from shared.graph_db.optimized_neo4j_client import OptimizedNeo4jClient
            optimized_client = OptimizedNeo4jClient()
            print("[OK] Optimized client initialized!")
            
            print("\n[1.4] Checking indexes...")
            query = "SHOW INDEXES"
            indexes = client.execute_query(query)
            print(f"[OK] Found {len(indexes)} indexes")
            
            print("\n[1.5] Testing vulnerability statistics query...")
            stats = optimized_client.get_vulnerability_statistics()
            print(f"[OK] Statistics query successful: {stats}")
            
        except Exception as e:
            print(f"[WARNING] Optimized client test failed: {e}")
        
        return True
        
    except Exception as e:
        print(f"[ERROR] Neo4j test failed: {e}")
        print(f"[INFO] Make sure Neo4j is running on bolt://localhost:7687")
        traceback.print_exc()
        return False

def test_milvus():
    """Test Milvus connection."""
    print("\n" + "=" * 80)
    print("TEST 2: Milvus Vector Database")
    print("=" * 80)
    
    try:
        from shared.vector_db import get_milvus_client
        
        print("\n[2.1] Connecting to Milvus...")
        client = get_milvus_client()
        print("[OK] Milvus connection successful!")
        
        print("\n[2.2] Listing collections...")
        try:
            collections = client.list_collections()
            print(f"[OK] Found {len(collections)} collections: {collections}")
        except Exception as e:
            print(f"[WARNING] Could not list collections: {e}")
            print("[INFO] Collections may not exist yet - this is OK")
        
        return True
        
    except Exception as e:
        print(f"[ERROR] Milvus test failed: {e}")
        print(f"[INFO] Make sure Milvus is running on localhost:19530")
        print(f"[INFO] Start with: docker-compose up -d (in directory with docker-compose.yml)")
        traceback.print_exc()
        return False

def test_llm():
    """Test LLM connection."""
    print("\n" + "=" * 80)
    print("TEST 3: LLM Connection (ELI API)")
    print("=" * 80)
    
    try:
        from shared.llm import get_llm_client
        
        print("\n[3.1] Connecting to LLM...")
        client = get_llm_client()
        print("[OK] LLM client initialized!")
        
        print("\n[3.2] Testing text generation...")
        response = client.generate_text(
            prompt="Say 'Hello from Exude 2.0!' in one sentence.",
            max_tokens=50
        )
        print(f"[OK] LLM response received: {response[:100]}...")
        
        return True
        
    except Exception as e:
        print(f"[ERROR] LLM test failed: {e}")
        print(f"[INFO] Check your API credentials in config.yaml")
        traceback.print_exc()
        return False

def test_embeddings():
    """Test embeddings."""
    print("\n" + "=" * 80)
    print("TEST 4: Embeddings")
    print("=" * 80)
    
    try:
        from shared.embeddings import get_embedding_client
        
        print("\n[4.1] Initializing embedding client...")
        client = get_embedding_client()
        print("[OK] Embedding client initialized!")
        
        print("\n[4.2] Testing embedding generation...")
        text = "SQL injection vulnerability"
        embedding = client.get_embedding(text)
        print(f"[OK] Generated embedding: dimension={len(embedding)}")
        
        print("\n[4.3] Testing batch embeddings...")
        texts = ["SQL injection", "XSS vulnerability", "Command injection"]
        embeddings = client.embed_text(texts)
        print(f"[OK] Generated {len(embeddings)} embeddings")
        
        return True
        
    except Exception as e:
        print(f"[ERROR] Embeddings test failed: {e}")
        traceback.print_exc()
        return False

def test_rag_system():
    """Test RAG system."""
    print("\n" + "=" * 80)
    print("TEST 5: RAG System")
    print("=" * 80)
    
    try:
        from exude.rag.rag_system import RAGSystem
        
        print("\n[5.1] Initializing RAG system...")
        rag = RAGSystem()
        print("[OK] RAG system initialized!")
        
        print("\n[5.2] Testing query...")
        query = "What are SQL injection vulnerabilities?"
        response = rag.query(query)
        print(f"[OK] RAG query successful: {response[:200]}...")
        
        return True
        
    except Exception as e:
        print(f"[ERROR] RAG system test failed: {e}")
        print(f"[INFO] This may require Neo4j and Milvus to be running")
        traceback.print_exc()
        return False

def test_ast_parser():
    """Test AST parser."""
    print("\n" + "=" * 80)
    print("TEST 6: AST Parser")
    print("=" * 80)
    
    try:
        from exude.ast_parser.ast_parser import ASTParser
        
        print("\n[6.1] Initializing AST parser...")
        parser = ASTParser()
        print("[OK] AST parser initialized!")
        
        print("\n[6.2] Testing file parsing...")
        test_code = """
def test_function():
    user_input = request.args.get('input')
    query = f"SELECT * FROM users WHERE name = '{user_input}'"
    cursor.execute(query)
"""
        
        # Create temporary test file
        test_file = Path(__file__).parent / "test_temp.py"
        test_file.write_text(test_code)
        
        try:
            result = parser.parse_file(str(test_file))
            print(f"[OK] File parsed: {len(result)} nodes found")
        finally:
            test_file.unlink()
        
        return True
        
    except Exception as e:
        print(f"[ERROR] AST parser test failed: {e}")
        traceback.print_exc()
        return False

def test_data_flow_analyzer():
    """Test data flow analyzer."""
    print("\n" + "=" * 80)
    print("TEST 7: Data Flow Analyzer")
    print("=" * 80)
    
    try:
        from holistic_security.data_flow_analyzer import DataFlowAnalyzer
        
        print("\n[7.1] Initializing data flow analyzer...")
        analyzer = DataFlowAnalyzer()
        print("[OK] Data flow analyzer initialized!")
        
        print("\n[7.2] Testing vulnerability detection...")
        test_code = """
from flask import request
import sqlite3

def login():
    username = request.form.get('username')
    password = request.form.get('password')
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    db = sqlite3.connect('users.db')
    cursor = db.cursor()
    cursor.execute(query)
"""
        
        test_file = Path(__file__).parent / "test_temp.py"
        test_file.write_text(test_code)
        
        try:
            vulnerabilities = analyzer.analyze_file(test_file, test_code)
            print(f"[OK] Found {len(vulnerabilities)} vulnerabilities")
            for vuln in vulnerabilities[:3]:
                print(f"  - {vuln.get('vulnerability_type', 'Unknown')}")
        finally:
            test_file.unlink()
        
        return True
        
    except Exception as e:
        print(f"[ERROR] Data flow analyzer test failed: {e}")
        traceback.print_exc()
        return False

def test_learning_system():
    """Test learning system."""
    print("\n" + "=" * 80)
    print("TEST 8: Continuous Learning System")
    print("=" * 80)
    
    try:
        from continuous_learning.learning_system import ContinuousLearningSystem
        
        print("\n[8.1] Initializing learning system...")
        learning = ContinuousLearningSystem()
        print("[OK] Learning system initialized!")
        
        print("\n[8.2] Testing feedback recording...")
        learning.record_user_feedback(
            vulnerability_id="test_vuln_1",
            user_rating=5,
            user_comment="Correct detection",
            was_false_positive=False,
            solution_helpful=True
        )
        print("[OK] Feedback recorded!")
        
        print("\n[8.3] Testing statistics...")
        stats = learning.get_learning_statistics()
        print(f"[OK] Learning statistics: {stats}")
        
        return True
        
    except Exception as e:
        print(f"[ERROR] Learning system test failed: {e}")
        traceback.print_exc()
        return False

def test_optimized_queries():
    """Test optimized graph queries."""
    print("\n" + "=" * 80)
    print("TEST 9: Optimized Graph Queries")
    print("=" * 80)
    
    try:
        from shared.graph_db.optimized_neo4j_client import OptimizedNeo4jClient
        
        print("\n[9.1] Initializing optimized client...")
        client = OptimizedNeo4jClient()
        print("[OK] Optimized client initialized!")
        
        print("\n[9.2] Testing vulnerable paths query...")
        paths = client.find_vulnerable_paths_optimized(max_depth=5, min_risk_score=0)
        print(f"[OK] Found {len(paths)} vulnerable paths")
        
        print("\n[9.3] Testing statistics query...")
        stats = client.get_vulnerability_statistics()
        print(f"[OK] Statistics: {stats}")
        
        return True
        
    except Exception as e:
        print(f"[WARNING] Optimized queries test failed: {e}")
        print("[INFO] This requires Neo4j to be running and have data")
        return False

def test_integrated_system():
    """Test integrated learning analyzer."""
    print("\n" + "=" * 80)
    print("TEST 10: Integrated Learning Analyzer")
    print("=" * 80)
    
    try:
        from exude.integrated_learning_analyzer import IntegratedLearningAnalyzer
        
        print("\n[10.1] Initializing integrated analyzer...")
        analyzer = IntegratedLearningAnalyzer()
        print("[OK] Integrated analyzer initialized!")
        
        print("\n[10.2] Testing codebase analysis...")
        test_codebase = Path(__file__).parent / "training" / "test_codebases" / "poor_codebase"
        
        if test_codebase.exists():
            results = analyzer.analyze_codebase(
                codebase_path=str(test_codebase),
                codebase_id="test_codebase"
            )
            print(f"[OK] Analysis complete!")
            print(f"  - Vulnerabilities: {results['summary']['total_vulnerabilities']}")
            print(f"  - Exploitable: {results['summary']['exploitable']}")
        else:
            print("[INFO] Test codebase not found, skipping analysis")
        
        return True
        
    except Exception as e:
        print(f"[ERROR] Integrated system test failed: {e}")
        traceback.print_exc()
        return False

def main():
    """Run all tests."""
    print("=" * 80)
    print("EXUDE 2.0 COMPREHENSIVE SYSTEM TEST")
    print("=" * 80)
    print("\nTesting all components...")
    print("Note: Some tests may fail if services are not running - this is OK!")
    print("\n" + "=" * 80)
    
    results = {}
    
    # Run all tests
    results["neo4j"] = test_neo4j()
    results["milvus"] = test_milvus()
    results["llm"] = test_llm()
    results["embeddings"] = test_embeddings()
    results["rag"] = test_rag_system()
    results["ast_parser"] = test_ast_parser()
    results["data_flow"] = test_data_flow_analyzer()
    results["learning"] = test_learning_system()
    results["optimized_queries"] = test_optimized_queries()
    results["integrated"] = test_integrated_system()
    
    # Summary
    print("\n\n" + "=" * 80)
    print("TEST SUMMARY")
    print("=" * 80)
    
    passed = sum(1 for v in results.values() if v)
    total = len(results)
    
    print(f"\nTests Passed: {passed}/{total}")
    print("\nResults:")
    for test_name, result in results.items():
        status = "[OK]" if result else "[FAILED]"
        print(f"  {status} {test_name}")
    
    if passed == total:
        print("\n[SUCCESS] All tests passed!")
    elif passed > total // 2:
        print(f"\n[PARTIAL] {passed}/{total} tests passed")
        print("Some services may not be running - check setup guide")
    else:
        print(f"\n[WARNING] Only {passed}/{total} tests passed")
        print("Please check your setup - see COMPLETE_SETUP_GUIDE.md")
    
    print("\n" + "=" * 80)

if __name__ == "__main__":
    main()

