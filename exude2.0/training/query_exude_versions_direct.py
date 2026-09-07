"""
Query Exude directly about safe versions of pgvector and Milvus
Uses RAG system directly without needing API
"""

import sys
import json
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from exude.rag.rag_system import RAGSystem
from shared.config import get_config

def query_exude_direct(question: str):
    """Query Exude RAG system directly"""
    
    print(f"\n{'='*80}")
    print(f"QUERYING EXUDE (Direct RAG Query):")
    print(f"{'='*80}")
    print(f"\nQuestion: {question}\n")
    print(f"{'='*80}\n")
    
    try:
        # Initialize RAG system
        print("Initializing RAG system...")
        config = get_config()
        rag_system = RAGSystem(config)
        print("✅ RAG system initialized\n")
        
        # Query
        print("Querying Exude...")
        print("-" * 80)
        result = rag_system.query(question)
        
        print("\nEXUDE RESPONSE:")
        print(f"{'='*80}\n")
        print(result.get("response", "No response"))
        print(f"\n{'='*80}")
        
        if result.get("sources"):
            print("\nSources:")
            for source in result.get("sources", []):
                print(f"  - {source}")
        
        return result
        
    except Exception as e:
        print(f"\n❌ Error querying Exude: {e}")
        import traceback
        traceback.print_exc()
        return None


if __name__ == "__main__":
    # Query about safe versions
    question = """What versions of pgvector and Milvus are safe to use in 2024? 
    
Please provide:
1. Recommended safe versions for pgvector (PostgreSQL extension)
2. Recommended safe versions for Milvus (vector database)
3. Compatibility considerations
4. Any known security issues or vulnerabilities in specific versions
5. Best practices for version selection"""
    
    result = query_exude_direct(question)
    
    if result:
        # Save response
        output_file = Path(__file__).parent / "exude_version_recommendations.json"
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump({
                "question": question,
                "response": result.get("response", ""),
                "sources": result.get("sources", [])
            }, f, indent=2, ensure_ascii=False)
        
        print(f"\n✅ Response saved to: {output_file}")
