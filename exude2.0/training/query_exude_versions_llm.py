"""
Query Exude directly using LLM client about safe versions of pgvector and Milvus
Bypasses RAG system to show how Exude would answer
"""

import sys
import json
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from shared.llm.llm_client import get_llm_client
from shared.config import get_config

def query_exude_llm(question: str):
    """Query Exude LLM directly"""
    
    print(f"\n{'='*80}")
    print(f"QUERYING EXUDE (LLM Direct Query):")
    print(f"{'='*80}")
    print(f"\nQuestion: {question}\n")
    print(f"{'='*80}\n")
    
    try:
        # Initialize LLM client
        print("Initializing LLM client...")
        config = get_config()
        llm_client = get_llm_client(config)
        print("LLM client initialized\n")
        
        # Create prompt with context about Exude's knowledge
        prompt = f"""You are Exude, an AI security analysis system with knowledge of:
- Vector databases (Milvus, pgvector)
- Security best practices
- Version compatibility and vulnerabilities
- Database systems and extensions

Question: {question}

Please provide a comprehensive answer based on your knowledge of:
1. Current stable versions
2. Security considerations
3. Compatibility requirements
4. Best practices

Answer:"""
        
        # Query
        print("Querying Exude LLM...")
        print("-" * 80)
        response = llm_client.generate_text(prompt)
        
        print("\nEXUDE RESPONSE:")
        print(f"{'='*80}\n")
        print(response)
        print(f"\n{'='*80}")
        
        return {
            "response": response,
            "sources": ["Exude LLM Knowledge Base"]
        }
        
    except Exception as e:
        print(f"\nError querying Exude: {e}")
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
    
    result = query_exude_llm(question)
    
    if result:
        # Save response
        output_file = Path(__file__).parent / "exude_version_recommendations.json"
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump({
                "question": question,
                "response": result.get("response", ""),
                "sources": result.get("sources", [])
            }, f, indent=2, ensure_ascii=False)
        
        print(f"\nResponse saved to: {output_file}")
