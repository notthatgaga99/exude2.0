"""
Query Exude about safe versions of pgvector and Milvus
"""

import requests
import json
from pathlib import Path

# Configuration
API_URL = "http://localhost:8000"  # Adjust if different
API_KEY = None  # Set if required

def query_exude(question: str):
    """Query Exude system"""
    
    url = f"{API_URL}/chat"
    headers = {
        "Content-Type": "application/json"
    }
    
    if API_KEY:
        headers["X-API-Key"] = API_KEY
    
    payload = {
        "query": question,
        "conversational": True,
        "context": []
    }
    
    try:
        print(f"\n{'='*80}")
        print(f"QUERYING EXUDE:")
        print(f"{'='*80}")
        print(f"\nQuestion: {question}\n")
        print(f"{'='*80}\n")
        
        response = requests.post(url, json=payload, headers=headers, timeout=60)
        
        if response.status_code == 200:
            result = response.json()
            print("EXUDE RESPONSE:")
            print(f"{'='*80}\n")
            print(result.get("response", "No response"))
            print(f"\n{'='*80}")
            
            if result.get("sources"):
                print("\nSources:")
                for source in result.get("sources", []):
                    print(f"  - {source}")
            
            return result
        else:
            print(f"Error: {response.status_code}")
            print(response.text)
            return None
            
    except requests.exceptions.ConnectionError:
        print("ERROR: Could not connect to Exude API.")
        print(f"Make sure the API is running at {API_URL}")
        print("\nTo start the API:")
        print("  cd genai-pocs/exude2.0")
        print("  python -m exude.api.main")
        return None
    except Exception as e:
        print(f"Error querying Exude: {e}")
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
    
    result = query_exude(question)
    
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
