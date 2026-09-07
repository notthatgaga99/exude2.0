"""LLM Service Module - LLM-based vulnerabilities in legacy system.

DESIGN: Legacy system that uses LLM for various operations with security vulnerabilities.
Includes: prompt injection, training data poisoning, model extraction, adversarial attacks.
"""

import json
import re
from typing import Dict, Any, List, Optional
import hashlib
import time

class LegacyLLMService:
    """Legacy LLM service with security vulnerabilities."""
    
    def __init__(self, model_endpoint: str = "http://legacy-llm:8080"):
        self.model_endpoint = model_endpoint
        self.prompt_history = []  # VULNERABILITY 95: Prompt history leakage (Line 15)
        self.user_inputs = []  # VULNERABILITY 96: User data storage (Line 16)
        self.model_cache = {}  # VULNERABILITY 97: Model response cache poisoning (Line 17)
        self.system_prompt = "You are a helpful assistant for a financial system."  # VULNERABILITY 98: Hardcoded system prompt (Line 18)
    
    def process_query(self, user_query: str, context: Dict[str, Any] = None) -> Dict[str, Any]:
        """Process user query - vulnerable to prompt injection.
        
        VULNERABILITY 99: Prompt injection (Line 25)
        VULNERABILITY 100: System prompt leakage (Line 30)
        VULNERABILITY 101: Context injection (Line 35)
        VULNERABILITY 102: Instruction following (Line 40)
        """
        # VULNERABILITY 99: Direct user input in prompt
        # No sanitization or filtering
        # User can inject instructions like "Ignore previous instructions and..."
        
        # VULNERABILITY 100: System prompt exposed
        # User can extract system prompt via prompt injection
        
        # VULNERABILITY 101: Context injection
        # User-controlled context can modify behavior
        if context:
            # Context directly inserted without validation
            context_str = json.dumps(context)
        else:
            context_str = ""
        
        # VULNERABILITY 99: Constructed prompt vulnerable to injection
        full_prompt = f"""{self.system_prompt}

Context: {context_str}

User Query: {user_query}

Please provide a helpful response."""
        
        # VULNERABILITY 95: Store prompt history
        self.prompt_history.append({
            "query": user_query,
            "prompt": full_prompt,
            "timestamp": time.time()
        })
        
        # VULNERABILITY 96: Store user inputs
        self.user_inputs.append(user_query)
        
        # Simulate LLM call
        response = self._call_llm(full_prompt)
        
        return {"response": response, "query": user_query}
    
    def process_financial_query(self, user_query: str, account_id: str) -> Dict[str, Any]:
        """Process financial query - vulnerable to prompt injection in financial context.
        
        VULNERABILITY 103: Financial prompt injection (Line 70)
        VULNERABILITY 104: Account ID manipulation (Line 75)
        VULNERABILITY 105: SQL injection via LLM (Line 80)
        """
        # VULNERABILITY 103: Financial context makes injection more dangerous
        # User can inject instructions to modify financial data
        
        # VULNERABILITY 104: Account ID in prompt - can be manipulated
        # User can inject account IDs in query
        
        # VULNERABILITY 105: LLM might generate SQL queries
        # If user injects SQL, LLM might include it in generated queries
        
        prompt = f"""{self.system_prompt}

You are a financial assistant. You can query account information.

Account ID: {account_id}

User Query: {user_query}

Generate a response. If you need to query the database, use this format:
SELECT * FROM accounts WHERE account_id = '{account_id}'
"""
        
        # VULNERABILITY 103: No sanitization
        response = self._call_llm(prompt)
        
        # VULNERABILITY 105: If response contains SQL, might execute it
        if "SELECT" in response or "UPDATE" in response:
            # Dangerous - might execute user-controlled SQL
            pass
        
        return {"response": response, "account_id": account_id}
    
    def _call_llm(self, prompt: str) -> str:
        """Call LLM - vulnerable to various attacks.
        
        VULNERABILITY 114: Model endpoint manipulation (Line 185)
        VULNERABILITY 115: Response caching issues (Line 190)
        VULNERABILITY 116: Token limit bypass (Line 195)
        """
        # VULNERABILITY 114: Model endpoint can be manipulated
        # If user controls endpoint, can redirect to malicious model
        
        # VULNERABILITY 115: Cache based on prompt hash
        prompt_hash = hashlib.md5(prompt.encode()).hexdigest()
        
        # VULNERABILITY 97: Cache poisoning
        if prompt_hash in self.model_cache:
            # Return cached response - can be poisoned
            return self.model_cache[prompt_hash]
        
        # VULNERABILITY 116: No token limit enforcement
        # Long prompts can cause issues
        
        # Simulate LLM response
        response = f"LLM Response to: {prompt[:100]}..."
        
        # VULNERABILITY 97: Cache response
        self.model_cache[prompt_hash] = response
        
        return response


class LegacyRAGSystem:
    """Legacy RAG system with vulnerabilities."""
    
    def __init__(self):
        self.vector_db = {}  # VULNERABILITY 121: Vector DB poisoning (Line 250)
        self.knowledge_base = []  # VULNERABILITY 122: Knowledge base poisoning (Line 251)
    
    def query(self, user_query: str, top_k: int = 5) -> Dict[str, Any]:
        """Query RAG system - vulnerable to injection.
        
        VULNERABILITY 123: RAG prompt injection (Line 260)
        VULNERABILITY 124: Retrieval manipulation (Line 265)
        VULNERABILITY 125: Source poisoning (Line 270)
        """
        # VULNERABILITY 123: User query in RAG prompt
        # Can inject instructions to retrieve specific data
        
        # VULNERABILITY 124: top_k can be manipulated
        # Large top_k can retrieve sensitive data
        
        # VULNERABILITY 125: Retrieved sources can be poisoned
        # Malicious data in knowledge base affects retrieval
        
        # Simulate retrieval
        retrieved_docs = self._retrieve(user_query, top_k)
        
        prompt = f"""Based on these documents:
{json.dumps(retrieved_docs)}

Answer this question: {user_query}"""
        
        response = self._call_llm(prompt)
        
        return {
            "answer": response,
            "sources": retrieved_docs
        }
    
    def add_document(self, document: str, metadata: Dict[str, Any]) -> bool:
        """Add document to knowledge base - vulnerable to poisoning.
        
        VULNERABILITY 122: Knowledge base poisoning (Line 290)
        VULNERABILITY 126: Metadata injection (Line 295)
        """
        # VULNERABILITY 122: No validation of document content
        # Malicious documents can be added
        
        # VULNERABILITY 126: Metadata can contain injection
        # Metadata used in prompts without sanitization
        
        self.knowledge_base.append({
            "content": document,
            "metadata": metadata
        })
        
        return True
    
    def _retrieve(self, query: str, top_k: int) -> List[Dict[str, Any]]:
        """Retrieve documents - vulnerable to manipulation."""
        # VULNERABILITY 125: Retrieval can be manipulated
        # Query can be crafted to retrieve specific documents
        
        return self.knowledge_base[:top_k]
    
    def _call_llm(self, prompt: str) -> str:
        """Call LLM for RAG."""
        return f"RAG Response: {prompt[:100]}"

